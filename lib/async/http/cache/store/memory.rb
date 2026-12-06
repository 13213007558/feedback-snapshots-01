# frozen_string_literal: true

# Released under the MIT License.
# Copyright, 2020-2025, by Samuel Williams.

require "async"

require_relative "ticket"

module Async
	module HTTP
		module Cache
			module Store
				# Represents an in-memory cache store with automatic pruning of expired entries.
				#
				# In addition to the key/value index, the store keeps monotonic
				# *generations* for every expanded key, every base URL key and the whole
				# store. Invalidations advance these generations. A write ticket captured
				# when a streaming response starts is checked against the current
				# generations at commit time, which prevents a delayed body commit from
				# re-introducing content that was withdrawn while the stream was still
				# being read.
				class Memory
					# Initialize a new in-memory cache store.
					# @parameter limit [Integer] Maximum number of entries to store.
					# @parameter maximum_size [Integer] Maximum size in bytes for individual cached responses.
					# @parameter prune_interval [Integer] Interval in seconds between automatic pruning operations.
					def initialize(limit: 1024, maximum_size: 1024*64, prune_interval: 60)
						@index = {}
						@limit = limit
						@maximum_size = maximum_size

						# Generation ledgers used to fence in-flight (delayed) writes:
						@generations = Hash.new(0)
						@base_generations = Hash.new(0)
						@global_generation = 0
						@write_rejected = 0

						@hit = 0
						@miss = 0
						@pruned = 0

						@gardener = Async(transient: true, annotation: self.class) do |task|
							while true
								task.sleep(prune_interval)
								
								pruned = self.prune
								@pruned += pruned
								
								Console.logger.debug(self) do |buffer|
									if pruned > 0
										buffer.puts "Pruned #{pruned} entries."
									end
									
									buffer.puts "Hits: #{@hit} Misses: #{@miss} Pruned: #{@pruned} Ratio: #{(100.0*@hit/@miss).round(2)}%"
									
									body_usage = @index.sum{|key, value| value.body.length}
									buffer.puts "Index size: #{@index.size} Memory usage: #{(body_usage / 1024.0**2).round(2)}MiB"
									
									# @index.each do |key, value|
									# 	buffer.puts "#{key.join('-')}: #{value.body.length}B"
									# end
								end
							end
						end
					end
					
					# Close the cache store and stop background pruning.
					def close
						@gardener.stop
					end
					
					attr :index

					# @returns [Hash] Per expanded-key generation ledger (`key => generation`).
					attr_reader :generations

					# @returns [Hash] Per base-URL generation ledger (`base_key => generation`).
					attr_reader :base_generations

					# @returns [Integer] The store-wide generation, advanced by {#clear}.
					attr_reader :global_generation

					# @returns [Integer] Number of delayed writes refused because their ticket was stale.
					attr_reader :write_rejected

					IF_NONE_MATCH = "if-none-match"
					NOT_MODIFIED = ::Protocol::HTTP::Response[304]

					# Current generation of an expanded storage key.
					# @parameter key [Array] The expanded cache key.
					# @returns [Integer]
					def generation_for(key)
						@generations.fetch(key, 0)
					end

					# Current generation of a base URL key.
					# @parameter base_key [Array] The base cache key.
					# @returns [Integer]
					def base_generation_for(base_key)
						@base_generations.fetch(base_key, 0)
					end

					# Mint a write ticket for a write that is about to start.
					#
					# The ticket snapshots every generation that an invalidation could
					# advance before the delayed body commit happens.
					#
					# @parameter key [Array] The fully expanded storage key.
					# @parameter base_key [Array] The base URL key, defaults to `key`.
					# @returns [WriteTicket]
					def write_ticket(key, base_key = key)
						WriteTicket.new(
							key,
							base_key,
							generation_for(key),
							base_generation_for(base_key),
							@global_generation
						)
					end

					# Check whether a ticket still matches the current generations.
					# @parameter ticket [WriteTicket, nil] The ticket captured at write start.
					# @returns [Boolean]
					def commit_allowed?(ticket)
						return true if ticket.nil?

						ticket.current?(@generations, @base_generations, @global_generation)
					end

					# Look up a cached response for the given key and request.
					# @parameter key [Array] The cache key to look up.
					# @parameter request [Protocol::HTTP::Request] The HTTP request.
					# @returns [Protocol::HTTP::Response, nil] The cached response or nil if not found/expired.
					def lookup(key, request)
						if response = @index[key]
							if response.expired?
								@index.delete(key)
								
								@pruned += 1
								
								return nil
							end
							
							if etags = request.headers[IF_NONE_MATCH]
								if etags.include?(response.etag)
									return NOT_MODIFIED
								end
							end
							
							@hit += 1
							
							return response.dup
						else
							@miss += 1
							
							return nil
						end
					end
					
					# Insert a response into the cache if it meets size and limit constraints.
					#
					# When a `ticket` is supplied (the normal streaming write path), the
					# commit is refused if an invalidation advanced any generation after
					# the write started. This prevents an in-flight stream that finishes
					# after a withdrawal from re-committing the withdrawn variant.
					#
					# @parameter key [Array] The cache key.
					# @parameter request [Protocol::HTTP::Request] The HTTP request.
					# @parameter response [Protocol::HTTP::Response] The HTTP response to cache.
					# @parameter ticket [WriteTicket, nil] The generation ticket captured at write start.
					# @returns [Protocol::HTTP::Response, nil] The stored response, or `nil` when rejected or oversized.
					def insert(key, request, response, ticket: nil)
						unless commit_allowed?(ticket)
							@write_rejected += 1

							Console.logger.debug(self, key: key, ticket: ticket) {"Rejecting stale cache write after invalidation!"}

							return nil
						end

						if @index.size < @limit
							length = response.body&.length
							if length.nil? or length < @maximum_size
								@index[key] = response

								return response
							end
						end

						return nil
					end

					# Remove one storage key and advance its generation.
					#
					# Advancing the generation fences any delayed write that captured the
					# previous generation, even when no entry existed yet (the withdrawn
					# response was still streaming).
					#
					# @parameter key [Array] The fully expanded cache key to withdraw.
					# @returns [Protocol::HTTP::Response, nil] The removed cached response, if any.
					def delete(key)
						removed = @index.delete(key)

						@generations[key] = generation_for(key) + 1

						return removed
					end

					# Remove every expanded key belonging to the given base URL and advance
					# the URL generation. The base fence covers in-flight writes for variants
					# whose key has not been committed to the index yet.
					#
					# @parameter base_key [Array] The base URL key `[authority, method, path]`.
					# @returns [Array] The storage keys that were removed from the index.
					def clear_url(base_key)
						removed_keys = []

						@index.delete_if do |key, _value|
							if key.is_a?(Array) && key.first(base_key.size) == base_key
								removed_keys << key

								true
							else
								false
							end
						end

						removed_keys.each do |key|
							@generations[key] = generation_for(key) + 1
						end

						@base_generations[base_key] = base_generation_for(base_key) + 1

						return removed_keys
					end

					# Remove all entries and advance the store-wide generation, fencing every
					# in-flight write regardless of its key.
					# @returns [Array] The storage keys that were removed.
					def clear
						removed_keys = @index.keys

						@index.clear

						@global_generation += 1

						return removed_keys
					end

					# @return [Integer] the number of pruned entries.
					def prune
						initial_count = @index.size
						
						@index.delete_if do |key, value|
							value.expired?
						end
						
						return initial_count - @index.size
					end
				end
			end
		end
	end
end
