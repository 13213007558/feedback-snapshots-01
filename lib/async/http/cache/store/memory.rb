# frozen_string_literal: true

# Released under the MIT License.
# Copyright, 2020-2025, by Samuel Williams.

module Async
	module HTTP
		module Cache
			module Store
				# Represents an in-memory cache store with automatic pruning of expired entries.
				class Memory
					# Initialize a new in-memory cache store.
					# @parameter limit [Integer] Maximum number of entries to store.
					# @parameter maximum_size [Integer] Maximum size in bytes for individual cached responses.
					# @parameter prune_interval [Integer] Interval in seconds between automatic pruning operations.
					def initialize(limit: 1024, maximum_size: 1024*64, prune_interval: 60)
						@index = {}
						@limit = limit
						@maximum_size = maximum_size
						
						@hit = 0
						@miss = 0
						@stale = 0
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

					# Counters for cache observations.
					attr_reader :hit, :miss, :stale, :pruned

					IF_NONE_MATCH = "if-none-match"
					NOT_MODIFIED = ::Protocol::HTTP::Response[304]

					# Look up a cached response for the given key and request.
					#
					# Expiry is a hit-eligibility decision rather than a deletion:
					# a variant that is HTTP-stale or past its retention window is
					# reported as a miss but remains in the index so its validator
					# and body are available for revalidation and inspection.
					#
					# @parameter key [Array] The cache key to look up.
					# @parameter request [Protocol::HTTP::Request] The HTTP request.
					# @returns [Protocol::HTTP::Response, nil] An eligible cached response, a `304` for a matching validator, or nil.
					def lookup(key, request)
						if response = @index[key]
							unless response.eligible?
								# Expired or past its retention window: keep the entry
								# and report a miss; {#stale} handles revalidation.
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

					# Look up a stored variant that is HTTP-stale but still within
					# its retention window, so the caller can revalidate it with
					# its own validator. A variant past its retention window is
					# not returned: upstream freshness cannot renew the usage's
					# retention allowance.
					#
					# @parameter key [Array] The cache key to look up.
					# @parameter request [Protocol::HTTP::Request] The HTTP request.
					# @returns [Response, nil] The stale cached response or nil if absent, fresh, or retention-expired.
					def stale(key, request)
						if response = @index[key]
							if response.expired? && !response.retention_expired?
								@stale += 1

								return response
							end
						end

						return nil
					end
					
					# Insert a response into the cache if it meets size and limit constraints.
					# @parameter key [Array] The cache key.
					# @parameter request [Protocol::HTTP::Request] The HTTP request.
					# @parameter response [Protocol::HTTP::Response] The HTTP response to cache.
					def insert(key, request, response)
						if @index.size < @limit
							length = response.body&.length
							if length.nil? or length < @maximum_size
								@index[key] = response
							end
						end
					end
					
					# Remove entries that are reclaimable under their freshness and
					# retention state.
					#
					# Variants governed by an active retention window are protected
					# from ordinary HTTP-TTL reclamation until that window ends, even
					# when their HTTP freshness has expired. Once a retention window
					# has ended the variant is reclaimable regardless of upstream
					# freshness; entries without a retention convention are reclaimed
					# once their ordinary HTTP freshness expires.
					#
					# @return [Integer] the number of pruned entries.
					def prune
						initial_count = @index.size

						@index.delete_if do |key, value|
							prunable?(value)
						end

						return initial_count - @index.size
					end

					# Whether a stored variant may be reclaimed by {#prune}.
					# @parameter response [Response] The stored response to evaluate.
					# @returns [Boolean] True when the entry is reclaimable.
					def prunable?(response)
						if response.retention_window
							response.retention_expired?
						else
							!!response.expired?
						end
					end
				end
			end
		end
	end
end
