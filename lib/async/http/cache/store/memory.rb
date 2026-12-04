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
									
									buffer.puts "Hits: #{@hit} Misses: #{@miss} Stale: #{@stale} Pruned: #{@pruned} Ratio: #{(100.0*@hit/@miss).round(2)}%"
									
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
					attr :hit
					attr :miss
					attr :stale

					IF_NONE_MATCH = "if-none-match"
					NOT_MODIFIED = ::Protocol::HTTP::Response[304]

					# Look up a cached response for the given key and request.
					# @parameter key [Array] The cache key to look up.
					# @parameter request [Protocol::HTTP::Request] The HTTP request.
					# @returns [Protocol::HTTP::Response, nil] A fresh cached response, or nil if missing or expired.
					def lookup(key, request)
						if response = @index[key]
							if response.expired?
								# The response is stale and must be revalidated before it can be used.
								# Keep it in the index so its validator and body remain available:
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

					# Look up a stale (expired) cached response for the given key and request.
					#
					# The returned response keeps its original validator (`etag`) and body so the
					# caller can issue a conditional revalidation request and, on a `304 Not
					# Modified`, serve the still-authorized representation.
					#
					# @parameter key [Array] The cache key to look up.
					# @parameter request [Protocol::HTTP::Request] The HTTP request.
					# @returns [Protocol::HTTP::Response, nil] The stale cached response, or nil if missing or still fresh.
					def stale(key, request)
						if response = @index[key]
							if response.expired?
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
