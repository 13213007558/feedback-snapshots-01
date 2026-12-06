# frozen_string_literal: true

# Released under the MIT License.
# Copyright, 2026, by Samuel Williams.

module Async
	module HTTP
		module Cache
			module Store
				# A write ticket captures the cache generations a response write
				# observed when its streaming pipeline was started.
				#
				# A response body is usually committed to the store only once the
				# upstream stream has been fully read. If the target variant (or the
				# whole URL) is invalidated while that stream is still in flight, the
				# store advances the relevant generation. At commit time the ticket is
				# compared against the current generations: a stale ticket is refused so
				# that a write which started before the invalidation can never resurrect
				# withdrawn content.
				class WriteTicket
					# The fully expanded storage key (base key plus Vary values).
					# @returns [Array]
					attr_reader :key

					# The base URL key `[authority, method, path]`.
					# @returns [Array]
					attr_reader :base_key

					# The per-variant key generation observed at write start.
					# @returns [Integer]
					attr_reader :key_generation

					# The per-URL generation observed at write start.
					# @returns [Integer]
					attr_reader :base_generation

					# The store-wide generation observed at write start.
					# @returns [Integer]
					attr_reader :global_generation

					# @parameter key [Array] The expanded storage key.
					# @parameter base_key [Array] The base URL key.
					# @parameter key_generation [Integer] Current generation of the expanded key.
					# @parameter base_generation [Integer] Current generation of the base URL.
					# @parameter global_generation [Integer] Current store-wide generation.
					def initialize(key, base_key, key_generation, base_generation, global_generation)
						@key = key
						@base_key = base_key
						@key_generation = key_generation
						@base_generation = base_generation
						@global_generation = global_generation
					end

					# Whether this ticket still represents the current generations.
					# @parameter generations [Hash] Expanded-key generation ledger.
					# @parameter base_generations [Hash] Base-URL generation ledger.
					# @parameter global_generation [Integer] Current store-wide generation.
					# @returns [Boolean]
					def current?(generations, base_generations, global_generation)
						return false unless @global_generation == global_generation
						return false unless @base_generation == base_generations.fetch(@base_key, 0)
						return false unless @key_generation == generations.fetch(@key, 0)

						return true
					end

					# @returns [Hash] A summary suitable for logs and receipts.
					def to_h
						{
							key: @key,
							base_key: @base_key,
							key_generation: @key_generation,
							base_generation: @base_generation,
							global_generation: @global_generation
						}
					end

					def inspect
						"#<#{self.class} key=#{@key.inspect} generations=#{@key_generation}/#{@base_generation}/#{@global_generation}>"
					end
				end
			end
		end
	end
end
