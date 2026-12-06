# frozen_string_literal: true

# Released under the MIT License.
# Copyright, 2026, by Samuel Williams.

require "async/clock"

require_relative "ticket"

module Async
	module HTTP
		module Cache
			module Store
				# A verifiable receipt returned by a cache invalidation entry point.
				#
				# The receipt is the operational "sign-off" for a withdrawal: it records
				# the scope of the invalidation, the exact storage keys that were removed
				# from the index, the keys whose commit generations were advanced (which
				# fences writes that were already in flight) and the resulting generation
				# values. Callers and tests can核对 the receipt against the actual store
				# state instead of assuming the deletion took effect.
				class InvalidationReceipt
					# Invalidation scopes.
					SCOPES = [:variant, :url, :store].freeze

					# @returns [Symbol] `:variant` (one Vary variant), `:url` (all variants of one URL) or `:store` (the whole store).
					attr_reader :scope

					# @returns [Array] The base URL key `[authority, method, path]` that was targeted.
					attr_reader :base_key

					# @returns [Array, nil] The exact expanded storage key for a `:variant` invalidation.
					attr_reader :key

					# @returns [Array] Storage keys whose cached entries were actually removed.
					attr_reader :removed_keys

					# @returns [Array] Storage/generation keys that were fenced, including keys with no committed entry yet (in-flight writes).
					attr_reader :fenced_keys

					# @returns [Integer, nil] The new per-variant generation after a `:variant` invalidation.
					attr_reader :generation

					# @returns [Integer, nil] The new per-URL generation after a `:url` invalidation.
					attr_reader :base_generation

					# @returns [Integer, nil] The new store-wide generation after a `:store` invalidation.
					attr_reader :global_generation

					# @returns [Float] Clock time at which the receipt was issued.
					attr_reader :issued_at

					def initialize(scope:, base_key:, removed_keys: [], fenced_keys: [], key: nil, generation: nil, base_generation: nil, global_generation: nil, issued_at: nil)
						unless SCOPES.include?(scope)
							raise ArgumentError, "Invalid invalidation scope: #{scope.inspect}"
						end

						@scope = scope
						@base_key = base_key
						@key = key
						@removed_keys = removed_keys.freeze
						@fenced_keys = fenced_keys.freeze
						@generation = generation
						@base_generation = base_generation
						@global_generation = global_generation
						@issued_at = issued_at || Async::Clock.now
					end

					# @returns [Integer] Number of cached entries removed from the index.
					def removed_count
						@removed_keys.size
					end

					# @returns [Boolean] Whether exactly one Vary variant was withdrawn.
					def variant?
						@scope == :variant
					end

					# @returns [Boolean] Whether all variants of one URL were withdrawn.
					def url?
						@scope == :url
					end

					# @returns [Boolean] Whether the whole store was withdrawn.
					def store?
						@scope == :store
					end

					# @returns [Boolean] Whether any cached entry was removed. A withdrawal can still fence in-flight writes when nothing was committed yet.
					def removed_anything?
						!@removed_keys.empty?
					end

					# A machine-readable summary of the sign-off.
					# @returns [Hash]
					def to_h
						{
							scope: @scope,
							base_key: @base_key,
							key: @key,
							removed_keys: @removed_keys,
							fenced_keys: @fenced_keys,
							removed_count: removed_count,
							generation: @generation,
							base_generation: @base_generation,
							global_generation: @global_generation,
							issued_at: @issued_at
						}
					end

					def inspect
						"#<#{self.class} #{@scope} base=#{@base_key.inspect} removed=#{removed_count} generation=#{@generation || @base_generation || @global_generation}>"
					end
				end
			end
		end
	end
end
