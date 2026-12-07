# frozen_string_literal: true

# Released under the MIT License.
# Copyright, 2020-2025, by Samuel Williams.

module Async
	module HTTP
		module Cache
			module Store
				# Explains why a lookup was served from the cache or fell back to the origin.
				#
				# The decision is intentionally split into two layers:
				#
				# 1. {#fields} records the *original* request header values that the cache key
				#    was built from. These are safe to show verbatim.
				# 2. {#internal_field} only reports whether an internal marker took part in the
				#    decision. Its value is never stored or disclosed.
				class Decision
					# A stored representation matched the selected variant.
					HIT = :hit
					
					# A representation matched but needs revalidation before it can be reused.
					REVALIDATE = :revalidate
					
					# No stored representation matched the selected variant.
					MISS = :miss
					
					# @parameter outcome [Symbol] One of {HIT}, {REVALIDATE} or {MISS}.
					# @parameter vary [Array<String>] The Vary header names that select a variant.
					# @parameter fields [Hash] The original, public request header values used for selection.
					# @parameter selected_key [Array, nil] The concrete cache key that was selected.
					# @parameter internal_field [Hash] Whether the internal marker participated, never its value.
					# @parameter reason [String] A short, human-readable explanation of the outcome.
					# @parameter response [Protocol::HTTP::Response, nil] The response to serve, if any.
					def initialize(outcome:, vary: [], fields: {}, selected_key: nil, internal_field: nil, reason: nil, response: nil)
						@outcome = outcome
						@vary = vary
						@fields = fields
						@selected_key = selected_key
						@internal_field = internal_field
						@reason = reason
						@response = response
					end
					
					# @returns [Symbol] The coarse-grained decision outcome.
					attr :outcome
					
					# @returns [Array<String>] The header names that participate in variant selection.
					attr :vary
					
					# @returns [Hash] The original request header values used to select a variant.
					attr :fields
					
					# @returns [Array, nil] The concrete cache key selected for this request.
					attr :selected_key
					
					# @returns [Hash, nil] Participation report for the internal marker.
					attr_accessor :internal_field
					
					# @returns [String, nil] A short explanation of why this outcome was reached.
					attr :reason

					# @returns [Protocol::HTTP::Response, nil] The response to serve for this decision.
					attr :response
					
					# @returns [Boolean] Whether a stored representation was selected without revalidation.
					def hit?
						@outcome == HIT
					end
					
					# @returns [Boolean] Whether a representation matched but must be revalidated.
					def revalidate?
						@outcome == REVALIDATE
					end
					
					# @returns [Boolean] Whether no stored representation matched.
					def miss?
						@outcome == MISS
					end
					
					# A tiered, support-ticket-friendly summary.
					#
					# The original selecting values are included verbatim under `"fields"`, while the
					# internal marker is reduced to a boolean under `"internal_field"`.
					#
					# @returns [Hash] A serializable explanation of the lookup decision.
					def summary
						summary = {
							"outcome" => @outcome.to_s,
							"reason" => @reason,
							"vary" => @vary,
							"fields" => @fields,
						}
						
						if @internal_field
							summary["internal_field"] = @internal_field
						end
						
						if @selected_key
							summary["selected_key"] = @selected_key
						end
						
						return summary
					end
				end
			end
		end
	end
end
