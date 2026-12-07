# frozen_string_literal: true

# Released under the MIT License.
# Copyright, 2020-2025, by Samuel Williams.

module Async
	module HTTP
		module Cache
			module Store
				VARY = "vary"
				ACCEPT_ENCODING = "accept-encoding"

				# An internal marker used by operations to flag requests. It is never part of the
				# public Vary negotiation, so its value is never stored or disclosed.
				INTERNAL_FIELD = "x-internal-marker"

				# Represents a cache store wrapper that handles HTTP Vary header functionality.
				class Vary
					# Initialize a new Vary store wrapper.
					# @parameter delegate [Store] The underlying cache store to delegate to.
					# @parameter vary [Hash] Initial vary header mappings.
					def initialize(delegate, vary = {})
						@delegate = delegate
						@vary = vary
					end

					# Close the vary store and its delegate.
					def close
						@delegate.close
					end

					attr :delegate

					# Normalize request headers to reduce cache key variations.
					# @parameter request [Protocol::HTTP::Request] The HTTP request to normalize.
					def normalize(request)
						if accept_encoding = request.headers[ACCEPT_ENCODING]
							if accept_encoding.include?("gzip")
								request.headers.set(ACCEPT_ENCODING, "gzip")
							else
								request.headers.delete(ACCEPT_ENCODING)
							end
						end
					end

					# Generate vary-specific key components from request headers.
					# @parameter headers [Protocol::HTTP::Headers] The request headers.
					# @parameter vary [Array] Array of header names that affect caching.
					# @returns [Array] Array of header values for the vary keys.
					def key_for(headers, vary)
						vary.map{|key| headers[key]}
					end

					# Report whether the internal marker participated in selection.
					#
					# Only the marker name and a boolean are exposed; the original marker value is
					# deliberately discarded because it must never influence a public variant.
					#
					# @parameter request [Protocol::HTTP::Request] The HTTP request.
					# @parameter vary [Array] The Vary header names that select a variant.
					# @returns [Hash] A participation report containing no marker values.
					def internal_field_report(request, vary)
						participated = vary.include?(INTERNAL_FIELD) && !request.headers[INTERNAL_FIELD].nil?

						{
							"name" => INTERNAL_FIELD,
							"participated" => participated,
						}
					end

					# Build the concrete variant key and the public selecting fields for a request.
					#
					# @parameter key [Array] The base cache key.
					# @parameter request [Protocol::HTTP::Request] The HTTP request.
					# @parameter vary [Array] The Vary header names that select a variant.
					# @returns [Array(Array, Hash)] The concrete cache key and the original selecting values.
					def variant_for(key, request, vary)
						fields = vary.each_with_object({}) do |name, selected|
							selected[name] = request.headers[name]
						end

						selected_key = key + key_for(request.headers, vary)

						return selected_key, fields
					end

					# Look up a cached response, accounting for vary headers.
					# @parameter key [Array] The base cache key.
					# @parameter request [Protocol::HTTP::Request] The HTTP request.
					# @returns [Protocol::HTTP::Response, nil] The cached response or nil if not found.
					def lookup(key, request)
						lookup_decision(key, request).response
					end

					# Look up a cached response and explain how the variant was selected.
					#
					# The returned {Decision} keeps the original selecting header values while the
					# internal marker is reduced to a participation boolean.
					#
					# @parameter key [Array] The base cache key.
					# @parameter request [Protocol::HTTP::Request] The HTTP request.
					# @returns [Decision] The decision describing the lookup and its response.
					def lookup_decision(key, request)
						if vary = @vary[key]
							selected_key, fields = variant_for(key, request, vary)

							decision = @delegate.lookup_decision(selected_key, request)
							decision.vary.replace(vary)
							decision.fields.replace(fields)
							decision.internal_field = internal_field_report(request, vary)

							return decision
						end

						return @delegate.lookup_decision(key, request)
					end

					# Insert a response into the cache, handling vary headers appropriately.
					# @parameter key [Array] The base cache key.
					# @parameter request [Protocol::HTTP::Request] The HTTP request.
					# @parameter response [Protocol::HTTP::Response] The HTTP response to cache.
					def insert(key, request, response)
						if vary = response.headers[VARY]&.sort
							@vary[key] = vary

							key = key + key_for(request.headers, vary)
						end

						@delegate.insert(key, request, response)
					end
				end
			end
		end
	end
end
