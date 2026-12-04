# frozen_string_literal: true

# Released under the MIT License.
# Copyright, 2020-2025, by Samuel Williams.

require "protocol/http/response"
require "async/clock"

require_relative "clock"

module Async
	module HTTP
		module Cache
			# Represents a cached HTTP response with cache-specific metadata and functionality.
			class Response < ::Protocol::HTTP::Response
				CACHE_CONTROL = "cache-control"
				ETAG = "etag"

				X_CACHE = "x-cache"

				# Initialize a new cached response.
				#
				# In addition to the HTTP freshness derived from the response's
				# `Cache-Control` rules, a variant may carry a business retention
				# window. The retention anchor is the first storage time and is
				# preserved across revalidation; the HTTP freshness anchor is
				# restarted when upstream rules are recomputed.
				#
				# @parameter response [Protocol::HTTP::Response] The original HTTP response.
				# @parameter body [Protocol::HTTP::Body] The response body.
				# @parameter clock [Object, Proc, nil] The time source for age and expiry calculations.
				# @parameter retention_window [Numeric, nil] The purpose retention window in seconds.
				# @parameter retained_at [Numeric, nil] The retention anchor on the clock timeline; defaults to generation time.
				def initialize(response, body, clock: nil, retention_window: nil, retained_at: nil)
					@clock = clock
					@generated_at = Clock.time(clock)

					super(
						response.version,
						response.status,
						response.headers.flatten,
						body,
						response.protocol
					)

					@max_age = @headers[CACHE_CONTROL]&.max_age
					@etag = nil

					@retention_window = retention_window
					@retained_at = retained_at || @generated_at

					@headers.set(X_CACHE, "hit")
				end

				attr :generated_at
				attr :retention_window
				attr :retained_at
				attr :clock

				# Create the cached representation produced by a successful
				# conditional revalidation (`304 Not Modified`).
				#
				# The stored body and the variant's retention window and anchor
				# are preserved: the validation response supplies fresh upstream
				# rules, so HTTP freshness is recomputed from the merged headers
				# and restarted at the current time. Revalidation renews HTTP
				# validity only; it does not extend the business retention window.
				#
				# @parameter stored [Response] The previously stored variant.
				# @parameter validation [Protocol::HTTP::Response] The upstream `304` response.
				# @parameter clock [Object, Proc, nil] The time source; defaults to the stored response's clock.
				# @returns [Response] The refreshed cached response.
				def self.revalidated(stored, validation, clock: nil)
					refreshed = new(
						stored,
						stored.body,
						clock: clock || stored.clock,
						retention_window: stored.retention_window,
						retained_at: stored.retained_at
					)

					validation.headers.each do |name, value|
						refreshed.headers.set(name, value)
					end

					refreshed.refresh_freshness!

					return refreshed
				end

				# Recompute HTTP freshness from the current headers and restart the
				# freshness anchor at the current time.
				# @parameter at [Numeric] The freshness anchor to use.
				def refresh_freshness!(at = Clock.time(@clock))
					@generated_at = at
					@max_age = @headers[CACHE_CONTROL]&.max_age
					@etag = nil
				end

				# Get the ETag header value for this cached response.
				# @returns [String, nil] The ETag value or nil if not present.
				def etag
					@etag ||= @headers[ETAG]
				end

				# Calculate the age of this cached response in seconds.
				# @returns [Float] The number of seconds since the response was generated.
				def age
					Clock.time(@clock) - @generated_at
				end

				# Check if this cached response has expired based on its upstream
				# HTTP freshness rules (`max-age`).
				# @parameter at [Numeric] The time to evaluate; defaults to the clock's current time.
				# @returns [Boolean, nil] True if expired, false if still valid, nil if no max-age set.
				def expired?(at = Clock.time(@clock))
					if @max_age
						at - @generated_at > @max_age
					end
				end

				# Check if the variant has reached the end of its purpose retention
				# window. Unlike HTTP expiry, this window is anchored at first
				# storage and is not renewed by revalidation.
				# @parameter at [Numeric] The time to evaluate; defaults to the clock's current time.
				# @returns [Boolean] True when the retention window has ended; false when no window applies.
				def retention_expired?(at = Clock.time(@clock))
					if @retention_window
						at > @retained_at + @retention_window
					else
						false
					end
				end

				# Whether the variant may be served from the cache at the given
				# time: it must still be HTTP-fresh under the upstream rules and
				# remain within this usage's retention window.
				# @parameter at [Numeric] The time to evaluate; defaults to the clock's current time.
				# @returns [Boolean] True when the variant is eligible for a cache hit.
				def eligible?(at = Clock.time(@clock))
					!expired?(at) && !retention_expired?(at)
				end
				
				# Create a duplicate of this cached response with independent body and headers.
				# @returns [Response] A new Response instance with duplicated body and headers.
				def dup
					dup = super
					
					dup.body = @body.dup
					dup.headers = @headers.dup
					
					return dup
				end
			end
		end
	end
end
