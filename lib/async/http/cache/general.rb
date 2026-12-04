# frozen_string_literal: true

# Released under the MIT License.
# Copyright, 2020-2025, by Samuel Williams.
# Copyright, 2022, by Colin Kelley.

require "set"
require "protocol/http/middleware"

require_relative "body"
require_relative "response"
require_relative "retention"
require_relative "store"

module Async
	module HTTP
		module Cache
			# Implements a general shared cache according to https://www.rfc-editor.org/rfc/rfc9111
			class General < ::Protocol::HTTP::Middleware
				CACHE_CONTROL  = "cache-control"

				CONTENT_TYPE = "content-type"
				AUTHORIZATION = "authorization"
				COOKIE = "cookie"
				SET_COOKIE = "set-cookie"

				IF_NONE_MATCH = "if-none-match"
				NOT_MODIFIED = 304
				
				# Status codes of responses that MAY be stored by a cache or used in reply
				# to a subsequent request.
				#
				# http://tools.ietf.org/html/rfc2616#section-13.4
				CACHEABLE_RESPONSE_CODES = {
					200 => true, # OK
					203 => true, # Non-Authoritative Information
					300 => true, # Multiple Choices
					301 => true, # Moved Permanently
					302 => true, # Found
					404 => true, # Not Found
					410 => true  # Gone
				}.freeze
				
				# Initialize a new cache middleware instance.
				#
				# @parameter app [Object] The downstream application or middleware.
				# @parameter store [Store] The cache store to use for persistence.
				# @parameter clock [Object, Proc, nil] The time source used for freshness and retention
				#   calculations. Defaults to the monotonic {::Async::Clock}; tests pass a controllable
				#   clock object (responding to `#now`) or a callable.
				# @parameter retention [Retention, Numeric, Hash, nil] The retention convention that caps
				#   how long each actual variant may be served for its usage. A hash maps purpose names
				#   (carried by the `x-cache-purpose` request header) to window seconds, for example
				#   `{"audit" => 10, "internal" => 120}`. `nil` keeps the default HTTP-freshness-only
				#   behaviour.
				# @parameter purpose_header [String] The request header naming the usage purpose for a hash convention.
				def initialize(app, store: Store.default, clock: nil, retention: nil, purpose_header: Retention::PURPOSE_HEADER)
					super(app)

					@count = 0

					@store = store
					@clock = clock
					@retention = Retention.coerce(retention, clock: clock, purpose_header: purpose_header)
				end

				attr :count
				attr :store
				attr_reader :clock
				attr_reader :retention
				
				# Close the cache and clean up resources.
				def close
					@store.close
				ensure
					super
				end
				
				# Generate a cache key for the given request.
				#
				# The key contains the authority, method, and path. When the configured
				# retention convention resolves a usage purpose for the request, the
				# purpose is appended as a variant component so two usages sharing
				# one URL are cached as distinct actual variants.
				#
				# @parameter request [Protocol::HTTP::Request] The HTTP request.
				# @returns [Array] A cache key array containing authority, method, path, and optionally the retention purpose.
				def key(request)
					@store.normalize(request)

					key = [request.authority, request.method, request.path]

					if purpose = retention_key_component(request)
						key << purpose
					end

					return key
				end

				# The retention-variant component for a request, or `nil` when the
				# convention does not distinguish a purpose.
				# @parameter request [Protocol::HTTP::Request] The HTTP request.
				# @returns [String, nil]
				private def retention_key_component(request)
					@retention&.key_component(request)
				end

				# The retention window in seconds resolved for a request.
				# @parameter request [Protocol::HTTP::Request] The HTTP request.
				# @returns [Numeric, nil]
				private def retention_window_for(request)
					@retention&.window_for(request)
				end
				
				# Determine if a request is cacheable based on method, headers, and body.
				# @parameter request [Protocol::HTTP::Request] The HTTP request to check.
				# @returns [Boolean] True if the request can be cached.
				def cacheable_request?(request)
					# We don't support caching requests which have a request body:
					if request.body
						return false
					end
					
					# We can't cache upgraded requests:
					if request.protocol
						return false
					end
					
					# We only support caching GET and HEAD requests:
					unless request.method == "GET" || request.method == "HEAD"
						return false
					end
					
					if request.headers[AUTHORIZATION]
						return false
					end
					
					if request.headers[COOKIE]
						return false
					end
					
					# Otherwise, we can cache it:
					return true
				end
				
				# Check if response headers allow caching.
				# @parameter headers [Protocol::HTTP::Headers] The response headers to check.
				# @returns [Boolean] True if headers permit caching.
				def cacheable_response_headers?(headers)
					if cache_control = headers[CACHE_CONTROL]
						if cache_control.no_store? || cache_control.private?
							Console.logger.debug(self, cache_control: cache_control) {"Cannot cache response with cache-control header!"}
							return false
						end
					end
					
					if set_cookie = headers[SET_COOKIE]
						Console.logger.debug(self) {"Cannot cache response with set-cookie header!"}
						return false
					end
					
					return true
				end
				
				# Determine if a response is cacheable based on status code and headers.
				# @parameter response [Protocol::HTTP::Response] The HTTP response to check.
				# @returns [Boolean] True if the response can be cached.
				def cacheable_response?(response)
					# At this point, we know response.status and response.headers.
					# But we don't know response.body or response.headers.trailer.
					unless CACHEABLE_RESPONSE_CODES.include?(response.status)
						Console.logger.debug(self, status: response.status) {"Cannot cache response with status code!"}
						return false
					end
					
					unless cacheable_response_headers?(response.headers)
						Console.logger.debug(self) {"Cannot cache response with uncacheable headers!"}
						return false
					end
					
					return true
				end
				
				# Semantically speaking, it is possible for trailers to result in an uncacheable response, so we need to check for that.
				def proceed_with_response_cache?(response)
					if response.headers.trailer?
						unless cacheable_response_headers?(response.headers)
							Console.logger.debug(self, trailer: trailer.keys) {"Cannot cache response with trailer header!"}
							return false
						end
					end
					
					return true
				end
				
				# Potentially wrap the response so that it updates the cache, if caching is possible.
				def wrap(key, request, response)
					if request.head? and body = response.body
						unless body.empty?
							Console.logger.warn(self) {"HEAD request resulted in non-empty body!"}
							
							return response
						end
					end
					
					unless cacheable_request?(request)
						Console.logger.debug(self) {"Cannot cache request!"}
						return response
					end
					
					unless cacheable_response?(response)
						Console.logger.debug(self) {"Cannot cache response!"}
						return response
					end
					
					return Body.wrap(response) do |response, body|
						if proceed_with_response_cache?(response)
							key ||= self.key(request)

							Console.logger.debug(self, key: key) {"Updating miss!"}
							@store.insert(
								key,
								request,
								Response.new(
									response,
									body,
									clock: @clock,
									retention_window: retention_window_for(request)
								)
							)
						end
					end
				end
				
				# Process an HTTP request, checking cache first and storing responses when appropriate.
				#
				# A lookup returns a variant only when it is still HTTP-fresh under
				# the upstream rules *and* within its purpose retention window. A
				# stored variant that is HTTP-stale but retention-valid is
				# revalidated conditionally; a `304` recomputes its freshness while
				# preserving the retention anchor. Variants past their retention
				# window are never served, even when a revalidation renewed their
				# HTTP freshness.
				#
				# @parameter request [Protocol::HTTP::Request] The HTTP request to process.
				# @returns [Protocol::HTTP::Response] Either a cached response or a fresh response from upstream.
				def call(request)
					cache_control = request.headers[CACHE_CONTROL]
					key = self.key(request)

					if cacheable_request?(request) && !cache_control&.no_cache?
						if response = @store.lookup(key, request)
							Console.logger.debug(self, key: key) {"Cache hit!"}
							@count += 1

							# Return the cached response:
							return response
						end

						if response = revalidate(key, request)
							@count += 1

							return response
						end
					end

					unless cache_control&.no_store?
						return wrap(key, request, super)
					end

					return super
				end

				# Revalidate an HTTP-stale but retention-valid stored variant.
				#
				# The conditional request carries the stored variant's own
				# validator. On `304 Not Modified` the stored representation is
				# reused with freshness recomputed from the validation headers;
				# any other upstream response is cached as a fresh replacement.
				# Stores without a {Store::Memory}-style `stale` lookup are skipped.
				#
				# @parameter key [Array] The base cache key.
				# @parameter request [Protocol::HTTP::Request] The HTTP request.
				# @returns [Protocol::HTTP::Response, nil] The refreshed response, or nil when there is nothing to revalidate.
				private def revalidate(key, request)
					return unless key
					return unless @store.respond_to?(:stale)

					stored = @store.stale(key, request)
					return unless stored

					validator = stored.etag
					return unless validator

					# Use the validator of the actual variant stored for this usage:
					request.headers.set(IF_NONE_MATCH, validator.to_s)

					response = @delegate.call(request)

					if response.status == NOT_MODIFIED
						Console.logger.debug(self, key: key) {"Revalidated stale response!"}

						refreshed = Response.revalidated(stored, response, clock: @clock)
						@store.insert(key, request, refreshed)

						return refreshed.dup
					end

					# The upstream returned a new representation (or a non-304 status):
					# cache it through the normal path.
					return wrap(key, request, response)
				end
			end
		end
	end
end
