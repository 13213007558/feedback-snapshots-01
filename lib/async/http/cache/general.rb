# frozen_string_literal: true

# Released under the MIT License.
# Copyright, 2020-2025, by Samuel Williams.
# Copyright, 2022, by Colin Kelley.

require "set"
require "protocol/http/middleware"

require_relative "body"
require_relative "response"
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
				# @parameter app [Object] The downstream application or middleware.
				# @parameter store [Store] The cache store to use for persistence.
				def initialize(app, store: Store.default)
					super(app)
					
					@count = 0
					
					@store = store
				end
				
				attr :count
				attr :store
				
				# Close the cache and clean up resources.
				def close
					@store.close
				ensure
					super
				end
				
				# Generate a cache key for the given request.
				# @parameter request [Protocol::HTTP::Request] The HTTP request.
				# @returns [Array] A cache key array containing authority, method, and path.
				def key(request)
					@store.normalize(request)
					
					[request.authority, request.method, request.path]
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
							@store.insert(key, request, Response.new(response, body))
						end
					end
				end
				
				# Process an HTTP request, checking cache first and storing responses when appropriate.
				# @parameter request [Protocol::HTTP::Request] The HTTP request to process.
				# @returns [Protocol::HTTP::Response] Either a cached response or a fresh response from upstream.
				def call(request)
					cache_control = request.headers[CACHE_CONTROL]
					key = self.key(request)

					# Only cacheable requests may consult the cache. Requests carrying credentials
					# (e.g. authorization or cookie), non-GET/HEAD methods, or requests with a body
					# always pass through to the upstream without a cache hit or revalidation.
					if cacheable_request?(request) && !cache_control&.no_cache?
						if response = @store.lookup(key, request)
							Console.logger.debug(self, key: key) {"Cache hit!"}
							@count += 1

							# Return the cached response:
							return response
						end

						# The stored representation may have expired. Revalidate it conditionally so
						# that, on a 304, the representation originally authorized for this request's
						# vary partition is preserved:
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

				# Forward the request to the downstream application.
				#
				# Used from helper methods where `super` would resolve against the helper's
				# name rather than the middleware entry point.
				#
				# @parameter request [Protocol::HTTP::Request] The incoming HTTP request.
				# @returns [Protocol::HTTP::Response] The upstream response.
				private def forward(request)
					@delegate.call(request)
				end

				# Revalidate a stale cached response, if one exists and has a validator.
				#
				# A conditional request is forwarded upstream carrying the stale representation's
				# validator. On `304 Not Modified` the cached body and headers are refreshed and
				# reused; any other response is treated as a fresh replacement and cached normally.
				#
				# @parameter key [Array, nil] The base cache key, or nil when revalidation was bypassed.
				# @parameter request [Protocol::HTTP::Request] The incoming HTTP request.
				# @returns [Protocol::HTTP::Response, nil] The refreshed response or nil if there is nothing to revalidate.
				private def revalidate(key, request)
					return unless key

					stored = @store.stale(key, request)
					return unless stored

					validator = stored.etag
					return unless validator

					# Forward the validator of the representation authorized for this partition:
					request.headers.add(IF_NONE_MATCH, validator)

					response = forward(request)

					if response.status == NOT_MODIFIED
						Console.logger.debug(self, key: key) {"Revalidated stale response!"}

						return refresh(key, request, stored, response)
					end

					# The upstream returned a new representation (or an error): cache it normally.
					return wrap(key, request, response)
				end

				# Reuse a stale representation after a successful revalidation.
				#
				# The stored headers and body are retained, their freshness window is reset, and any
				# updated validators supplied by the 304 response take precedence.
				#
				# @parameter key [Array] The cache key.
				# @parameter request [Protocol::HTTP::Request] The incoming HTTP request.
				# @parameter stored [Response] The stale cached response.
				# @parameter validation [Protocol::HTTP::Response] The upstream 304 response.
				# @returns [Response] The refreshed cached response.
				private def refresh(key, request, stored, validation)
					refreshed = Response.new(stored, stored.body)

					# Merge validation headers (e.g. an updated etag or cache-control):
					validation.headers.each do |name, value|
						refreshed.headers.set(name, value)
					end

					@store.insert(key, request, refreshed)

					return refreshed.dup
				end
			end
		end
	end
end
