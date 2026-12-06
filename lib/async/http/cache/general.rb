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

					key ||= self.key(request)

					# Capture the invalidation generations this write starts under. The
					# ticket is checked when the body finishes and commits, so a variant
					# invalidated while the stream is still reading fences this write.
					ticket = @store.respond_to?(:write_ticket) ? @store.write_ticket(key, request, response) : nil

					return Body.wrap(response) do |wrapped_response, body|
						if proceed_with_response_cache?(wrapped_response)
							Console.logger.debug(self, key: key) {"Updating miss!"}

							cached_response = Response.new(wrapped_response, body)

							if ticket
								@store.insert(key, request, cached_response, ticket: ticket)
							else
								@store.insert(key, request, cached_response)
							end
						end
					end
				end

				# Withdraw one Vary variant of the URL identified by `request`.
				#
				# The response already handed to an in-flight reader keeps streaming and
				# is delivered in full; however, if that stream's delayed commit happens
				# after this invalidation, its write ticket is stale and the store refuses
				# the commit. Later requests for the same variant miss and go upstream
				# until a fresh, legal write-back succeeds.
				#
				# @parameter request [Protocol::HTTP::Request] The request whose Vary values identify the variant to withdraw.
				# @parameter vary [Array, Hash, nil] Optional explicit Vary names or a `header => value(s)` variant description.
				# @returns [Store::InvalidationReceipt] A verifiable receipt describing the withdrawal and generation fence.
				def invalidate(request, vary: nil)
					key = self.key(request)

					return @store.invalidate(key, request, vary: vary)
				end

				# Withdraw every Vary variant of the URL identified by `request` or base key.
				#
				# All in-flight writes for that URL are fenced by the URL generation,
				# including variants whose body has not committed yet.
				#
				# @parameter target [Protocol::HTTP::Request, Array] The request or `[authority, method, path]` base key.
				# @returns [Store::InvalidationReceipt] A verifiable receipt describing the URL clear.
				def clear_url(target)
					key = target.is_a?(::Protocol::HTTP::Request) ? self.key(target) : target

					return @store.clear_url(key)
				end

				# Withdraw a single fully expanded storage key (the exact stored variant key).
				#
				# Unlike {#invalidate}, this does not expand Vary headers; it removes the
				# exact key held by the store and advances its generation.
				#
				# @parameter key [Array] The exact storage key.
				# @returns [Protocol::HTTP::Response, nil] The removed cached response, if any.
				def delete(key)
					return @store.delete(key)
				end

				# Withdraw the entire cache (all URLs and variants) and fence every
				# in-flight write.
				# @returns [Store::InvalidationReceipt] A verifiable receipt describing the store clear.
				def clear
					return @store.clear
				end

				alias invalidate_variant invalidate
				alias purge_url clear_url
				alias purge clear

				# Process an HTTP request, checking cache first and storing responses when appropriate.
				# @parameter request [Protocol::HTTP::Request] The HTTP request to process.
				# @returns [Protocol::HTTP::Response] Either a cached response or a fresh response from upstream.
				def call(request)
					cache_control = request.headers[CACHE_CONTROL]

					unless cache_control&.no_cache?
						key = self.key(request)

						if response = @store.lookup(key, request)
							Console.logger.debug(self, key: key) {"Cache hit!"}
							@count += 1

							# Return the cached response:
							return response
						end
					end

					unless cache_control&.no_store?
						return wrap(key, request, super)
					end

					return super
				end
			end
		end
	end
end
