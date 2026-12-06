# frozen_string_literal: true

# Released under the MIT License.
# Copyright, 2020-2025, by Samuel Williams.

require_relative "receipt"

module Async
	module HTTP
		module Cache
			module Store
				VARY = "vary"
				ACCEPT_ENCODING = "accept-encoding"

				# A cache store wrapper that handles HTTP Vary header functionality.
				#
				# The wrapper expands the base cache key `[authority, method, path]`
				# with the request header values named by the response's `Vary` header,
				# so that each negotiated variant gets its own storage key.
				#
				# It also owns variant-scoped invalidation. Every withdrawal returns an
				# {InvalidationReceipt} and advances commit generations on the delegate
				# store, so delayed body commits that started before the withdrawal are
				# fenced by the write ticket they captured.
				class Vary
					# Initialize a new Vary store wrapper.
					# @parameter delegate [Store] The underlying cache store to delegate to.
					# @parameter vary [Hash] Initial vary header mappings (`base_key => [header names]`).
					def initialize(delegate, vary = {})
						@delegate = delegate
						@vary = vary
					end

					# Close the vary store and its delegate.
					def close
						@delegate.close
					end

					attr :delegate

					# The learned `Vary` header names per base key.
					# @returns [Hash]
					attr_reader :vary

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

					# Resolve the fully expanded storage key for a base key and request.
					#
					# This is the same expansion used by {#lookup} and {#insert}, so a key
					# computed here always names the exact storage entry.
					#
					# @parameter key [Array] The base cache key.
					# @parameter request [Protocol::HTTP::Request] The HTTP request.
					# @parameter vary [Array, nil] Explicit Vary header names; defaults to the learned mapping.
					# @returns [Array] The expanded storage key (or the base key when no Vary applies).
					def variant_key(key, request, vary = nil)
						if vary ||= @vary[key]
							return key + key_for(request.headers, vary)
						end

						return key
					end

					# Look up a cached response, accounting for vary headers.
					# @parameter key [Array] The base cache key.
					# @parameter request [Protocol::HTTP::Request] The HTTP request.
					# @returns [Protocol::HTTP::Response, nil] The cached response or nil if not found.
					def lookup(key, request)
						return @delegate.lookup(variant_key(key, request), request)
					end

					# Mint the generation ticket for a write that is about to stream.
					#
					# The Vary names are taken from the response headers and learned
					# immediately, i.e. before the body is read or committed. This means an
					# invalidation performed while the stream is paused can resolve the same
					# expanded key even when the response has not been inserted yet.
					#
					# @parameter key [Array] The base cache key.
					# @parameter request [Protocol::HTTP::Request] The HTTP request.
					# @parameter response [Protocol::HTTP::Response] The upstream response whose headers are available.
					# @returns [WriteTicket, nil] A ticket understood by the delegate store, or `nil` when the delegate has no generation support.
					def write_ticket(key, request, response)
						vary = response.headers[VARY]&.sort

						if vary
							@vary[key] = vary
							storage_key = key + key_for(request.headers, vary)
						else
							storage_key = key
						end

						if @delegate.respond_to?(:write_ticket)
							return @delegate.write_ticket(storage_key, key)
						end

						return nil
					end

					# Insert a response into the cache, handling vary headers appropriately.
					# @parameter key [Array] The base cache key.
					# @parameter request [Protocol::HTTP::Request] The HTTP request.
					# @parameter response [Protocol::HTTP::Response] The HTTP response to cache.
					# @parameter ticket [WriteTicket, nil] The ticket captured when the write started.
					def insert(key, request, response, ticket: nil)
						if ticket
							storage_key = ticket.key
						elsif vary = response.headers[VARY]&.sort
							@vary[key] = vary
							storage_key = key + key_for(request.headers, vary)
						else
							storage_key = key
						end

						if ticket && @delegate.method(:insert).parameters.flatten.include?(:ticket)
							@delegate.insert(storage_key, request, response, ticket: ticket)
						else
							@delegate.insert(storage_key, request, response)
						end
					end

					# Withdraw one Vary variant of a URL and fence its in-flight writes.
					#
					# @parameter key [Array] The base cache key `[authority, method, path]`.
					# @parameter request [Protocol::HTTP::Request, nil] The request whose Vary header values identify the variant.
					# @parameter vary [Array, Hash, nil] Explicit Vary names (Array) or a
					#   `header name => value(s)` Hash identifying the variant when no request is given.
					# @returns [InvalidationReceipt] A verifiable sign-off of the withdrawal.
					def invalidate(key, request = nil, vary: nil)
						storage_key, vary_names = resolve_variant_key(key, request, vary)

						removed = @delegate.delete(storage_key) if @delegate.respond_to?(:delete)

						generation = current_generation(storage_key)

						receipt = InvalidationReceipt.new(
							scope: :variant,
							base_key: key,
							key: storage_key,
							removed_keys: removed ? [storage_key] : [],
							fenced_keys: [storage_key],
							generation: generation
						)

						Console.logger.debug(self, receipt: receipt.to_h, vary: vary_names) {"Invalidated cache variant!"}

						return receipt
					end

					# Withdraw every Vary variant of one URL and fence all of their writes.
					#
					# @parameter key [Array] The base cache key `[authority, method, path]`.
					# @returns [InvalidationReceipt] A verifiable sign-off of the URL clear.
					def clear_url(key)
						removed_keys = if @delegate.respond_to?(:clear_url)
							@delegate.clear_url(key)
						elsif @delegate.respond_to?(:index)
							@delegate.index.delete_if {|candidate, _| candidate.is_a?(Array) && candidate.first(key.size) == key}
						else
							[]
						end

						base_generation = current_base_generation(key)

						receipt = InvalidationReceipt.new(
							scope: :url,
							base_key: key,
							removed_keys: removed_keys,
							fenced_keys: removed_keys.dup,
							base_generation: base_generation
						)

						Console.logger.debug(self, receipt: receipt.to_h) {"Cleared cache URL!"}

						return receipt
					end

					# Withdraw the entire store (all URLs and variants) and fence every
					# in-flight write.
					# @returns [InvalidationReceipt] A verifiable sign-off of the store clear.
					def clear
						removed_keys = if @delegate.respond_to?(:clear)
							@delegate.clear
						elsif @delegate.respond_to?(:index)
							keys = @delegate.index.keys
							@delegate.index.clear
							keys
						else
							[]
						end

						@vary.clear

						global_generation = @delegate.respond_to?(:global_generation) ? @delegate.global_generation : nil

						receipt = InvalidationReceipt.new(
							scope: :store,
							base_key: nil,
							removed_keys: removed_keys,
							fenced_keys: removed_keys.dup,
							global_generation: global_generation
						)

						Console.logger.debug(self, receipt: receipt.to_h) {"Cleared cache store!"}

						return receipt
					end

					# Delete a single fully expanded storage key without Vary expansion.
					# @parameter key [Array] The exact storage key.
					# @returns [Protocol::HTTP::Response, nil] The removed response, if any.
					def delete(key)
						@delegate.delete(key)
					end

					private

					def resolve_variant_key(key, request, vary)
						if vary.is_a?(Hash)
							fields = vary.flat_map do |name, value|
								Array(value).map {|entry| [name.to_s.downcase, entry]}
							end
							names = fields.map(&:first).uniq

							headers = Protocol::HTTP::Headers.new(fields)

							return key + key_for(headers, names), names
						end

						names = vary || @vary[key]

						if request
							names ||= @vary[key]

							if names
								return key + key_for(request.headers, names), names
							end
						end

						return key, names
					end

					def current_generation(storage_key)
						return @delegate.generation_for(storage_key) if @delegate.respond_to?(:generation_for)

						return nil
					end

					def current_base_generation(base_key)
						return @delegate.base_generation_for(base_key) if @delegate.respond_to?(:base_generation_for)

						return nil
					end
				end
			end
		end
	end
end
