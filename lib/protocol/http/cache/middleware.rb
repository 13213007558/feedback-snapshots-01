# frozen_string_literal: true

# Released under the MIT License.
# Copyright, 2026, by Samuel Williams.

require_relative "../middleware"
require_relative "../body/buffered"
require_relative "policy"
require_relative "store"

module Protocol
	module HTTP
		module Cache
			# A shared cache for forward or reverse proxies.
			#
			# The middleware implements a small, auditable subset of shared HTTP caching:
			#
			# 1. A fresh entry whose recorded `Vary` request header values match is returned directly.
			# 2. A stale or `no-cache` entry is revalidated with a conditional request. A 304 updates only the directives present in the 304 response.
			# 3. A response which cannot be stored is returned to the client without affecting other stored representations.
			#
			# The cache never disables itself globally. Each response is evaluated on its own shared/private/no-store merits, and each lookup and store decision is recorded on the store for inspection.
			#
			# {#call} follows the normal middleware contract and returns a response. Use {#call_with_metadata} when the lookup, response type and revalidation result also need to be inspected.
			class Middleware < Middleware
				# The outcome of a request handled by the cache.
				Result = Struct.new(:response, :lookup, :store, :revalidation, :reason, keyword_init: true) do
					# @returns [Boolean] Whether the response came from a fresh, shareable stored entry without contacting the origin.
					def cache_hit?
						reason == :fresh
					end
					
					# @returns [Boolean] Whether the origin was contacted.
					def origin?
						!cache_hit?
					end
					
					# The response type from the most specific policy decision available.
					#
					# When a stored representation is revalidated and its updated policy is not shareable, the store decision takes precedence over the stale entry's previous policy.
					#
					# @returns [Symbol | Nil] `:shared`, `:private`, `:no_store` or `:uncacheable`.
					def response_type
						if store&.revalidation
							store.policy
						else
							store&.policy || lookup&.entry&.policy&.storage
						end
					end
					
					# The stored entry selected or created for this request, if any.
					#
					# @returns [Hash | Nil] The normalized `Vary` names and selected request values.
					def entry_selection
						(lookup&.entry || store&.entry)&.selection
					end
					
					# A machine-readable summary.
					def to_h
						{
							status: response.status,
							cache_hit: cache_hit?,
							response_type: response_type,
							reason: reason,
							lookup: lookup&.to_h,
							store: store&.to_h,
							revalidation: revalidation
						}
					end
				end
				
				# The outcome of a revalidation attempt.
				Revalidation = Struct.new(:response, :store, :not_modified, :reason, keyword_init: true) do
					# A machine-readable summary.
					def to_h
						{
							not_modified: not_modified,
							reason: reason,
							store: store&.to_h
						}
					end
				end
				
				# Initialize the cache middleware.
				#
				# @parameter delegate [Object] The origin or next middleware.
				# @parameter store [Store] The cache store.
				def initialize(delegate, store: Store.new)
					super(delegate)
					@store = store
				end
				
				# @attribute [Store] The cache store.
				attr :store
				
				# Process the request and return the response, following the standard middleware interface.
				#
				# @parameter request [Request] The request.
				# @returns [Response] The response.
				def call(request)
					call_with_metadata(request).response
				end
				
				# Process the request and return the response together with the cache decision.
				#
				# @parameter request [Request] The request.
				# @returns [Result] The response and cache metadata.
				def call_with_metadata(request)
					unless cacheable_request?(request)
						return Result.new(
							response: @delegate.call(request),
							reason: :bypass
						)
					end
					
					# A client `no-cache` request may use a stored entry, but must revalidate it first:
					force_revalidation = request.headers["cache-control"]&.no_cache? || false
					
					lookup = @store.lookup(request)
					
					if lookup.reusable? && !force_revalidation
						return Result.new(
							response: self.class.response_from_entry(request, lookup.entry),
							lookup: lookup,
							reason: :fresh
						)
					end
					
					if lookup.entry
						revalidation = revalidate(request, lookup)
						
						return Result.new(
							response: revalidation.response,
							lookup: lookup,
							store: revalidation.store,
							revalidation: revalidation.to_h,
							reason: revalidation.reason
						)
					end
					
					response = @delegate.call(request)
					stored = @store.store(request, response)
					
					Result.new(
						response: response,
						lookup: lookup,
						store: stored,
						reason: stored.accepted? ? :stored : stored.reason
					)
				end
				
				# @returns [Boolean] Whether the request can participate in shared caching.
				def cacheable_request?(request)
					return false unless request.method == Methods::GET
					
					# Requests carrying credentials are not shared by default:
					return false if request.headers["authorization"]
					
					# A `no-store` request must not use or update any stored entry:
					if cache_control = request.headers["cache-control"]
						return false if cache_control.no_store?
					end
					
					return true
				end
				
				# Revalidate a stored entry with the origin, then apply a 304 or return the replacement.
				#
				# A 304 is applied to the selected entry only. If it remains shareable, the stored body is returned with the updated metadata and the entry remains available. If it is no longer shareable, the entry is removed, but the current client still receives the stored body with the updated metadata; other representations remain in the store.
				#
				# @parameter request [Request] The client request.
				# @parameter lookup [Store::Lookup] The lookup which selected the entry.
				# @returns [Revalidation] The response and the recorded store outcome.
				def revalidate(request, lookup)
					entry = lookup.entry
					conditional = conditional_request(request, entry)
					
					# The origin may see a different representation because the selection headers changed. Reuse the recorded selection so a response for a different representation cannot replace this entry:
					response = @delegate.call(conditional)
					
					unless response.not_modified?
						unless same_selection?(conditional, entry)
							return Revalidation.new(
								response: response,
								store: nil,
								not_modified: false,
								reason: :selection_changed
							)
						end
						
						stored = @store.store(request, response)
						
						return Revalidation.new(
							response: response,
							store: stored,
							not_modified: false,
							reason: :origin_updated
						)
					end
					
					result = @store.revalidate(request, entry, response)
					
					# A rejected update still describes the current representation's metadata. The stored body remains valid for this response, but the entry is not retained for future requests.
					Revalidation.new(
						response: self.class.response_from_entry(request, result.entry),
						store: result,
						not_modified: true,
						reason: result.accepted? ? :revalidated : result.reason
					)
				end
				
				# Build the conditional request sent to the origin.
				#
				# @parameter request [Request] The client request.
				# @parameter entry [Entry] The selected entry.
				# @returns [Request] The conditional request.
				def conditional_request(request, entry)
					headers = Headers.new(request.headers.fields.map{|key, value| [key.dup, value.dup]})
					
					headers.delete("if-match")
					headers.delete("if-unmodified-since")
					headers.delete("if-none-match")
					headers.delete("if-modified-since")
					
					if etag = entry.headers["etag"]
						headers.add("if-none-match", etag.to_s)
					end
					
					if modified = entry.headers["last-modified"]
						headers.add("if-modified-since", modified.to_s)
					end
					
					Request.new(
						request.scheme,
						request.authority,
						request.method,
						request.path,
						request.version,
						headers,
						request.body,
						request.protocol,
						request.interim_response
					)
				end
				
				# Whether the conditional request still selects the same representation.
				#
				# @parameter request [Request] The conditional request.
				# @parameter entry [Entry] The stored entry.
				# @returns [Boolean] Whether every recorded `Vary` header has the same value.
				def same_selection?(request, entry)
					entry.vary.all? do |name|
						value = request.headers[name]
						recorded = entry.vary_values[name]
						
						(value.nil? ? nil : value.to_s) == recorded
					end
				end
				
				# Construct a client response from a stored entry.
				#
				# The headers are a fresh copy so the client or transport cannot mutate the stored metadata. The body is a fresh buffered body over copies of the stored chunks, so each response can be read independently.
				#
				# A HEAD request receives the same metadata but no body.
				#
				# @parameter request [Request] The client request.
				# @parameter entry [Entry] The stored entry.
				# @returns [Response] The response.
				def self.response_from_entry(request, entry)
					headers = Headers.new(entry.headers.fields.map{|key, value| [key.dup, value.dup]})
					
					body = if request.head?
						nil
					else
						Body::Buffered.new(entry.body.chunks.map(&:dup))
					end
					
					Response.new(entry.version, entry.status, headers, body)
				end

			end
		end
	end
end
