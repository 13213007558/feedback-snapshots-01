# frozen_string_literal: true

# Released under the MIT License.
# Copyright, 2026, by Samuel Williams.

require_relative "entry"

module Protocol
	module HTTP
		module Cache
			# An in-memory store for shared cache entries.
			#
			# Entries are grouped by a request key (method, authority and path) and selected by the `Vary` request headers recorded in each entry. A store can hold several representations for the same URI; a miss or rejection of one does not affect the others.
			#
			# The store records every decision it makes. This makes the response type, the selected entry and the outcome of revalidation separately inspectable, rather than inferring them from the eventual client response.
			class Store
				# The outcome of a lookup.
				Lookup = Struct.new(:entry, :status, :reason, :key, :available, keyword_init: true) do
					# @returns [Boolean] Whether the lookup selected an entry.
					def hit?
						!entry.nil?
					end
					
					# @returns [Boolean] Whether the selected entry can be reused without revalidation.
					def reusable?
						status == :hit
					end
					
					# A machine-readable summary of this lookup.
					def to_h
						{
							status: status,
							reason: reason,
							key: key,
							selected: entry&.selection,
							available: available
						}
					end
				end
				
				# The outcome of storing or revalidating a response.
				Store = Struct.new(:accepted, :reason, :entry, :key, :policy, :revalidation, :removed, :available, keyword_init: true) do
					# @returns [Boolean] Whether the response was stored.
					def accepted?
						accepted
					end
					
					# A machine-readable summary of this store operation.
					def to_h
						{
							accepted: accepted,
							reason: reason,
							policy: policy,
							removed: removed,
							selected: entry&.selection,
							available: available,
							revalidation: revalidation
						}
					end
				end
				
				# Initialize an empty store.
				#
				# @parameter clock [Proc] A callable returning the current monotonic time in seconds.
				def initialize(clock: ->{Process.clock_gettime(Process::CLOCK_MONOTONIC)})
					@clock = clock
					@entries = {}
					@lookups = []
					@stores = []
				end
				
				# @attribute [Array(Lookup)] The recorded lookups, in call order.
				attr :lookups
				
				# @attribute [Array(Store)] The recorded store operations, in call order.
				attr :stores
				
				# Generate the storage key for a request.
				#
				# @parameter request [Request] The request.
				# @returns [String] The storage key.
				def key_for(request)
					[request.method, request.authority, request.path].join(" ")
				end
				
				# Look up an entry for the given request.
				#
				# An entry is selected only when its recorded `Vary` request header values match the current request. If several entries match, the most recently stored entry is selected.
				#
				# The result distinguishes a fresh hit, a selected entry which needs revalidation, and a miss. A `vary_mismatch` miss indicates entries exist for the URI but none represent this request. A `not_shared` result indicates that a matching entry exists but its current policy does not permit shared reuse; such an entry is not selected and the caller must fetch from the origin.
				#
				# @parameter request [Request] The request.
				# @parameter now [Numeric] The current time.
				# @returns [Lookup] The lookup result.
				def lookup(request, now: @clock.call)
					key = key_for(request)
					all = (@entries[key] || [])
					candidates = all.select{|entry| entry.match?(request)}
					
					# Only shareable entries may be selected for reuse. A representation which became `private` or `no-store` due to a 304 is not eligible for shared reuse, even if its `Vary` values match:
					eligible = candidates.select{|entry| entry.policy.shared?}
					
					selected = eligible.max_by{|entry| entry.stored_at}
					
					if selected
						if selected.policy.fresh?(selected.age(now))
							status = :hit
							reason = :fresh
						else
							status = :revalidate
							reason = selected.policy.revalidation_reason
						end
					elsif candidates.any?
						# Entries exist for this representation but none may be used by a shared cache:
						status = :not_shared
						reason = candidates.max_by{|entry| entry.stored_at}.policy.storage
					elsif all.any?
						status = :variant_miss
						reason = :vary_mismatch
					else
						status = :miss
						reason = :no_entry
					end
					
					result = Lookup.new(
						entry: selected,
						status: status,
						reason: reason,
						key: key,
						available: all.map(&:selection)
					)
					
					@lookups << result
					
					return result
				end
				
				# Store a response for the given request if the policy permits it.
				#
				# Only responses which are storable and shareable are retained. A private or no-store response is returned to the client but is not stored, and other representations for the same URI remain untouched.
				#
				# @parameter request [Request] The request which produced the response.
				# @parameter response [Response] The response to store.
				# @parameter vary [Array(String) | Header::Vary | Nil] The response `Vary` header.
				# @parameter now [Numeric] The current time.
				# @returns [Store] The store result.
				def store(request, response, vary: nil, now: @clock.call)
					policy = Policy.from_headers(response.headers)
					vary_names = normalize_vary(vary || response.headers["vary"])
					
					key = key_for(request)
					entries = (@entries[key] ||= [])
					
					# A successful full response describes the current representation, so its previous entry must be retired even if the new response cannot be stored. Only the affected representation is removed when the response varies on the same names; a response without `Vary`, or one with `Vary: *`, invalidates every stored variant for the URI. A response with different `Vary` names invalidates the variants selected under the previous names. Error responses do not replace cached representations:
					if response.status == 200
						if vary_names.empty? || vary_wildcard?(headers_to_vary(response.headers, vary))
							entries.clear
						elsif entries.any?{|entry| entry.vary != vary_names}
							# The `Vary` contract changed, so previous selections cannot be compared:
							entries.clear
						else
							entries.reject! do |existing|
								existing.match?(request)
							end
						end
					end
					
					storable = response.status == 200 && policy.storable? && policy.shared? && !vary_wildcard?(headers_to_vary(response.headers, vary))
					
					unless storable
						reason = if response.status != 200
							:status
						elsif vary_wildcard?(headers_to_vary(response.headers, vary))
							:vary_wildcard
						else
							storability_reason(policy)
						end
						
						result = Store.new(
							accepted: false,
							reason: reason,
							entry: nil,
							key: key,
							policy: policy.storage,
							available: entries.map(&:selection)
						)
						
						@stores << result
						return result
					end
					
					# A non-buffered body must be read once to snapshot it. Replace the response body with the buffered copy so the response returned to the client remains readable:
					if response.body && !(response.body.respond_to?(:chunks) && response.body.chunks)
						response.body = response.body.finish
					end
					
					entry = Entry.new(
						request, response,
						policy: policy,
						vary: vary_names,
						stored_at: now
					)
					
					entries << entry
					
					result = Store.new(
						accepted: true,
						reason: :stored,
						entry: entry,
						key: key,
						policy: policy.storage,
						available: entries.map(&:selection)
					)
					
					@stores << result
					
					return result
				end
				
				# Retire an entry.
				#
				# @parameter entry [Entry] The entry to remove.
				# @parameter reason [Symbol] Why the entry was removed.
				# @returns [Entry] The removed entry.
				def remove(entry, reason: :invalidated)
					@entries.each_value do |entries|
						entries.delete(entry)
					end
					
					return entry
				end
				
				# Apply a 304 response to the selected entry.
				#
				# Only directives present in the 304 response replace their stored counterparts. Directives absent from the 304 response are retained. This means a partial `cache-control` update does not silently discard unrelated stored directives such as `private` or `s-maxage`.
				#
				# If the updated policy is no longer shareable, the entry is removed and the result is not accepted. Other representations for the same URI remain stored.
				#
				# @parameter request [Request] The request which caused revalidation.
				# @parameter entry [Entry] The selected entry.
				# @parameter response [Response] The 304 response.
				# @parameter now [Numeric] The current time.
				# @returns [Store] The result of applying the update.
				def revalidate(request, entry, response, now: @clock.call)
					headers = merge_headers(entry.headers, response.headers)
					policy = Policy.from_headers(headers)
					vary = normalize_vary(headers["vary"])
					
					shareable = policy.storable? && policy.shared? && !vary_wildcard?(headers["vary"])
					reason = if shareable
						:revalidated
					elsif vary_wildcard?(headers["vary"])
						:vary_wildcard
					else
						storability_reason(policy)
					end
					
					updated = entry.replace(
						headers: headers,
						policy: policy,
						stored_at: now,
						vary: vary,
						request: request
					)
					
					unless shareable
						remove(entry, reason: reason)
					end
					
					if shareable
						# Replace the selected entry in place, so that other variants remain untouched:
						@entries.each_value do |entries|
							index = entries.index(entry)
							entries[index] = updated if index
						end
					end
					
					result = Store.new(
						accepted: shareable,
						reason: reason,
						entry: updated,
						key: key_for(request),
						policy: policy.storage,
						revalidation: true,
						removed: !shareable,
						available: entries_for(key_for(request)).map(&:selection)
					)
					
					@stores << result
					
					return result
				end
				
				# Remove all entries and recorded decisions.
				def clear
					@entries.clear
					@lookups.clear
					@stores.clear
				end
				
				# The number of stored representations.
				#
				# @returns [Integer] The number of entries.
				def size
					@entries.sum{|_key, entries| entries.size}
				end
				
				# The stored entries for a request key.
				#
				# @parameter key [String] The storage key.
				# @returns [Array(Entry)] The entries.
				def entries_for(key)
					(@entries[key] || []).dup
				end
				
				protected
				
				# Obtain the raw `Vary` value for a response.
				def headers_to_vary(headers, vary)
					vary || headers["vary"]
				end
				
				# Normalize a `Vary` header value into a sorted list of lower-case names.
				#
				# `Vary: *` is retained as `["*"]` so that it never matches a real request selection.
				#
				# @parameter value [String | Array | Header::Vary | Nil] The header value.
				# @returns [Array(String)] The normalized names.
				def vary_wildcard?(value)
					case value
					when nil
						false
					else
						value.to_s.split(",").any?{|name| name.strip == "*"}
					end
				end
				
				def normalize_vary(value)
					case value
					when nil
						[]
					when Array
						value.map{|name| name.to_s.downcase.strip}.reject(&:empty?).uniq.sort
					else
						value.to_s.split(",").map{|name| name.downcase.strip}.reject(&:empty?).uniq.sort
					end
				end
				
				# Merge the stored headers with the 304 response headers.
				#
				# The merge is field-by-field, but `cache-control` is directive-by-directive:
				#
				# - A `cache-control` directive present in the 304 response replaces a stored directive with the same name.
				# - A directive absent from the 304 response is retained from the stored response.
				# - The raw 304 field values are retained as received.
				#
				# This is intentional because an origin may use several `cache-control` fields and a 304 may change only one of them (for example, adding `private` while retaining an existing `max-age`). Treating the 304 as a wholesale replacement of every `cache-control` field would discard unrelated stored directives and make the result impossible to explain from the response alone.
				#
				# Message framing headers from the 304 are not stored metadata and are ignored.
				#
				# @parameter stored [Headers] The stored response headers.
				# @parameter update [Headers] The 304 response headers.
				# @returns [Headers] The merged headers.
				def merge_headers(stored, update)
					headers = Headers.new(stored.fields.map{|key, value| [key.dup, value.dup]})
					
					update.fields.group_by{|key, _value| key.downcase}.each do |name, fields|
						case name
						when "content-length", "transfer-encoding", "connection", "keep-alive"
							next
						when "cache-control"
							merge_cache_control(headers, fields)
						else
							headers.delete(name)
							fields.each do |key, value|
								headers.add(key, value)
							end
						end
					end
					
					headers
				end
				
				# Merge a partial `cache-control` update into the stored headers.
				#
				# @parameter headers [Headers] The stored headers, modified in place.
				# @parameter fields [Array(Array(String, String))] The 304 `cache-control` fields.
				def merge_cache_control(headers, fields)
					update_names = fields.flat_map do |_key, value|
						value.to_s.split(",").map{|directive| Policy.directive_name(directive)}
					end.reject(&:empty?).uniq
					
					stored_fields = headers.fields.select{|key, _value| key.downcase == "cache-control"}
					headers.delete("cache-control")
					
					stored_fields.each do |key, value|
						directives = value.to_s.split(",")
						kept = directives.reject do |directive|
							update_names.include?(Policy.directive_name(directive))
						end
						
						next if kept.empty?
						
						if kept.length == directives.length
							# Nothing in this field changed; retain the original raw field exactly:
							headers.add(key, value)
						else
							headers.add(key, kept.join(","))
						end
					end
					
					fields.each do |key, value|
						headers.add(key, value)
					end
				end
				
				# Explain why a response cannot be stored.
				#
				# @parameter policy [Policy] The response policy.
				# @returns [Symbol] The reason.
				def storability_reason(policy)
					case policy.storage
					when :no_store
						:no_store
					when :private
						:private
					else
						:uncacheable
					end
				end
			end
		end
	end
end
