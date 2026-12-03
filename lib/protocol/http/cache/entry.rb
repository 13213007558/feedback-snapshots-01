# frozen_string_literal: true

# Released under the MIT License.
# Copyright, 2026, by Samuel Williams.

require_relative "../headers"
require_relative "../body/buffered"
require_relative "policy"

module Protocol
	module HTTP
		module Cache
			# A stored response together with the request metadata used to select it.
			#
			# The entry owns a snapshot of the response status, headers and buffered body. Headers are copied so that a later change to the original response cannot change what a previous lookup returned. The raw header fields are retained, including their separate field order.
			class Entry
				# Create a new cache entry.
				#
				# @parameter request [Request] The request which produced the response.
				# @parameter response [Response] The response to store.
				# @parameter policy [Policy] The response policy.
				# @parameter vary [Array(String)] The normalized request header names which select this entry.
				# @parameter stored_at [Numeric] The time the entry was stored.
				def initialize(request, response, policy:, vary: [], stored_at: 0.0)
					@status = response.status
					@version = response.version
					@vary = Array(vary).map{|name| name.downcase}.freeze
					@vary_values = self.class.select_request_headers(request.headers, @vary).freeze
					@headers = copy_headers(response.headers)
					
					body = response.body
					chunks = []
					
					if body
						if body.respond_to?(:chunks) && body.chunks
							chunks = body.chunks.map(&:dup)
						else
							body.each do |chunk|
								chunks << chunk.dup
							end
						end
					end
					
					@body = Body::Buffered.new(chunks)
					@policy = policy
					@stored_at = stored_at
				end
				
				# @attribute [Integer] The stored response status.
				attr :status
				
				# @attribute [String | Nil] The stored response version.
				attr :version
				
				# @attribute [Array(String)] The request header names this entry varies on.
				attr :vary
				
				# @attribute [Hash(String, String | Nil)] The request header values used for selection.
				attr :vary_values
				
				# @attribute [Headers] A snapshot of the response headers.
				attr :headers
				
				# @attribute [Body::Buffered] The buffered response body.
				attr :body
				
				# @attribute [Policy] The stored response policy.
				attr :policy
				
				# @attribute [Numeric] The time the entry was stored.
				attr :stored_at
				
				# Whether the stored response varies on the given request header.
				#
				# @parameter name [String] The request header name.
				def varies_on?(name)
					@vary.include?(name.to_s.downcase)
				end
				
				# Whether the entry matches the given request using its recorded `Vary` selection.
				#
				# @parameter request [Request] The request to compare.
				# @returns [Boolean] Whether this entry was selected by the same request header values.
				def match?(request)
					@vary_values == self.class.select_request_headers(request.headers, @vary)
				end
				
				# The age of the entry in seconds.
				#
				# @parameter now [Numeric] The current time.
				def age(now = stored_at)
					now - @stored_at
				end
				
				# A stable description of the selection criteria, suitable for auditing.
				#
				# @returns [Hash] The normalized `Vary` names and selected request values.
				def selection
					{
						vary: @vary,
						values: @vary_values.dup
					}
				end
				
				# Return a new entry with updated headers, policy and storage time, retaining the stored body and status.
				#
				# @parameter headers [Headers] The replacement headers.
				# @parameter policy [Policy] The replacement policy.
				# @parameter stored_at [Numeric] The new storage time.
				# @parameter vary [Array(String)] The normalized `Vary` names, if they changed.
				# @parameter request [Request | Nil] The request to use for reselecting `Vary` values.
				# @returns [Entry] A new entry.
				def replace(headers:, policy:, stored_at:, vary: @vary, request: nil)
					vary = Array(vary).map{|name| name.to_s.downcase}.sort
					vary_values = if request
						self.class.select_request_headers(request.headers, vary)
					else
						@vary_values
					end
					
					entry = self.class.allocate
					entry.instance_variable_set(:@status, @status)
					entry.instance_variable_set(:@version, @version)
					entry.instance_variable_set(:@vary, vary.freeze)
					entry.instance_variable_set(:@vary_values, vary_values.freeze)
					entry.instance_variable_set(:@headers, copy_headers(headers))
					entry.instance_variable_set(:@body, Body::Buffered.new(@body.chunks.map(&:dup)))
					entry.instance_variable_set(:@policy, policy)
					entry.instance_variable_set(:@stored_at, stored_at)
					
					entry
				end
				
				# Select the values of the named request headers.
				#
				# Missing headers are represented by `nil` so they remain distinguishable from an empty value.
				#
				# @parameter headers [Headers] The request headers.
				# @parameter names [Array(String)] The normalized header names.
				# @returns [Hash(String, String | Nil)] The selected values.
				def self.select_request_headers(headers, names)
					values = {}
					
					names.each do |name|
						value = headers[name]
						values[name] = value.nil? ? nil : value.to_s
					end
					
					values
				end
				
				# Copy headers while retaining the raw field order and original casing.
				def copy_headers(headers)
					Headers.new(headers.fields.map{|key, value| [key.dup, value.dup]})
				end
				

			end
		end
	end
end
