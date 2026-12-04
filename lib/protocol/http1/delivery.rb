# frozen_string_literal: true

# Released under the MIT License.
# Copyright, 2026, by Samuel Williams.

require_relative "error"

module Protocol
	module HTTP1
		# Records the delivery form approved for a response, and checks it against the form the connection actually selects for the body.
		#
		# HTTP/1 selects a response delivery form while the body is being written:
		#
		# - `empty`: no body, framed with `content-length: 0`.
		# - `fixed`: a known length, framed with `content-length`.
		# - `chunked`: an unknown length, framed with `transfer-encoding: chunked` (HTTP/1.1 only).
		# - `close`: an unknown length, delimited by closing the connection (HTTP/1.0, or a non-persistent response).
		#
		# Delivery approval is attached where that selection happens: {Connection#write_body}. An application can register the delivery it expects (for example, {fixed} for a report whose size is known in advance, or {stream} for a report generated while it is sent). If the body no longer matches — for example, a registered fixed length body whose length became unknown and would be written using chunked encoding — the connection rejects the delivery *before* writing the body framing headers. The already established body is closed exactly once, even though the delivery was rejected.
		class Delivery
			# The response has no body and is framed with `content-length: 0`.
			EMPTY = :empty
			
			# The response has a known length and is framed with `content-length`.
			FIXED = :fixed
			
			# The response has an unknown length and is framed with `transfer-encoding: chunked`.
			CHUNKED = :chunked
			
			# The response has an unknown length and is delimited by closing the connection.
			CLOSE = :close
			
			# The response delivery type approved for a fixed size response.
			FIXED_TYPE = :fixed
			
			# The response delivery type approved for a streamed, unknown length response.
			STREAM_TYPE = :stream
			
			# The response forms which are considered a fixed size delivery.
			FIXED_FORMS = [EMPTY, FIXED].freeze
			
			# The response forms which are considered a streamed delivery.
			STREAM_FORMS = [CHUNKED, CLOSE].freeze
			
			# Approve a fixed size response, optionally with a specific length.
			#
			# @parameter length [Integer | Nil] the registered length, or `nil` to accept any fixed length.
			# @returns [Delivery] the delivery.
			def self.fixed(length = nil)
				self.new(FIXED_TYPE, length)
			end
			
			# Approve a streamed response of unknown length.
			#
			# @returns [Delivery] the delivery.
			def self.stream
				self.new(STREAM_TYPE)
			end
			
			# Initialize the delivery with the approved type.
			#
			# @parameter type [Symbol] one of {FIXED_TYPE} or {STREAM_TYPE}.
			# @parameter length [Integer | Nil] the approved fixed length, if any.
			def initialize(type, length = nil)
				@type = type
				@length = length
			end
			
			# @attribute [Symbol] the approved delivery type.
			attr :type
			
			# @attribute [Integer | Nil] the approved fixed length, if any.
			attr :length
			
			# Whether the given response form is approved by this delivery.
			#
			# @parameter form [Symbol] the form selected by the connection, one of {EMPTY}, {FIXED}, {CHUNKED} or {CLOSE}.
			# @parameter length [Integer | Nil] the length of the body, if known.
			# @returns [Boolean] whether the delivery is approved.
			def approve?(form, length = nil)
				case @type
				when FIXED_TYPE
					return false unless FIXED_FORMS.include?(form)
			
					# An approved fixed length must match exactly, treating an empty response as length zero:
					if @length.nil?
						true
					else
						actual = form == EMPTY ? 0 : length
						actual == @length
					end
				when STREAM_TYPE
					STREAM_FORMS.include?(form)
				else
					false
				end
			end
			
			alias approve approve?
			
			# @returns [String] a human-readable description of the approved delivery.
			def to_s
				if @length.nil?
					@type.to_s
				else
					"#{@type} (#{@length} bytes)"
				end
			end
			
			# @returns [String] a human-readable representation of the delivery.
			def inspect
				"\#<#{self.class} #{self}>"
			end
		end
	end
end
