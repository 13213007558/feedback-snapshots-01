# frozen_string_literal: true

# Released under the MIT License.
# Copyright, 2026, by Samuel Williams.

require "protocol/http/body/wrapper"

require_relative "../adapter/diagnostics"

module Protocol
	module Rack
		module Body
			# A passive, transparent wrapper that records diagnostics while a response body is
			# consumed, without changing what the client receives.
			#
			# The wrapper delegates every transport-relevant method to the wrapped body unchanged.
			# It only intercepts {#read} and {#close} to count chunks/bytes and to determine the
			# stage at which the body ended. It never stores chunk content and never holds the
			# underlying stream, so an external recorder only ever sees primitive diagnostics.
			class Observing < ::Protocol::HTTP::Body::Wrapper
				# Wrap a body with the given diagnostics.
				#
				# @parameter body [Protocol::HTTP::Body::Readable] The body to observe.
				# @parameter diagnostics [Protocol::Rack::Adapter::Diagnostics] The diagnostics sink.
				# @returns [Observing]
				def self.wrap(body, diagnostics)
					self.new(body, diagnostics)
				end
				
				# @parameter body [Protocol::HTTP::Body::Readable] The body to observe.
				# @parameter diagnostics [Protocol::Rack::Adapter::Diagnostics] The diagnostics sink.
				def initialize(body, diagnostics)
					super(body)
					
					@diagnostics = diagnostics
					@eof = false
					@closed = false
					@close_count = 0
				end
				
				# @returns [Integer] The number of times {#close} has been invoked.
				attr :close_count
				
				# Preserve the streaming preference of the wrapped body so streaming responses are
				# still delivered through {#call} rather than being forced through {#read}.
				#
				# @returns [Boolean]
				def stream?
					@body.stream?
				end
				
				# Read the next chunk, recording the read without modifying the chunk.
				#
				# @returns [String | Nil] The untouched chunk, or `nil` at end-of-stream.
				def read
					chunk = @body.read
					
					if chunk.nil?
						@eof = true
					else
						@diagnostics.record_read(chunk)
					end
					
					return chunk
				rescue => error
					# Record the failure stage and ensure the wrapped body is released:
					close(error)
					raise
				end
				
				# Close the wrapped body, finalizing the diagnostics with a stage-only result.
				#
				# Every invocation is counted and forwarded to the wrapped body's own idempotent
				# `close`, but the recorder callback is invoked exactly once on the first close.
				#
				# @parameter error [Exception | Nil] The error that caused the close, if any.
				def close(error = nil)
					@close_count += 1

					unless @closed
						@closed = true
						@diagnostics.finalize!(close_count: @close_count, error: error, eof: @eof)
					end

					super
				end
			end
		end
	end
end
