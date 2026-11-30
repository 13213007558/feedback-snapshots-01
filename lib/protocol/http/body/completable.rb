# frozen_string_literal: true

# Released under the MIT License.
# Copyright, 2019-2026, by Samuel Williams.

require_relative "receipt"
require_relative "wrapper"

module Protocol
	module HTTP
		module Body
			# Invokes a callback once the body has completed, either successfully or due to an error.
			#
			# Completion is only reported as successful when the body was read to the end and the stream terminated normally. A body abandoned by the consumer, a body whose source raised an error, and a body whose declared length did not match the number of bytes delivered are reported distinctly.
			class Completable < Wrapper
				include Receiptable
				
				# Wrap a message body with a callback. If the body is empty, the callback is invoked immediately.
				#
				# @parameter message [Request | Response] the message body.
				# @parameter block [Proc] the callback to invoke when the body is closed.
				def self.wrap(message, &block)
					if body = message&.body and !body.empty?
						message.body = self.new(message.body, block)
					else
						yield
					end
				end
				
				# Initialize the completable body with a callback.
				#
				# @parameter body [Readable] the body to wrap.
				# @parameter callback [Proc] the callback to invoke when the body is closed.
				def initialize(body, callback)
					super(body)
					
					@callback = callback
					
					# Capture the declared length at wrap time, since the source may not report it consistently later:
					initialize_delivery(body.length, body.empty?)
				end
				
				# @returns [Boolean] completable bodies are not rewindable.
				def rewindable?
					false
				end
				
				# Rewind the body, is not supported.
				def rewind
					false
				end
				
				# Read the body and track how many bytes were delivered.
				#
				# @returns [String | Nil] the next chunk of data, or nil if the body is fully read.
				def read
					if chunk = super
						delivered(chunk)
						
						return chunk
					else
						finished
						
						return nil
					end
				rescue => error
					failed(error)
					
					raise
				end
				
				# Close the body, forward the close to the source, and invoke the callback exactly once.
				#
				# The callback receives `nil` when the body completed successfully, or the error otherwise. Completion is only successful when the body was read to the end and the declared length, if known, was delivered.
				#
				# An error raised by the callback is recorded but does not change the original error or prevent the source from being closed.
				#
				# @parameter error [Exception | Nil] The error that caused this body to be closed, if any.
				def close(error = nil)
					# Invoke the callback before closing the source, so that nested completable bodies report in the order they were closed. Any error raised by the callback is recorded but never prevents the source from being closed.
					invoke_completion_callback(error)
					
					close_error = nil
					
					begin
						super(error)
					rescue => close_error
						raise
					ensure
						closed!
						publish_completion_receipt(error, close_error)
					end
				end
				
				# Convert the body to a hash suitable for serialization.
				#
				# @returns [Hash] The body as a hash.
				def as_json(...)
					super.merge(
						callback: @callback&.to_s,
						bytes: @delivered_bytes,
						receipt: @receipt&.as_json,
					)
				end
				
				# Inspect the completable body.
				#
				# @returns [String] a string representation of the completable body.
				def inspect
					callback_status = @callback ? "callback pending" : "callback completed"
					return "#{super} | #<#{self.class} #{callback_status}>"
				end
				
				private
				
				# Invoke the completion callback, if it has not been invoked yet.
				#
				# @parameter error [Exception | Nil] The error passed to close.
				def invoke_completion_callback(error)
					if callback = @callback
						@callback = nil
						
						begin
							callback.call(error)
						rescue => callback_error
							@callback_error ||= callback_error
						end
					end
				end
				
				# Publish the terminal receipt, if it has not been published yet.
				#
				# @parameter error [Exception | Nil] The error passed to close.
				# @parameter close_error [Exception | Nil] An error raised while closing the source.
				def publish_completion_receipt(error, close_error)
					return @receipt if @receipt
					
					return publish_receipt(delivery_receipt(error, close_error))
				end
			end
		end
	end
end
