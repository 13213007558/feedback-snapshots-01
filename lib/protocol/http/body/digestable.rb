# frozen_string_literal: true

# Released under the MIT License.
# Copyright, 2020-2026, by Samuel Williams.

require_relative "receipt"
require_relative "wrapper"

require "digest/sha2"

module Protocol
	module HTTP
		module Body
			# Invokes a callback once the body has finished reading.
			#
			# A digest is only published when the body was read to the end and the stream terminated normally. If the consumer stops early, the source raises an error, or the declared length does not match the number of bytes delivered, the receipt is not successful and does not contain a digest.
			class Digestable < Wrapper
				include Receiptable
				
				# Wrap a message body with a callback. If the body is empty, the callback is not invoked, as there is no data to digest.
				#
				# @parameter message [Request | Response] the message body.
				# @parameter digest [Digest] the digest to use.
				# @parameter block [Proc] the callback to invoke when the body is closed.
				def self.wrap(message, digest = Digest::SHA256.new, &block)
					if body = message&.body and !body.empty?
						message.body = self.new(message.body, digest, block)
					end
				end
				
				# Initialize the digestable body with a callback.
				#
				# @parameter body [Readable] the body to wrap.
				# @parameter digest [Digest] the digest to use.
				# @parameter callback [Block] The callback is invoked when the digest is complete.
				def initialize(body, digest = Digest::SHA256.new, callback = nil)
					super(body)
					
					@digest = digest
					@callback = callback
					
					# Capture the declared length at wrap time, since the source may not report it consistently later:
					initialize_delivery(body.length, body.empty?)
				end
				
				# @attribute [Digest] digest the digest object.
				attr :digest
				
				# Generate an appropriate ETag for the digest, assuming it is complete. If you call this method before the body is fully read, the ETag will be incorrect.
				#
				# @parameter weak [Boolean] If true, the ETag is marked as weak.
				# @returns [String] the ETag.
				def etag(weak: false)
					if weak
						"W/\"#{digest.hexdigest}\""
					else
						"\"#{digest.hexdigest}\""
					end
				end
				
				# Read the body and update the digest.
				#
				# The terminal receipt is published when the body is closed, since only close can establish that the stream terminated normally.
				#
				# @returns [String | Nil] the next chunk of data, or nil if the body is fully read.
				def read
					if chunk = super
						delivered(chunk)
						@digest.update(chunk)
						
						return chunk
					else
						finished
						
						return nil
					end
				rescue => error
					failed(error)
					
					raise
				end
				
				# Close the body, forward the close to the source, and publish the terminal receipt.
				#
				# The receipt is published exactly once. An error raised by a receipt callback is recorded but does not change the original error or prevent the source from being closed.
				#
				# @parameter error [Exception | Nil] The error that caused this body to be closed, if any.
				def close(error = nil)
					close_error = nil
					
					begin
						super(error)
					rescue => close_error
						raise
					ensure
						closed!
						publish_delivery_receipt(error, close_error)
					end
				end
				
				# Convert the body to a hash suitable for serialization.
				#
				# @returns [Hash] The body as a hash.
				def as_json(...)
					super.merge(
						digest_class: @digest.class.name,
						callback: @callback&.to_s,
						bytes: @delivered_bytes,
						receipt: @receipt&.as_json,
					)
				end
				
				private
				
				# Publish the terminal receipt, if it has not been published yet.
				#
				# @parameter error [Exception | Nil] The error passed to close.
				# @parameter close_error [Exception | Nil] An error raised while closing the source.
				def publish_delivery_receipt(error, close_error)
					return @receipt if @receipt
					
					receipt = delivery_receipt(error, close_error)
					
					publish_receipt(receipt)
					
					# The callback is invoked after the receipt is published, so subscribers see it first. Any error it raises is recorded without affecting the receipt or the source close.
					if callback = @callback
						@callback = nil
						
						begin
							if callback.arity == 2
								callback.call(self, receipt)
							else
								callback.call(self)
							end
						rescue => callback_error
							@callback_error ||= callback_error
						end
					end
					
					return receipt
				end
				
				# The digest to include in a complete receipt.
				#
				# @returns [String] The hexadecimal digest.
				def delivery_digest
					@digest.hexdigest
				end
			end
		end
	end
end
