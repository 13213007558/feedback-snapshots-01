# frozen_string_literal: true

# Released under the MIT License.
# Copyright, 2026, by Samuel Williams.

module Protocol
	module HTTP
		module Body
			# Describes the final delivery state of a body.
			#
			# A receipt is published at most once, when the body reaches a terminal state. It distinguishes a body which was read to its normal end from one which was abandoned by the consumer, one which failed while reading, and one whose declared length did not match the number of bytes delivered.
			class Receipt
				# The body was read to the end and terminated normally.
				COMPLETE = :complete
				
				# The consumer closed the body before reaching the end.
				ABANDONED = :abandoned
				
				# Reading the body raised an error.
				FAILED = :failed
				
				# The body ended normally, but the number of bytes delivered did not match the declared length.
				MISMATCH = :mismatch
				
				# Initialize a new receipt.
				#
				# @parameter status [Symbol] The terminal status of the body.
				# @parameter digest [String | Nil] The hexadecimal digest, available only when the status is {COMPLETE}.
				# @parameter bytes [Integer] The number of bytes delivered to the consumer.
				# @parameter length [Integer | Nil] The declared length of the body, if known.
				# @parameter error [Exception | Nil] The error which caused the body to fail, if any.
				def initialize(status, digest: nil, bytes: 0, length: nil, error: nil)
					@status = status
					@digest = digest
					@bytes = bytes
					@length = length
					@error = error
				end
				
				# @attribute [Symbol] The terminal status of the body.
				attr :status
				
				# @attribute [String | Nil] The hexadecimal digest, available only when the status is {COMPLETE}.
				attr :digest
				
				# @attribute [Integer] The number of bytes delivered to the consumer.
				attr :bytes
				
				# @attribute [Integer | Nil] The declared length of the body, if known.
				attr :length
				
				# @attribute [Exception | Nil] The error which caused the body to fail, if any.
				attr :error
				
				# Whether the body was read to the end and terminated normally.
				#
				# Only a complete receipt carries a digest.
				#
				# @returns [Boolean] Whether the body completed successfully.
				def complete?
					@status == COMPLETE
				end
				
				alias success? complete?
				
				# Whether the body did not complete successfully.
				#
				# @returns [Boolean] Whether the receipt describes an incomplete delivery.
				def incomplete?
					!complete?
				end
				
				# Whether the consumer closed the body before reaching the end.
				#
				# @returns [Boolean] Whether the body was abandoned.
				def abandoned?
					@status == ABANDONED
				end
				
				alias truncated? abandoned?
				
				# Whether reading the body raised an error.
				#
				# @returns [Boolean] Whether the body failed.
				def failed?
					@status == FAILED
				end
				
				# Whether the body ended normally with a length that did not match the declared length.
				#
				# @returns [Boolean] Whether the body length was inconsistent.
				def mismatch?
					@status == MISMATCH
				end
				
				alias length_mismatch? mismatch?
				
				# Compare two receipts.
				#
				# @parameter other [Object] The object to compare with.
				# @returns [Boolean] Whether the receipts describe the same delivery state.
				def ==(other)
					other.is_a?(Receipt) and to_h == other.to_h
				end
				
				# Compute a hash code consistent with {#==}.
				#
				# @returns [Integer] The hash code.
				def hash
					[Receipt, @status, @digest, @bytes, @length, @error].hash
				end
				
				# Convert the receipt to a hash.
				#
				# @returns [Hash] The receipt as a hash.
				def to_h
					{
						status: @status,
						digest: @digest,
						bytes: @bytes,
						length: @length,
						error: @error,
					}
				end
				
				# Convert the receipt to a hash suitable for serialization.
				#
				# @returns [Hash] The receipt as a hash.
				def as_json(...)
					{
						status: @status,
						digest: @digest,
						bytes: @bytes,
						length: @length,
						error: @error&.message,
					}
				end
				
				# Convert the receipt to JSON.
				#
				# @returns [String] The receipt as JSON.
				def to_json(...)
					as_json.to_json(...)
				end
				
				# Convert the receipt to a string.
				#
				# @returns [String] A short description of the receipt.
				def to_s
					description = "#{@status} #{@bytes} bytes"
					description << " of #{@length}" if @length
					description << " (#{@error.class}: #{@error.message})" if @error
					
					return description
				end
				
				# Inspect the receipt.
				#
				# @returns [String] A string representation of the receipt.
				def inspect
					"#<#{self.class} #{self}>"
				end
			end
			
			# Tracks how many bytes a body delivers and whether it has been finished, abandoned, or failed, and publishes a terminal {Receipt} exactly once.
			#
			# The including class should invoke {#initialize_delivery} from its initializer, and pass the body's declared length (if any).
			module Receiptable
				# Initialize the delivery tracking state. Call this from the body's initializer.
				#
				# @parameter length [Integer | Nil] The declared length of the body, if known.
				# @parameter initially_empty [Boolean] Whether the body was empty at the time it was wrapped.
				def initialize_delivery(length = nil, initially_empty = false)
					@receipt = nil
					@receipt_subscribers = nil
					@callback_error = nil
					@closed = false
					
					@delivered_bytes = 0
					@started = false
					@finished = false
					@read_error = nil
					
					@declared_length = length
					@initially_empty = initially_empty
				end
				
				# Whether {#close} has been invoked.
				#
				# @returns [Boolean] Whether the body has been closed.
				def closed?
					@closed
				end
				
				# Subscribe to the terminal delivery state.
				#
				# If the body has already reached a terminal state, the block is invoked immediately.
				#
				# Subscriber errors are recorded but do not affect the original error or resource release.
				#
				# @yields {|receipt| ...} The block to invoke with the terminal receipt.
				# 	@parameter receipt [Receipt] The terminal receipt.
				# @returns [Self] The body.
				def subscribe(&block)
					return self unless block
					
					if @receipt
						invoke_receipt_subscriber(block, @receipt)
					else
						(@receipt_subscribers ||= []) << block
					end
					
					return self
				end
				
				# The terminal receipt, if the body has reached a terminal state.
				#
				# @returns [Receipt | Nil] The terminal receipt.
				def receipt
					@receipt
				end
				
				# The first error raised by a receipt subscriber or completion callback, if any.
				#
				# @returns [Exception | Nil] The subscriber error.
				def callback_error
					@callback_error
				end
				
				# The number of bytes delivered to the consumer so far.
				#
				# @returns [Integer] The delivered bytes.
				def bytes
					@delivered_bytes
				end
				
				# @attribute [Integer] The number of bytes delivered to the consumer so far.
				attr :delivered_bytes
				
				# Record that a chunk was delivered to the consumer.
				#
				# @parameter chunk [String] The chunk which was delivered.
				def delivered(chunk)
					@started = true
					@delivered_bytes += chunk.bytesize
					
					return chunk
				end
				
				# Record that the source signalled end-of-stream.
				def finished
					@started = true
					@finished = true
				end
				
				# Record that reading the source raised an error.
				#
				# @parameter error [Exception] The error raised while reading.
				def failed(error)
					@started = true
					@read_error ||= error
				end
				
				# Determine the terminal receipt for the current delivery state.
				#
				# @parameter error [Exception | Nil] The error passed to close.
				# @parameter close_error [Exception | Nil] An error raised while closing the source.
				# @returns [Receipt] The terminal receipt.
				def delivery_receipt(error = nil, close_error = nil)
					if @receipt
						return @receipt
					elsif read_error = @read_error
						Receipt.new(Receipt::FAILED, bytes: @delivered_bytes, length: @declared_length, error: read_error)
					elsif error or close_error
						Receipt.new(Receipt::FAILED, bytes: @delivered_bytes, length: @declared_length, error: error || close_error)
					elsif @finished or (@started == false and @initially_empty)
						if @declared_length and @delivered_bytes != @declared_length
							Receipt.new(Receipt::MISMATCH, bytes: @delivered_bytes, length: @declared_length)
						else
							Receipt.new(Receipt::COMPLETE, digest: delivery_digest, bytes: @delivered_bytes, length: @declared_length)
						end
					else
						Receipt.new(Receipt::ABANDONED, bytes: @delivered_bytes, length: @declared_length)
					end
				end
				
				private
				
				# The digest to include in a complete receipt. The default is `nil`; {Digestable} overrides this.
				#
				# @returns [String | Nil] The hexadecimal digest.
				def delivery_digest
					nil
				end
				
				# Record that a close has begun. This is called even when closing the source raises an error.
				def closed!
					@closed = true
				end
				
				# Publish a receipt exactly once.
				#
				# @parameter receipt [Receipt] The receipt to publish.
				# @returns [Receipt] The published receipt.
				def publish_receipt(receipt)
					return @receipt if @receipt
					
					@receipt = receipt
					
					subscribers = @receipt_subscribers
					@receipt_subscribers = nil
					
					subscribers&.each do |subscriber|
						invoke_receipt_subscriber(subscriber, receipt)
					end
					
					return @receipt
				end
				
				# Invoke a subscriber, capturing any error it raises.
				#
				# @parameter subscriber [Proc] The subscriber to invoke.
				# @parameter receipt [Receipt] The receipt to pass to the subscriber.
				def invoke_receipt_subscriber(subscriber, receipt)
					subscriber.call(receipt)
				rescue => error
					@callback_error ||= error
				end
			end
		end
	end
end
