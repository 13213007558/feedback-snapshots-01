# frozen_string_literal: true

# Released under the MIT License.
# Copyright, 2026, by Samuel Williams.

require "protocol/http/headers"

module Protocol
	module HTTP1
		# Tracks the progress of the trailing header section while a chunked response is being written.
		#
		# A trailer field such as an integrity `digest` can only be computed once the whole body has been seen, but it is not delivered until the terminal chunk and the trailer section have actually been flushed to the peer. A write can fail at any point in between. This class records which phase the sender reached so that callers can distinguish:
		#
		# - {READY}: the trailer fields have been accepted (the digest is computed) but writing the terminal section has not started.
		# - {WRITING}: the terminal chunk and trailer fields are being written, but they have not all been flushed.
		# - {COMPLETE}: the complete trailer section, including its terminating blank line, has been flushed together with the response.
		#
		# Only the names of fields whose header policy permits them to appear in a trailer are retained. Field values (which may carry sensitive material such as a digest) are never stored here.
		class Trailer
			# The trailer fields have been accepted, but the terminal section has not started being written.
			READY = :ready
			
			# Writing the terminal chunk and trailer fields has started, but the section has not been fully flushed.
			WRITING = :writing
			
			# The complete trailer section has been flushed to the peer with the response.
			COMPLETE = :complete
			
			# Build a tracker for the given trailer fields.
			#
			# Only field names whose {Protocol::HTTP::Headers::POLICY} allows them in a trailer are kept; everything else is discarded from the public tracking.
			#
			# @parameter trailers [Hash | Nil] the trailer fields the sender intends to write.
			# @returns [Trailer | Nil] a tracker, or `nil` if no permitted fields were given.
			def self.build(trailers)
				return nil if trailers.nil? or trailers.empty?
				
				names = trailers.each_key.filter_map do |name|
					name = name.to_s.downcase
					policy = Protocol::HTTP::Headers::POLICY[name]
					
					name if policy and policy.trailer?
				end.uniq
				
				return nil if names.empty?
				
				return new(names)
			end
			
			# Initialize the tracker with the given permitted field names.
			#
			# @parameter names [Array<String>] the permitted trailer field names.
			# @parameter state [Symbol] the initial state, defaults to {READY}.
			def initialize(names, state: READY)
				@names = names
				@state = state
				@error = nil
			end
			
			# @attribute [Array<String>] the permitted field names that will be written as trailers.
			attr :names
			
			# @attribute [Symbol] one of {READY}, {WRITING}, or {COMPLETE}.
			attr_reader :state
			
			# @attribute [Exception | Nil] the write error that prevented completion, if any.
			attr_reader :error
			
			# @returns [Boolean] whether the digest is computed but the terminal section has not been written.
			def ready?
				@state == READY
			end
			
			# @returns [Boolean] whether writing the terminal section has started but not completed.
			def writing?
				@state == WRITING
			end
			
			# @returns [Boolean] whether the full trailer section has been flushed with the response.
			def complete?
				@state == COMPLETE
			end
			
			# @returns [Boolean] whether a write error prevented the trailer from completing.
			def failed?
				!@error.nil?
			end
			
			# Mark that writing the terminal chunk and trailer fields has started.
			#
			# A completed trailer is not moved backwards.
			def start!
				@state = WRITING unless @state == COMPLETE
				
				return self
			end
			
			# Mark that the complete trailer section has been flushed to the peer.
			def complete!
				@state = COMPLETE
				@error = nil
				
				return self
			end
			
			# Record a write failure.
			#
			# The phase in which the failure occurred is preserved, and a completed trailer is not retroactively marked as failed.
			#
			# @parameter error [Exception] the error raised while writing.
			def fail!(error)
				unless @state == COMPLETE
					@error = error
				end
				
				return self
			end
			
			# @returns [Hash] a representation suitable for logging and tracing, containing only permitted field names.
			def as_json(*)
				{
					names: @names,
					state: @state,
					complete: @state == COMPLETE,
					failed: failed?
				}
			end
		end
	end
end
