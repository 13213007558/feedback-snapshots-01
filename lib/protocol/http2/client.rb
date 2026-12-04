# frozen_string_literal: true

# Released under the MIT License.
# Copyright, 2019-2025, by Samuel Williams.

require_relative "connection"

module Protocol
	module HTTP2
		# Represents an HTTP/2 client connection.
		# Manages client-side protocol semantics including stream ID allocation,
		# connection preface handling, and push promise processing.
		class Client < Connection
			# Initialize a new HTTP/2 client connection.
			# @parameter framer [Framer] The frame handler for reading/writing HTTP/2 frames.
			# @parameter push_limit [Integer | Nil] The maximum number of pushed streams that may be
			#   reserved at once. This bounds the memory used by pushes the application has not yet
			#   accepted; `nil` leaves pushes unbounded. Normal request capacity is unaffected.
			def initialize(framer, push_limit: nil)
				super(framer, 1, push_limit: push_limit)
			end
			
			# Check if the given stream ID represents a locally-initiated stream.
			# Client streams have odd numbered IDs.
			# @parameter id [Integer] The stream ID to check.
			# @returns [bool] True if the stream ID is locally-initiated.
			def local_stream_id?(id)
				id.odd?
			end
			
			# Check if the given stream ID represents a remotely-initiated stream.
			# Server streams have even numbered IDs.
			# @parameter id [Integer] The stream ID to check.
			# @returns [bool] True if the stream ID is remotely-initiated.
			def remote_stream_id?(id)
				id.even?
			end
			
			# Check if the given stream ID is valid for remote initiation.
			# Server-initiated streams must have even numbered IDs.
			# @parameter stream_id [Integer] The stream ID to validate.
			# @returns [bool] True if the stream ID is valid for remote initiation.
			def valid_remote_stream_id?(stream_id)
				stream_id.even?
			end
			
			# Send the HTTP/2 connection preface and initial settings.
			# This must be called once when the connection is first established.
			# @parameter settings [Array] Optional settings to send with the connection preface.
			# @raises [ProtocolError] If called when not in the new state.
			# @yields Allows custom processing during preface exchange.
			def send_connection_preface(settings = [])
				if @state == :new
					@framer.write_connection_preface
					
					send_settings(settings)
					
					yield if block_given?
					
					read_frame do |frame|
						unless frame.is_a? SettingsFrame
							raise ProtocolError, "First frame must be #{SettingsFrame}, but got #{frame.class}"
						end
					end
				else
					raise ProtocolError, "Cannot send connection preface in state #{@state}"
				end
			end
			
			# Clients cannot create push promise streams.
			# @raises [ProtocolError] Always, as clients cannot initiate push promises.
			def create_push_promise_stream
				raise ProtocolError, "Cannot create push promises from client!"
			end
			
			# Process a push promise frame received from the server.
			#
			# If accepting the push would exceed this connection's bounded push limit, no stream is
			# created and the promised stream is refused with a stream-level RST_STREAM
			# (REFUSED_STREAM). The header block is still decoded first so the shared HPACK context
			# stays synchronized, and the connection itself remains usable. In that case `nil` is
			# returned instead of the accepted `[stream, headers]` pair.
			#
			# @parameter frame [PushPromiseFrame] The push promise frame to process.
			# @returns [Array(Stream, Hash) | Nil] The promised stream and request headers, or nil if no associated stream or the push was refused.
			def receive_push_promise(frame)
				if frame.stream_id == 0
					raise ProtocolError, "Cannot receive headers for stream 0!"
				end

				if stream = @streams[frame.stream_id]
					# This is almost certainly invalid:
					begin
						promised_stream, request_headers = stream.receive_push_promise(frame)
					rescue PushLimitExceeded
						# The push was never accepted, so refuse the promised stream and keep going:
						refuse_push_promise_stream(frame)

						return nil
					end

					return promised_stream, request_headers
				end
			end

			# Refuse a pushed stream that could not be reserved without creating a local stream.
			#
			# The header block has already been decoded by {Stream#receive_push_promise} before the
			# reservation failed, so the shared HPACK context is already synchronized; only the
			# promised stream id is needed here to address the RST_STREAM frame.
			#
			# @parameter frame [PushPromiseFrame] The push promise frame being refused.
			private def refuse_push_promise_stream(frame)
				promised_stream_id, _data = frame.unpack

				reset_frame = ResetStreamFrame.new(promised_stream_id)
				reset_frame.pack(REFUSED_STREAM)

				write_frame(reset_frame)
			end
		end
	end
end
