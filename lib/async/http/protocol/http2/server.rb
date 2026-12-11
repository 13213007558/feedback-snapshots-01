# frozen_string_literal: true

# Released under the MIT License.
# Copyright, 2018-2026, by Samuel Williams.

require_relative "connection"
require_relative "request"

require "async/barrier"
require "protocol/http2/server"

module Async
	module HTTP
		module Protocol
			module HTTP2
				# An HTTP/2 server connection that receives requests and sends responses.
				class Server < ::Protocol::HTTP2::Server
					include Connection
					
					# Initialize the HTTP/2 server with an IO stream.
					# @parameter stream [IO::Stream] The underlying stream.
					def initialize(stream)
						# Used by some generic methods in Connetion:
						@stream = stream
						
						framer = ::Protocol::HTTP2::Framer.new(stream)
						
						super(framer)
						
						@requests = Async::Queue.new
					end
					
					attr :requests
					
					# Accept a new stream from a client.
					# @parameter stream_id [Integer] The stream ID assigned by the client.
					def accept_stream(stream_id)
						super do
							Request::Stream.create(self, stream_id)
						end
					end
					
					# Close the server connection and stop accepting requests.
					def close(error = nil)
						@requests.close
						
						super
					end
					
					# Receive and process a HEADERS frame. Once a graceful GOAWAY has been sent, new streams are refused rather than processed.
					def receive_headers(frame)
						stream_id = frame.stream_id
						
						if goaway_sent? and stream_id > @goaway_sent and valid_remote_stream_id?(stream_id)
							# The peer started this stream after our GOAWAY cut-off (RFC 9113 §6.8). The header block must still be decoded to keep the HPACK decoder state synchronized with the peer's encoder, but the stream is refused so the request is not processed twice:
							decode_headers(frame.unpack)
							
							reset = ::Protocol::HTTP2::ResetStreamFrame.new(stream_id)
							reset.pack(::Protocol::HTTP2::REFUSED_STREAM)
							write_frame(reset)
						else
							super
						end
					end
					
					# Enumerate incoming requests, yielding each one for processing.
					# @yields {|request| ...} Each incoming request.
					# 	@parameter request [Request] The incoming HTTP/2 request.
					def each(task: Task.current)
						task.annotate("Reading #{version} requests for #{self.class}.")
						barrier = Async::Barrier.new(parent: task)
						draining = false
						
						begin
							# It's possible the connection has died before we get here...
							@requests.async(parent: barrier) do |task, request|
								task.annotate("Incoming request: #{request.method} #{request.path.inspect}.")
								
								response = nil
								
								task.defer_stop do
									response = yield(request)
								rescue
									# We need to close the stream if the user code blows up while generating a response:
									request.stream.send_reset_stream(::Protocol::HTTP2::INTERNAL_ERROR)
									
									raise
								else
									request.send_response(response)
									# If send response is successful, we clear it so that we don't close it below.
									response = nil
								ensure
									# If some failure occurs and we didn't send the response correctly, ensure that it's closed:
									response&.close
								end
							end
							
							# Requests are processed until the queue is closed, which happens when the connection is closed:
							barrier.wait
						rescue Async::Cancel
							# The server is shutting down: tell the peer not to start any new streams, then keep processing the requests it already accepted until they are done:
							send_goaway unless closed?
							
							unless draining
								draining = true
								
								# Continue consuming the queue until it is closed by the drained connection closing below:
								retry
							end
							
							raise
						end
					ensure
						barrier&.stop
					end
				end
			end
		end
	end
end
