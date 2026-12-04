# frozen_string_literal: true

# Released under the MIT License.
# Copyright, 2026, by Samuel Williams.

require "async/condition"
require "async/semaphore"
require "async/task"

require_relative "connection"
require_relative "error"

module Async
	module WebSocket
		# Raised when the {Handoff} contract is used incorrectly, e.g. reading business
		# data before the connection has been accepted, or accepting/rejecting a
		# handoff more than once.
		class HandoffError < Error
		end
		
		# A server connection whose frame writes are serialized and flushed as whole
		# frames. The handoff pump may answer control frames while the application task
		# writes business frames, so a single lock covers every frame (including the
		# automatic pong/close replies).
		class HandoffConnection < Connection
			def initialize(framer, protocol = nil, **options)
				super(framer, protocol, **options)
				
				@write_lock = Async::Semaphore.new(1)
			end
			
			def write_frame(frame)
				@write_lock.acquire do
					super(frame)
					
					# Some streams (e.g. `IO::Stream`) buffer small writes; make sure every
					# frame reaches the peer promptly, including control replies produced by
					# the pump.
					flush
				end
			end
		end
		
		# An explicit handoff contract for a server-side WebSocket connection that is
		# delivered either by an HTTP/1.1 upgrade (`101 Switching Protocols`) or by an
		# HTTP/2 extended CONNECT (`200`).
		#
		# The gateway completes the HTTP exchange and hands the raw WebSocket stream to
		# the upper layer before the application handler is ready to process business
		# data. For example, loading project configuration may take some time. A
		# {Handoff} owns the frame reader for the duration of that pause and enforces a
		# strict delivery boundary:
		#
		# - Control frames (`ping`, `pong`, `close`) are applied to the protocol
		#   connection immediately. Pings are answered with pongs and a received close
		#   frame drives the closing handshake, even while the handoff is still pending.
		# - Complete business messages (text or binary, including fragmented ones) are
		#   buffered in arrival order.
		# - Buffered business data is delivered to the handler exactly once, and only
		#   after {#accept} transfers the connection to the handler.
		# - If the application rejects the connection ({#reject}) or configuration
		#   loading fails, the buffer is discarded and the early data is never exposed
		#   to a handler that has not accepted the handoff.
		#
		# {Handoff} implements the same read/write interface as {Connection}, so the
		# accepted block can be written exactly like a normal WebSocket handler:
		#
		# @example
		# 	Async::WebSocket::Adapters::HTTP.open(request, handler: Async::WebSocket::Handoff) do |handoff|
		# 		handoff.on_close = ->(code, reason) { logger.info("peer closed", code: code, reason: reason) }
		#
		# 		begin
		# 			configuration = Project::Configuration.load(request)
		# 		rescue => error
		# 			handoff.reject(Async::WebSocket::Error::INTERNAL_ERROR, "configuration load failed")
		# 		else
		# 			handoff.accept do |connection|
		# 				while message = connection.read
		# 					connection.write(message)
		# 				end
		# 			end
		# 		end
		# 	end
		#
		# The same contract is used for both delivery transports because
		# {Adapters::HTTP.open} selects {UpgradeResponse} (HTTP/1) or
		# {ConnectResponse} (HTTP/2) before constructing the handler.
		class Handoff
			# Build a handoff around a freshly established WebSocket framer. This is the
			# `handler:` interface expected by {Adapters::HTTP.open}.
			#
			# @parameter framer [Protocol::WebSocket::Framer] The framer for the hijacked stream.
			# @parameter protocol [String | Nil] The negotiated sub-protocol.
			# @parameter extensions [Protocol::WebSocket::Extensions | Nil] The negotiated extensions.
			# @parameter options [Hash] Additional options forwarded to {HandoffConnection}.
			# @returns [Handoff] The pending handoff.
			def self.call(framer, protocol = [], extensions = nil, **options)
				connection = HandoffConnection.call(framer, protocol, extensions, **options)
				
				self.new(connection)
			end
			
			# Wrap an established server connection in a handoff and start the background
			# frame pump.
			#
			# @parameter connection [HandoffConnection] The established WebSocket connection.
			# @parameter parent [Async::Task] The task which owns the hijacked exchange.
			def initialize(connection, parent: Async::Task.current)
				@connection = connection
				@parent = parent
				
				# `:pending` -> `:accepted` or `:rejected`.
				@state = :pending
				@closed = false
				
				# Complete business messages waiting for the handler, in arrival order.
				@buffer = []
				@condition = Async::Condition.new
				@finished = false
				
				# Observations from the protocol layer:
				@close_code = nil
				@close_reason = nil
				@error = nil
				@on_close = nil
				
				# The pump is the single reader of the underlying framer. It keeps control
				# frames moving while the application loads configuration.
				@pump = @parent.async(annotation: "Async::WebSocket::Handoff pump") do
					pump
				end
			end
			
			# @attribute [HandoffConnection] The underlying protocol connection.
			attr :connection
			
			# @attribute [Integer | Nil] The close code reported by the peer's close frame, if any.
			attr_reader :close_code
			
			# @attribute [String | Nil] The close reason reported by the peer's close frame, if any.
			attr_reader :close_reason
			
			# @attribute [Exception | Nil] The error which terminated the frame pump, if any.
			attr_reader :error
			
			# @attribute [Proc | Nil] Invoked with `(code, reason)` when a close frame is received.
			attr_accessor :on_close
			
			# @returns [String | Nil] The negotiated sub-protocol.
			def protocol
				@connection.protocol
			end
			
			# @returns [Symbol] The current handoff state: `:pending`, `:accepted` or `:rejected`.
			def state
				@state
			end
			
			# @returns [Boolean] Whether the handler has not taken over yet.
			def pending?
				@state == :pending
			end
			
			# @returns [Boolean] Whether the handoff was accepted by the application.
			def accepted?
				@state == :accepted
			end
			
			# @returns [Boolean] Whether the handoff was rejected by the application.
			def rejected?
				@state == :rejected
			end
			
			# @returns [Boolean] Whether the underlying connection has been closed.
			def closed?
				@closed || @connection.closed?
			end
			
			# @returns [Boolean] Whether the frame pump has reached end of stream.
			def finished?
				@finished
			end
			
			# @returns [Integer] The number of complete business messages currently buffered
			# and waiting for an accepted handler.
			def buffered_count
				@buffer.size
			end
			
			# Accept the handoff and transfer business data delivery to the handler.
			#
			# Buffered messages become readable first, in arrival order, followed by every
			# message that arrives afterwards. Each message is delivered exactly once.
			#
			# @yield [Handoff] The handoff itself, as a connection-like read/write interface.
			# @returns [Handoff] Itself when no block is given.
			# @raises [HandoffError] If the handoff was already accepted or rejected.
			def accept(&block)
				unless @state == :pending
					raise HandoffError, "Cannot accept handoff in state #{@state.inspect}!"
				end
				
				@state = :accepted
				
				return self unless block_given?
				
				begin
					yield self
				ensure
					close
				end
			end
			
			# Reject the connection before the handler takes over. The buffered early
			# business data is discarded and never delivered; a close frame with the given
			# code and reason is sent to the peer and the stream is torn down.
			#
			# @parameter code [Integer] The WebSocket close code to send.
			# @parameter reason [String] The close reason to send.
			# @returns [Nil]
			# @raises [HandoffError] If the handoff was already accepted or rejected.
			def reject(code = Error::POLICY_VIOLATION, reason = "")
				unless @state == :pending
					raise HandoffError, "Cannot reject handoff in state #{@state.inspect}!"
				end
				
				@state = :rejected
				
				# Early data must never reach a handler that never accepted the handoff:
				@buffer.clear
				@condition.signal
				
				close(code, reason)
				
				return nil
			end
			
			# Read the next business message. Buffered messages are returned first in
			# arrival order, and every message is shifted exactly once.
			#
			# @returns [Protocol::WebSocket::Message | Nil] The next message, or `nil` once
			#   the peer has closed and all buffered messages have been delivered.
			# @raises [HandoffError] If the handoff has not been accepted yet.
			def read
				unless @state == :accepted
					raise HandoffError, "Cannot read business data in state #{@state.inspect}; accept the handoff first!"
				end
				
				while @buffer.empty?
					return nil if @finished
					
					@condition.wait
				end
				
				@buffer.shift
			end
			
			# Write a message (or string) to the connection.
			def write(message, **options)
				@connection.write(message, **options)
			end
			
			# Send a text frame.
			def send_text(...)
				@connection.send_text(...)
			end
			
			# Send a binary frame.
			def send_binary(...)
				@connection.send_binary(...)
			end
			
			# Send a ping frame.
			def send_ping(...)
				@connection.send_ping(...)
			end
			
			# Send a pong frame.
			def send_pong(...)
				@connection.send_pong(...)
			end
			
			# Send a close frame with the specified code and reason.
			def send_close(...)
				@connection.send_close(...)
			end
			
			# Flush pending writes.
			def flush
				@connection.flush
			end
			
			# Close the connection. This is idempotent and is also invoked automatically
			# when an `#accept` block returns or the adapter hijack block finishes.
			#
			# @parameter code [Integer] The close code to send if the protocol is still open.
			# @parameter reason [String] The close reason to send.
			def close(code = Error::NO_ERROR, reason = "")
				return self if @closed
				
				@closed = true
				@condition.signal
				
				# Send the closing frame (with the requested code/reason) and tear down the
				# stream first; this unblocks the pump's read. The pump is only cancelled as
				# a best-effort fallback afterwards.
				@connection.close(code, reason)
				
				if @pump&.alive? && !@pump.current?
					@pump.stop
				end
				
				return self
			end
			
			def inspect
				"#<#{self.class} state=#{@state} buffered=#{@buffer.size} close=#{@close_code.inspect}>"
			end
			
			private
			
			# Read frames for the lifetime of the connection. Control frames are applied by
			# the protocol connection (automatic pong/close replies); complete data
			# messages are queued for the accepted handler.
			def pump
				loop do
					frame = @connection.read_frame do |received|
						observe_control_frame(received)
					end

					break if frame.nil?

					# The locked connection flushes each written frame, but a received frame
					# may have triggered a reply through a path that already flushed; this is
					# a cheap no-op when there is nothing buffered.
					@connection.flush

					queue_completed_message
				end
			rescue Protocol::WebSocket::ClosedError => error
				# The peer closed with a non-normal code; the close code/reason were recorded
				# by {#observe_control_frame} before the protocol raised.
				@error = error
			rescue EOFError, IOError, SystemCallError, Protocol::WebSocket::Error => error
				@error = error
			ensure
				@finished = true
				@condition.signal
			end
			
			# Record close frames and notify the observer. The block passed to
			# {Connection#read_frame} runs before the frame is applied to the connection.
			def observe_control_frame(frame)
				return unless frame.is_a?(Protocol::WebSocket::CloseFrame)
				
				code, reason = frame.unpack
				
				@close_code = code
				@close_reason = reason
				
				@on_close&.call(code, reason)
			end
			
			# Assemble a complete message from the connection's frame buffer and enqueue
			# it in arrival order.
			def queue_completed_message
				frames = @connection.frames
				return unless frames.last&.finished?
				
				@connection.frames = []
				
				buffer = @connection.reader.unpack_frames(frames)
				message = frames.first.read_message(buffer)
				
				# If the handoff was rejected while the frame was in flight, discard the data
				# rather than buffering it for a handler that will never accept:
				return if @state == :rejected
				
				@buffer << message
				@condition.signal
			end
		end
	end
end
