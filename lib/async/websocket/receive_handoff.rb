# frozen_string_literal: true

# Released under the MIT License.
# Copyright, 2026, by Samuel Williams.

require_relative "error"

module Async
	module WebSocket
		# Raised when the receive readership is transferred or used outside
		# the receive-handoff lifecycle.
		class ReadershipError < Error
		end

		# A temporary, revocable lease on the receive side of a {Connection}.
		#
		# A lease is the single reader of a WebSocket session while a diagnostic
		# tool is inspecting incoming traffic. It grants only the ability to read
		# complete messages and observe the session state. It does not grant the
		# ability to send frames, close the connection, or return the underlying
		# HTTP connection to the connection pool: those responsibilities remain
		# with the owning {Connection} and its original lifecycle.
		#
		# While a lease is active, the owning connection's {Connection#read} raises
		# {ReadershipError}, and a second handoff is rejected. Every frame consumed
		# through the lease passes through the normal protocol dispatch, so control
		# frames are still handled by the connection: incoming pings are answered
		# with pongs and incoming close frames drive the session into the closed
		# state.
		#
		# The preferred way to obtain a lease is the block form of
		# {Connection#receive_handoff}, which returns the read right automatically
		# when the diagnostic block finishes:
		#
		#     connection.receive_handoff do |diagnostic|
		#       message = diagnostic.read
		#       diagnose(message)
		#     end
		#
		# For explicit lifecycle control, create a lease and return it yourself:
		#
		#     lease = connection.receive_handoff
		#     begin
		#       message = lease.read
		#     ensure
		#       lease.return!
		#     end
		class ReceiveLease
			# @parameter connection [Connection] The owning connection.
			def initialize(connection)
				@connection = connection
				@active = true
			end

			# Whether this lease currently holds the read right.
			#
			# @returns [Boolean] `true` until {#return!} is called (or the
			#   enclosing `receive_handoff` block exits).
			def active?
				@active
			end

			# Read the next complete message from the borrowed session.
			#
			# Frames are processed exactly as on the owning connection, including
			# automatic pong replies for incoming pings and close-frame handling.
			#
			# @parameter options [Hash] Options forwarded to the message unpacker.
			# @returns [Protocol::WebSocket::Message, Nil] The next message, or
			#   `nil` when a normal close handshake has ended the session.
			# @raises [ReadershipError] if the lease has already been returned
			#   or is no longer the active reader.
			def read(**options)
				unless @active
					raise ReadershipError, "Receive lease has already been returned!"
				end

				@connection.read_with_lease(self, **options)
			end

			# Whether the underlying WebSocket session has entered the closed state.
			#
			# This observation is safe for a diagnostic tool: it does not close
			# anything and does not transfer any ownership.
			#
			# @returns [Boolean]
			def closed?
				@connection.closed?
			end

			# Return the read right to the owning connection.
			#
			# This only transfers readership. It never closes the underlying
			# connection and never releases pool resources; the original connection
			# lifecycle remains responsible for ending the connection and returning
			# pooled resources. Calling this method more than once is safe.
			#
			# @returns [Boolean] `true` if this call returned the read right,
			#   `false` if the lease was already returned.
			def return!
				return false unless @active

				@active = false
				@connection.return_readership(self)

				return true
			end

			# @returns [String] A readable representation of the lease state.
			def inspect
				"#<#{self.class} active=#{@active ? "true" : "false"} #{@connection.inspect}>"
			end
		end
	end
end
