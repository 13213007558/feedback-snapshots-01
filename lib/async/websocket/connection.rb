# frozen_string_literal: true

# Released under the MIT License.
# Copyright, 2018-2024, by Samuel Williams.
# Copyright, 2019, by Janko Marohnić.

require "protocol/websocket/connection"
require "protocol/websocket/headers"

require "json"

require_relative "error"
require_relative "receive_handoff"

module Async
	module WebSocket
		Frame = ::Protocol::WebSocket::Frame

		# This is a basic synchronous websocket client:
		class Connection < ::Protocol::WebSocket::Connection
			include ::Protocol::WebSocket::Headers

			def self.call(framer, protocol = [], extensions = nil, **options)
				instance = self.new(framer, Array(protocol).first, **options)

				extensions&.apply(instance)

				return instance unless block_given?

				begin
					yield instance
				ensure
					instance.close
				end
			end

			def initialize(framer, protocol = nil, **options)
				super(framer, **options)

				@protocol = protocol

				# The lease that currently holds the receive read right, or `nil`
				# when the owning connection itself is the reader.
				@receive_lease = nil

				# Set while the single receive read loop is driving the framer.
				@read_in_progress = false
			end

			def reusable?
				false
			end

			attr :protocol

			# The diagnostic lease currently holding the receive read right.
			#
			# @returns [ReceiveLease, Nil] The active lease, or `nil` when the
			#   owning connection is the reader.
			attr_reader :receive_lease

			# Preserve the protocol-level message loop under an internal name.
			# The guarded {#read} entry uses this so the active lease can drive
			# the exact same frame dispatch (including control-frame handling).
			alias_method :read_message, :read

			# Read the next complete message as the owning connection.
			#
			# While a {ReceiveLease} is active (a diagnostic handoff is in
			# progress), the owner must not read: the lifecycle guarantees at
			# most one reader of the receive stream at any time. Transfer the
			# read right with {#receive_handoff} and wait for the lease to be
			# returned before calling this method again.
			#
			# @returns [Protocol::WebSocket::Message, Nil] The next message, or
			#   `nil` after a normal close handshake has ended the session.
			# @raises [ReadershipError] if a diagnostic lease currently holds
			#   the read right.
			def read(**options)
				if active_receive_lease?
					raise ReadershipError, "Receive readership is held by a diagnostic lease; return it with ReceiveLease#return! before reading."
				end

				read_with_exclusive_reader(**options)
			end

			# Drive the protocol message loop on behalf of the active lease.
			#
			# This is the only read path available to a {ReceiveLease}. It goes
			# through the inherited {Protocol::WebSocket::Connection#read} loop,
			# so every frame is dispatched normally: incoming pings are answered
			# with pongs and incoming close frames complete the close handshake and
			# move the session into the closed state.
			#
			# @parameter lease [ReceiveLease] The lease requesting the read.
			# @returns [Protocol::WebSocket::Message, Nil] The next message.
			# @raises [ReadershipError] if the lease is not the active reader.
			def read_with_lease(lease, **options)
				unless @receive_lease.equal?(lease) && lease.active?
					raise ReadershipError, "This receive lease is no longer the active reader."
				end

				read_with_exclusive_reader(**options)
			end

			# Run the protocol message loop while holding the single reader slot.
			#
			# The flag is set synchronously before the loop can suspend on I/O and
			# cleared when it returns or raises, so a second fiber attempting to
			# read the same session while a read is in flight is rejected instead
			# of driving the framer concurrently.
			def read_with_exclusive_reader(**options)
				if @read_in_progress
					raise ReadershipError, "A receive read is already in progress; the handoff lifecycle allows exactly one reader at a time."
				end

				@read_in_progress = true
				begin
					read_message(**options)
				ensure
					@read_in_progress = false
				end
			end

			# Temporarily transfer the receive read right to a diagnostic tool.
			#
			# The handoff lifecycle has four states:
			#
			# 1. *Handoff*: the owner calls `receive_handoff` and receives a
			#    {ReceiveLease}. From that moment the lease is the sole reader;
			#    the owner's {#read} raises {ReadershipError} and a second
			#    handoff is rejected.
			# 2. *Diagnosis*: the diagnostic calls `ReceiveLease#read`. Frames
			#    pass through the ordinary protocol dispatch, so control frames
			#    are still handled (ping yields an automatic pong; a peer close
			#    is acknowledged and recorded as the session end).
			# 3. *Return*: the lease is returned by leaving the block or by
			#    calling `ReceiveLease#return!`. Readership goes back to this
			#    connection and the same session continues. Returning a lease
			#    never closes the connection and never releases pool resources.
			# 4. *Teardown*: the original connection lifecycle ends the underlying
			#    connection with {#close}; for the client stack this closes the
			#    framer and returns the pooled HTTP connection exactly once.
			#
			# Block form (preferred; the read right is always returned):
			#
			#     connection.receive_handoff do |diagnostic|
			#       message = diagnostic.read
			#       diagnose(message)
			#     end
			#     connection.read # the owner reads the next message again
			#
			# Explicit form:
			#
			#     lease = connection.receive_handoff
			#     begin
			#       message = lease.read
			#     ensure
			#       lease.return!
			#     end
			#
			# @returns [ReceiveLease] The active lease when called without a
			#   block. With a block, returns the block's return value after the
			#   lease has been returned.
			# @raises [ReadershipError] if a handoff is already active.
			def receive_handoff(&block)
				if @read_in_progress
					raise ReadershipError, "Cannot hand off receive readership while a read is in progress."
				end

				if active_receive_lease?
					raise ReadershipError, "Receive readership is already held by #{@receive_lease.inspect}."
				end

				lease = ReceiveLease.new(self)
				@receive_lease = lease

				return lease unless block_given?

				begin
					yield lease
				ensure
					lease.return!
				end
			end

			# Restore owner readership after a lease is returned.
			#
			# @parameter lease [ReceiveLease] The lease being returned.
			# @returns [Nil]
			def return_readership(lease)
				@receive_lease = nil if @receive_lease.equal?(lease)
			end

			# @returns [Boolean] Whether a diagnostic lease currently holds the
			#   receive read right.
			def active_receive_lease?
				@receive_lease&.active? == true
			end

			def inspect
				readership = @receive_lease ? :leased : :owner
				"#<#{self.class} state=#{@state} readership=#{readership}>"
			end
		end
	end
end
