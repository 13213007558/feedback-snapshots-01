# frozen_string_literal: true

# Released under the MIT License.
# Copyright, 2020-2026, by Samuel Williams.
# Copyright, 2020, by Olle Jonsson.

require "tmpdir"
require "socket"
require "securerandom"
require "set"

module Async
	module Container
		module Notify
			# A simple UDP server that can be used to receive messages from a child process, tracking readiness, status changes, etc.
			class Server
				MAXIMUM_MESSAGE_SIZE = 4096
				
				# Represents one received message together with its originating identity and processing state.
				#
				# - `received`: the message arrived at the receiver.
				# - `applied`: the message was accepted as readiness for a known current run.
				# - `closed`: the receiving context was closed (or reached EOF) before the message was applied.
				#
				# A message that arrives for an identity that is not the current run is retained as `:late` for diagnostics, but never advances the current run's readiness.
				class Message
					# Initialize a received message record.
					#
					# @parameter message [Hash] The parsed message.
					# @parameter source [Object] The sender address, when known.
					def initialize(message, source: nil)
						@message = message
						@source = source
						@identity = message[:identity] || message[:source] || source
						@state = :received
					end
					
					# @attribute [Hash] The parsed message.
					attr :message
					
					# @attribute [Object] The sender address, when known.
					attr :source
					
					# @attribute [Object] The identity the message is attributed to.
					attr :identity
					
					# @attribute [Symbol] The processing state: `:received`, `:applied`, `:late`, or `:closed`.
					attr_accessor :state
					
					# Whether this record represents an applied readiness message.
					# @returns [Boolean]
					def ready?
						@state == :applied and @message[:ready] == true
					end
					
					# Mark the message as applied and return it.
					# @returns [Hash] The parsed message.
					def apply!
						@state = :applied
						
						return @message
					end
					
					# Mark the message as a late notification that will not advance the current run.
					# @returns [Hash] The parsed message.
					def retain!
						@state = :late
						
						return @message
					end
					
					# A human readable representation of the message record.
					# @returns [String]
					def inspect
						"\#<#{self.class} identity=#{@identity.inspect} state=#{@state.inspect} message=#{@message.inspect}>"
					end
				end
				
				# Fields from the systemd sd_notify protocol that use "0"/"1" for boolean values.
				# See: https://www.freedesktop.org/software/systemd/man/sd_notify.html
				BOOLEAN_FIELDS = Set[
					:ready,
					:reloading,
					:stopping,
					:fdstore,
					:fdstoreremove,
					:fdpoll,
					:barrier,
					:watchdog, # Note: also accepts "trigger" as a string value.
					:healthy, # Extension: not in standard systemd protocol.
				].freeze
				
				# Parse a message, according to the `sd_notify` protocol.
				#
				# @parameter message [String] The message to parse.
				# @returns [Hash] The parsed message.
				def self.load(message)
					lines = message.split("\n")
					
					lines.pop if lines.last == ""
					
					pairs = lines.map do |line|
						key, value = line.split("=", 2)
						
						key = key.downcase.to_sym
						
						if BOOLEAN_FIELDS.include?(key)
							# Convert "0"/"1" to boolean for known systemd boolean fields:
							if value == "0"
								value = false
							elsif value == "1"
								value = true
							end
						elsif key == :errno and value =~ /\A\-?\d+\z/
							# Convert errno to integer:
							value = Integer(value)
						end
						
						next [key, value]
					end
					
					return Hash[pairs]
				end
				
				# Generate a new unique path for the UNIX socket.
				#
				# @returns [String] The path for the UNIX socket.
				def self.generate_path
					File.expand_path(
						"async-container-#{::Process.pid}-#{SecureRandom.hex(8)}.ipc",
						Dir.tmpdir
					)
				end
				
				# Open a new server instance with a temporary and unique path.
				def self.open(path = self.generate_path)
					self.new(path)
				end
				
				# Initialize the server with the given path.
				#
				# @parameter path [String] The path to the UNIX socket.
				def initialize(path)
					@path = path
				end
				
				# @attribute [String] The path to the UNIX socket.
				attr :path
				
				# Generate a bound context for receiving messages.
				#
				# @returns [Context] The bound context.
				def bind
					Context.new(@path)
				end
				
				# A bound context for receiving messages.
				class Context
					# Initialize the context with the given path.
					#
					# @parameter path [String] The path to the UNIX socket.
					def initialize(path)
						@path = path
						@bound = Addrinfo.unix(@path, ::Socket::SOCK_DGRAM).bind
						
						@state = {}
						@messages = []
						@closed = false
					end
					
					# @attribute [Array<Message>] Every message received by this context, in arrival order.
					attr :messages
					
					# Whether the context has been closed.
					# @returns [Boolean]
					def closed?
						@closed
					end
					
					# Close the bound context. Any message still recorded as received remains available for diagnostics.
					def close
						@closed = true
						
						@bound.close
						
						File.unlink(@path)
					ensure
						@messages.each do |record|
							record.state = :closed if record.state == :received
						end
					end
					
					# Receive a message from the bound context.
					#
					# When a block is given, it receives the message, the sender address, and the {Message} record (which carries the originating identity and processing state). The message is marked `:applied` only when the block returns a truthy value. When no block is given, the parsed message is returned without being applied.
					#
					# @returns [Hash]
					def receive
						while true
							record = self.receive_with_record
							
							return nil unless record
							
							if block_given?
								if yield(record.message, record.source, record)
									record.apply!
								else
									record.retain!
								end
							else
								return record.message
							end
						end
					end
					
					# Wait until a "ready" message is received from the current run, identified by `identity`.
					#
					# A readiness message for the correct identity is applied and returned. A readiness message for a different identity (for example, a late notification from an older worker with the same name) is retained on its own record as `:late` and does not end the wait.
					#
					# @parameter identity [Object] The identity of the current run. Defaults to the first readiness identity observed.
					# @returns [Hash | Nil] The applied readiness message, or `nil` if the context was closed first.
					def wait_until_ready(identity: nil)
						identity ||= @expecting_identity
						
						while (record = receive_with_record)
							# Only a readiness message can advance the current run:
							unless record.message[:ready] == true
								record.retain!
								
								next
							end
							
							if identity.nil?
								# The first ready message establishes the current identity:
								identity = record.identity
								@expecting_identity = identity
							end
							
							if record.identity == identity
								return record.apply!
							else
								record.retain!
								Console.warn(self, "Ignoring late readiness notification!", identity: record.identity, expected: identity, message: record.message)
							end
						end
						
						return nil
					end
					
					# The identity a subsequent {#wait_until_ready} call expects, if established.
					# @attribute [Object | Nil]
					attr :expecting_identity
					
				private
					
					# Read one message together with its record, or return `nil` once the context is closed.
					def receive_with_record
						return nil if @closed
						
						data, address, _flags, *_controls = @bound.recvmsg(MAXIMUM_MESSAGE_SIZE)
						
						message = Server.load(data)
						record = Message.new(message, source: address)
						
						@messages << record
						
						return record
					rescue IOError, Errno::EBADF
						@closed = true
						
						return nil
					end
				end
			end
		end
	end
end
