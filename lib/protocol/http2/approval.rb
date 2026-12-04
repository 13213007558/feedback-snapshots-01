# frozen_string_literal: true

# Released under the MIT License.
# Copyright, 2026, by Samuel Williams.

require_relative "settings_frame"

module Protocol
	module HTTP2
		# A frozen record of the capabilities confirmed while a connection is being established.
		#
		# The connection preface has two distinct steps: the local endpoint advertises its initial settings, and the remote endpoint acknowledges them. Until that acknowledgement arrives, the local settings are only declared: the deployment configuration can be read, but the peer has not confirmed the parameters it adopted.
		#
		# An approval starts in the `:pending` state. {Connection} freezes it when the peer acknowledges the initial `SETTINGS` frame. The frozen result records the capabilities confirmed by that exchange, together with the outcome of the optional approval policy. Later `SETTINGS` frames continue to update the live connection in the usual way, but cannot change an approval which has already been frozen.
		class Approval
			# The reason reported while waiting for the peer to confirm the initial settings.
			PENDING_REASON = "Waiting for the peer to acknowledge the initial SETTINGS."
			
			# The default reason reported when the approval policy does not accept the confirmed capabilities.
			REJECTED_REASON = "The confirmed capabilities do not satisfy the approval policy."
			
			# The settings which can be inspected in a {Capabilities} snapshot.
			SETTINGS_ATTRIBUTES = [
				:header_table_size,
				:enable_push,
				:maximum_concurrent_streams,
				:initial_window_size,
				:maximum_frame_size,
				:maximum_header_list_size,
				:enable_connect_protocol,
				:no_rfc7540_priorities,
			].freeze
			
			# A frozen view of the settings which were confirmed during the connection preface exchange.
			class Capabilities
				# Initialize the capabilities from the local and remote settings.
				# @parameter local [Settings] The settings advertised by this endpoint and acknowledged by the peer.
				# @parameter remote [Settings] The settings advertised by the peer and acknowledged by this endpoint.
				def initialize(local, remote)
					@local = local.dup.freeze
					@remote = remote.dup.freeze
				end
				
				# The settings advertised by this endpoint, which the peer confirmed by acknowledging them.
				attr_reader :local
				
				# The settings advertised by the peer, which this endpoint confirmed by acknowledging them.
				attr_reader :remote
				
				# Get a setting from the locally advertised capabilities.
				# @parameter name [Symbol] The setting name.
				# @returns [Integer | Nil] The setting value.
				def [] name
					@local.public_send(name)
				end
				
				SETTINGS_ATTRIBUTES.each do |name|
					define_method(name) do
						@local.public_send(name)
					end
				end
				
				# Convert the capabilities to a hash of local and remote settings.
				# @returns [Hash] A hash containing `:local` and `:remote` settings.
				def to_h
					{
						local: SETTINGS_ATTRIBUTES.to_h{|name| [name, @local.public_send(name)]},
						remote: SETTINGS_ATTRIBUTES.to_h{|name| [name, @remote.public_send(name)]},
					}
				end
				
				# Provide a readable representation of the capabilities.
				# @returns [String] A formatted string representation.
				def inspect
					"\#<#{self.class} local=#{@local.inspect} remote=#{@remote.inspect}>"
				end
			end
			
			# Initialize a pending approval.
			# @parameter policy [Proc | Nil] An optional callable which receives the confirmed {Capabilities} and returns `true` to approve, `false` to reject, or a string explaining why the capabilities are not acceptable.
			def initialize(policy = nil)
				@policy = policy
				@required = !policy.nil?
				
				@state = :pending
				@capabilities = nil
				@reason = PENDING_REASON
			end
			
			# The policy used to decide whether the confirmed capabilities are acceptable.
			attr_reader :policy
			
			# Set the policy used to decide whether the confirmed capabilities are acceptable.
			#
			# The policy is consulted when the approval is frozen. Changing it after the result has been frozen has no effect, so the already-recorded approval stays valid.
			#
			# @parameter policy [Proc | Nil] The approval policy.
			def policy= policy
				# The frozen result is unaffected by changes to the business approval conditions:
				return if decided?
				
				@policy = policy
				@required = !policy.nil?
			end
			
			# The approval state (`:pending`, `:approved`, or `:rejected`).
			attr_reader :state
			
			# Whether an approval policy has been configured for this connection. When an approval is not required, application streams are accepted as before.
			# @returns [Boolean]
			def required?
				@required
			end
			
			# The capabilities confirmed by the connection preface exchange, or `nil` while the approval is pending.
			attr_reader :capabilities
			
			# The reason the approval is waiting or was rejected, or `nil` if it was approved or no approval is required.
			# @returns [String | Nil]
			def reason
				@reason if @required
			end
			
			# Whether the peer has not yet confirmed the initial settings.
			# @returns [Boolean]
			def pending?
				@state == :pending && @required
			end
			
			# Whether the confirmed capabilities satisfy the approval policy.
			# @returns [Boolean]
			def approved?
				@state == :approved
			end
			
			# Whether the confirmed capabilities were rejected by the approval policy.
			# @returns [Boolean]
			def rejected?
				@state == :rejected
			end
			
			# Whether the approval has been frozen as either approved or rejected.
			# @returns [Boolean]
			def decided?
				@state != :pending
			end
			
			# Record the capabilities confirmed by the initial negotiation and freeze the result.
			#
			# This is called by {Connection} when the peer acknowledges the initial `SETTINGS` frame. Calling it again has no effect, so a later settings acknowledgement cannot replace the recorded capabilities.
			#
			# @parameter local [Settings] The locally advertised settings acknowledged by the peer.
			# @parameter remote [Settings] The peer's advertised settings.
			# @returns [Approval] Self.
			def freeze!(local, remote)
				return self if decided?
				
				@capabilities = Capabilities.new(local, remote)
				@state, @reason = evaluate(@capabilities)
				
				@capabilities.freeze
				freeze
				
				return self
			end
			
			# Convert the approval result to a hash.
			# @returns [Hash] The state, reason, and confirmed capabilities.
			def to_h
				{
					state: @state,
					reason: reason,
					capabilities: @capabilities&.to_h,
				}
			end
			
			# Provide a readable representation of the approval.
			# @returns [String] A formatted string representation.
			def inspect
				"\#<#{self.class} state=#{@state.inspect} reason=#{reason.inspect} capabilities=#{@capabilities.inspect}>"
			end
			
			private def evaluate(capabilities)
				return [:approved, nil] unless @required
				
				outcome = @policy.call(capabilities)
				
				case outcome
				when String
					[:rejected, outcome]
				when false, nil
					[:rejected, REJECTED_REASON]
				else
					[:approved, nil]
				end
			rescue StandardError => error
				[:rejected, "Approval policy failed: #{error.message}"]
			end
		end
	end
end
