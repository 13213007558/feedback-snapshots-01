# frozen_string_literal: true

# Released under the MIT License.
# Copyright, 2020-2026, by Samuel Williams.

module Async
	module Container
		# Handles the details of several process readiness protocols.
		module Notify
			# Represents a client that can send messages to the parent controller in order to notify it of readiness, status changes, etc.
			#
			# A process readiness protocol (e.g. `sd_notify`) is a simple protocol for a child process to notify the parent process that it is ready (e.g. to accept connections, to process requests, etc). This can help dependency-based startup systems to start services in the correct order, and to handle failures gracefully.
			class Client
				# The concrete startup identity of this client, if known.
				# When set, messages carry it so a receiver can attribute readiness to the run that actually sent it, rather than pairing by worker name.
				# @attribute [Object | Nil]
				attr_accessor :identity
				
				# Prepare a message for transmission, attaching {#identity} when set and not already supplied by the caller.
				#
				# @parameter message [Hash] The message.
				# @returns [Hash] The message to transmit.
				def payload(message)
					if identity and !message.key?(:identity) and !message.key?(:source)
						message = message.dup
						message[:identity] = identity
					end
					
					return message
				end
				
				# Notify the parent controller that the child has become ready, with a brief status message.
				# @parameters message [Hash] Additional details to send with the message.
				def ready!(**message)
					send(ready: true, **message)
				end
				
				# Notify the parent controller that the child is healthy.
				# @parameters message [Hash] Additional details to send with the message.
				def healthy!(**message)
					send(healthy: true, **message)
				end
				
				# Notify the parent controller that the child is reloading.
				# @parameters message [Hash] Additional details to send with the message.
				def reloading!(**message)
					message[:ready] = false
					message[:reloading] = true
					message[:status] ||= "Reloading..."
					
					send(**message)
				end
				
				# Notify the parent controller that the child is restarting.
				# @parameters message [Hash] Additional details to send with the message.
				def restarting!(**message)
					message[:ready] = false
					message[:reloading] = true
					message[:status] ||= "Restarting..."
					
					send(**message)
				end
				
				# Notify the parent controller that the child is stopping.
				# @parameters message [Hash] Additional details to send with the message.
				def stopping!(**message)
					message[:stopping] = true
					
					send(**message)
				end
				
				# Notify the parent controller of a status change.
				# @parameters text [String] The details of the status change.
				def status!(text)
					send(status: text)
				end
				
				# Notify the parent controller of an error condition.
				# @parameters text [String] The details of the error condition.
				# @parameters message [Hash] Additional details to send with the message.
				def error!(text, **message)
					send(status: text, **message)
				end
			end
		end
	end
end
