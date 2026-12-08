# frozen_string_literal: true

# Released under the MIT License.
# Copyright, 2026, by Samuel Williams.

module Async
	module Container
		# The outcome of one child run.
		#
		# The record is associated with the child instance itself (the actual run
		# identity), not with its name or key. A newer child which reuses the same
		# name or key therefore cannot replace the record of an older run.
		class Exit
			# Initialize the exit record.
			#
			# @parameter child [Object] The child instance (the actual run identity).
			# @parameter status [Object | Nil] The status observed by the waiting fiber, or `nil` if the outcome has not been observed yet.
			# @parameter name [String] The name the child was registered with.
			# @parameter key [Object | Nil] The optional key the child was registered with.
			# @parameter sequence [Integer | Nil] The registration sequence.
			# @parameter stopping [Boolean] Whether the container was stopping when the outcome was observed.
			# @parameter finished [Boolean] Whether the run had finished when this record was written. A record created at registration time is in flight (`finished: false`).
			def initialize(child, status, name:, key: nil, sequence: nil, stopping: false, finished: true)
				@child = child
				@status = status
				@name = name
				@key = key
				@sequence = sequence
				@stopping = stopping
				@finished = finished
				@cleanup = nil
				@reconciled = false
			end
			
			# @attribute [Object] The child instance, which is the actual run identity.
			attr :child
			
			# @attribute [Object | Nil] The status observed by the waiting fiber, if any.
			attr :status
			
			# @attribute [String] The name the child was registered with.
			attr :name
			
			# @attribute [Object | Nil] The optional key the child was registered with.
			attr :key
			
			# @attribute [Integer | Nil] The registration sequence.
			attr :sequence
			
			# Whether the waiting fiber survived long enough to observe the child exit.
			# @returns [Boolean]
			def observed?
				!@status.nil?
			end
			
			# Whether the run had finished when this record was written.
			# @returns [Boolean]
			def finished?
				@finished
			end
			
			# Whether the container was stopping when the outcome was observed.
			# @returns [Boolean]
			def stopping?
				@stopping
			end
			
			# Whether the observed status represents a successful outcome.
			# @returns [Boolean]
			def success?
				@status&.success? || false
			end
			
			# A classification of the observed outcome.
			# @returns [Symbol] One of `:success`, `:failure` or `:unknown`.
			def outcome
				if observed?
					success? ? :success : :failure
				else
					:unknown
				end
			end
			
			# Who was responsible for finishing this run.
			#
			# `:in_flight` means the run has not finished yet. `:child_exit` means
			# the child ended on its own while the waiter was still observing it.
			# `:container_stop` means the container was stopping when the exit was
			# observed. `:waiter_exited` means the waiter left before the child
			# ended, so the handover record cannot name the finishing actor; use
			# {#reconcile} once the child is dealt with.
			#
			# @returns [Symbol]
			def cleanup
				@cleanup || (
					if !@finished
						:in_flight
					elsif !observed?
						:waiter_exited
					elsif @stopping
						:container_stop
					else
						:child_exit
					end
				)
			end
			
			# Complete an in-flight record with the outcome observed when the run finished.
			#
			# The record is updated in place, so a reference taken while the run was
			# still registered remains valid.
			#
			# @parameter status [Object | Nil] The status observed by the waiting fiber.
			# @parameter stopping [Boolean] Whether the container was stopping.
			def finish(status, stopping: false)
				@status = status
				@stopping = stopping
				@finished = true
				
				return self
			end
			
			# Fill in the outcome of a run whose waiter left before the child exited.
			#
			# This does not replace a status which was already observed by the
			# waiter. It records who actually finished the run, so a later reviewer
			# can tell that the original record was completed out-of-band.
			#
			# @parameter status [Object | Nil] The status observed by the finishing actor.
			# @parameter by [Symbol] The actor which finished the run, e.g. `:handover`.
			def reconcile(status = nil, by: :handover)
				@status ||= status
				@finished = true
				@cleanup = by
				@reconciled = true
				
				return self
			end
			
			# Whether this record was completed after the waiter had already left.
			# @returns [Boolean]
			def reconciled?
				@reconciled
			end
			
			# Convert a status to a JSON-friendly representation.
			# @parameter status [Object | Nil] The status to convert.
			# @returns [Object | Nil]
			def self.status_as_json(status)
				return nil if status.nil?
				
				if status.respond_to?(:as_json)
					status.as_json
				elsif status.respond_to?(:exitstatus)
					{
						exitstatus: status.exitstatus,
						termsig: status.termsig,
						success: status.success?,
					}
				else
					status.to_s
				end
			end
			
			# Convert the run identity to a JSON-friendly representation.
			# @parameter run [Object] The child instance.
			# @returns [Object]
			def self.run_as_json(run)
				if run.respond_to?(:as_json)
					run.as_json
				else
					run.to_s
				end
			end
			
			# Convert the record to a hash suitable for handover.
			# @returns [Hash]
			def as_json(...)
				{
					sequence: @sequence,
					name: @name,
					key: @key,
					run: self.class.run_as_json(@child),
					outcome: self.outcome,
					cleanup: self.cleanup,
					finished: @finished,
					observed: self.observed?,
					reconciled: @reconciled,
					stopping: @stopping,
					status: self.class.status_as_json(@status),
				}
			end
			
			# Convert the record to JSON.
			# @returns [String]
			def to_json(...)
				as_json.to_json(...)
			end
			
			# A human readable representation of the record.
			# @returns [String]
			def to_s
				"\#<#{self.class} #{@name.inspect} sequence=#{@sequence.inspect} outcome=#{self.outcome} cleanup=#{self.cleanup}>"
			end
		end
	end
end
