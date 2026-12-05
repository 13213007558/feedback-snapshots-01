# frozen_string_literal: true

# Released under the MIT License.
# Copyright, 2026, by Samuel Williams.
# Copyright, 2026, by William T. Nelson.

module Async
	module Pool
		# A public record of a capacity-changing event in a {Controller}.
		#
		# A receipt describes what an event was, where it happened, and — crucially — whether it actually changed the
		# pool's real capacity: the set of resources which are currently usable or available. It is deliberately
		# low-disclosure: it contains no resource objects, only identities and counters which can be correlated with
		# traces and with subsequent successful acquisitions.
		#
		# Receipts are only recorded when the controller has been asked to keep them, using
		# {Controller#capacity_receipts} or {Controller#clear_capacity_receipts}. This keeps the normal acquisition
		# path unchanged for callers who do not need the extra bookkeeping.
		class CapacityReceipt
			# All kinds of capacity events which can be recorded. The symbol is the public, stable name of the kind.
			KINDS = {
				# A new resource was created and added to the pool.
				created: "created",
				# A creation attempt failed, either because the constructor raised or returned nil.
				creation_failed: "creation_failed",
				# An existing available resource was reused (no constructor was invoked).
				idle_reused: "idle_reused",
				# A waiting task could not obtain a resource immediately and had to wait.
				waited: "waited",
				# A holder returned an acquired resource.
				returned: "returned",
				# A resource was closed as part of maintenance (idle pruning).
				pruned: "pruned",
				# A resource was closed as part of draining the pool.
				drained: "drained",
				# A resource was retired because its holder returned a non-reusable resource.
				reclaimed: "reclaimed",
				# A resource was retired explicitly.
				retired: "retired",
			}.freeze
			
			# The default set of outcomes. Each outcome is the public answer to "did this event change real available capacity?".
			OUTCOMES = {
				# The event made a usable resource available or created one.
				available: "available",
				# The event removed a resource from the pool (it is closed and can no longer be borrowed).
				closed: "closed",
				# The event did not hand a resource to the caller; the caller must keep waiting.
				waiting: "waiting",
				# The event attempted to create a resource but did not add one.
				failed: "failed",
				# The event returned a resource which remains counted as in-use by other holders.
				# It is reusable but not yet available because its concurrency is still saturated.
				held: "held",
			}.freeze
			
			# Create a new capacity receipt.
			#
			# @parameter kind [Symbol] The kind of event, one of {KINDS}.
			# @parameter outcome [Symbol] The outcome of the event, one of {OUTCOMES}.
			# @parameter sequence [Integer] A monotonically increasing sequence number for the controller.
			# @parameter resource_id [Object | Nil] An opaque identity for the resource involved, if any.
			def initialize(kind:, outcome:, sequence:, resource_id: nil, **metadata)
				@kind = kind
				@outcome = outcome
				@sequence = sequence
				@resource_id = resource_id
				@metadata = metadata
			end
			
			# @attribute [Symbol] The kind of event.
			attr :kind
			
			# @attribute [Symbol] The outcome of the event.
			attr :outcome
			
			# @attribute [Integer] The sequence number of this receipt within its controller.
			attr :sequence
			
			# @attribute [Object | Nil] An opaque identity for the resource involved, if any.
			attr :resource_id
			
			# @attribute [Hash] Additional public metadata about the event.
			attr :metadata
			
			# The public name of the kind.
			def kind_name
				KINDS.fetch(@kind, @kind.to_s)
			end
			
			# The public name of the outcome.
			def outcome_name
				OUTCOMES.fetch(@outcome, @outcome.to_s)
			end
			
			# Whether this event actually added usable capacity to the pool.
			def available?
				@outcome == :available
			end
			
			# Whether this event removed capacity (closed a resource).
			def closed?
				@outcome == :closed
			end
			
			# Whether this event left the caller waiting for capacity.
			def waiting?
				@outcome == :waiting
			end
			
			# Whether this event was a creation attempt which did not add a resource.
			def failed?
				@outcome == :failed
			end
			
			# Whether this event returned a resource which is counted as in use by others.
			def held?
				@outcome == :held
			end
			
			# Whether this event returned a resource which will not be reused.
			def reclaimed?
				@kind == :returned and @outcome == :closed
			end
			
			# Generate a hash representation suitable for logging and tracing.
			def as_json
				{
					kind: kind_name,
					outcome: outcome_name,
					sequence: @sequence,
					resource_id: @resource_id,
					metadata: @metadata,
				}
			end
			
			# Generate a JSON representation.
			def to_json(...)
				as_json.to_json(...)
			end
			
			# Generate a human-readable representation.
			def to_s
				"\#<#{self.class} #{kind_name}/#{outcome_name} seq=#{@sequence} resource=#{@resource_id.inspect}>"
			end
		end
	end
end
