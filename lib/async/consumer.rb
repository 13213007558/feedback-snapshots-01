# frozen_string_literal: true

# Released under the MIT License.
# Copyright, 2026, by Samuel Williams.

require_relative "bounded_queue"

module Async
	# A consumer that pulls items from a {BoundedQueue}, validates each one asynchronously before
	# processing it, and reports a recognizable terminal state for items it refuses.
	#
	# The item is *reserved* rather than removed while validation is in flight. It therefore keeps
	# occupying queue capacity: a producer cannot squeeze an extra item into a full queue merely
	# because a consumer has taken an interest in the front item. If the consumer task is stopped
	# while validation is still pending, the reservation is never completed, so the item stays at
	# its original position and another consumer can reserve and decide on it.
	#
	# A consumer has two collaborators:
	#
	# - `validator` — `#call(item)` (or a block/Proc) returning a truthy value when the consumer can
	#   handle the item, and a falsey value (or raising) to refuse it. It may suspend (for example
	#   to perform asynchronous I/O).
	# - `handler` — the business logic, invoked only for accepted items.
	#
	# @public Since *Async v2*.
	class Consumer
		# @parameter queue [BoundedQueue] The queue to consume from.
		# @parameter validator [#call, nil] Decides whether an item can be handled. When `nil`,
		#   validation is skipped entirely and every item is handled directly.
		# @parameter parent [Interface(:async), nil] Parent task used by {#start}.
		def initialize(queue = BoundedQueue.new, validator: nil, parent: nil, &handler)
			@queue = queue
			@validator = validator
			@parent = parent
			@handler = handler
			
			# How many times the business handler has actually run.
			@processed = 0
		end
		
		# @attribute [BoundedQueue] The queue being consumed.
		attr :queue
		
		# @attribute [Integer] Number of items passed to the business handler.
		attr :processed
		
		# Run a single consume step for the next available item.
		#
		# This is the unit of work that {#start} loops over. It reserves the front item, validates
		# it, and either rejects it (returning a {BoundedQueue::Rejection}) or hands it to the
		# business handler (returning the handler's result).
		#
		# @returns [Object, nil] A {BoundedQueue::Rejection} for a refused item, the handler result
		#   for a handled item, or `nil` if the queue is closed and empty.
		def consume
			item = @queue.reserve
			return nil if item.nil?
			
			if @validator.nil? || validate(item)
				# Accepted: remove from the queue, then run the business logic:
				@queue.commit(expected: item)
				@processed += 1
				return @handler.call(item)
			else
				# Explicitly refused: remove and hand back a terminal receipt:
				return @queue.reject(expected: item)
			end
		rescue => error
			# A validator that raises is treated as a refusal so the item does not stall the queue:
			@queue.reject(reason: error, expected: item)
		end
		
		# Keep consuming until the queue is closed and drained.
		#
		# Intended to be run inside an async task. Stopping that task while {#consume} is waiting on
		# validation abandons the reservation without committing or rejecting it, leaving the item in
		# place for another consumer.
		#
		# @returns [void]
		def run
			until @queue.closed? && @queue.empty?
				result = consume
				
				# `nil` means a closed, empty queue:
				break if result.nil?
			end
		end
		
		# Start {#run} as a child task.
		#
		# @parameter parent [Interface(:async), nil] Overrides the parent given to the constructor.
		# @returns [Async::Task] The task running the consume loop.
		def start(parent: (@parent or Task.current))
			parent.async do
				run
			end
		end
		
		private
		
		# Invoke the validator, normalizing its result to a boolean.
		def validate(item)
			!!@validator.call(item)
		end
	end
end
