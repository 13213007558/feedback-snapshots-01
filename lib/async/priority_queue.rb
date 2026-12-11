# frozen_string_literal: true

# Released under the MIT License.
# Copyright, 2025, by Shopify Inc.
# Copyright, 2025-2026, by Samuel Williams.

require "io/event/priority_heap"
require "thread"

require_relative "clock"
require_relative "queue"

module Async
	# A queue which allows items to be processed in priority order of consumers.
	#
	# Unlike a traditional priority queue where items have priorities, this queue
	# assigns priorities to consumers (fibers waiting to dequeue). Higher priority
	# consumers are served first when items become available.
	#
	# Waiters which have been blocked for longer than {#aging_threshold} are given
	# a temporary priority boost so that low priority work cannot be starved
	# indefinitely by a steady stream of higher priority consumers.
	#
	# @public Since *Async v2*.
	class PriorityQueue
		ClosedError = Queue::ClosedError
		
		# The default period after which a waiting consumer is boosted.
		DEFAULT_AGING_THRESHOLD = 0.25
		
		# The effective priority granted to an aged waiter, comfortably above any
		# real consumer priority while keeping aged waiters ordered FIFO amongst
		# themselves.
		AGED_PRIORITY = (1 << 31).to_f
		
		# A waiter represents a fiber waiting to dequeue with a given priority.
		Waiter = Struct.new(:fiber, :priority, :sequence, :condition, :value, :created_at, :aged, :signaled) do
			include Comparable

			def <=>(other)
				# Higher priority comes first, then FIFO for equal priorities:
				if effective_priority == other.effective_priority
					# Use sequence for FIFO behavior (lower sequence = earlier):
					sequence <=> other.sequence
				else
					other.effective_priority <=> effective_priority  # Reverse for max-heap behavior
				end
			end

			# The priority used for ordering, taking aging into account.
			def effective_priority
				aged ? AGED_PRIORITY : priority
			end

			# @returns [Numeric] How long this waiter has been blocked.
			def age(now = Clock.now)
				now - created_at
			end

			# Wake the waiting fiber, delivering the given value (nil when closing/timing out).
			def signal(value)
				self.value = value
				self.signaled = true
				condition.signal
			end

			# Block on the condition until signaled, guarding against spurious wake-ups.
			#
			# A separate {#signaled} flag is used rather than checking the value because
			# a legitimate wake-up (e.g. queue closure) may deliver nil. A fiber which
			# has been stopped while waiting is resumed with nil rather than blocking
			# forever on a condition that will never be signaled.
			def wait_for_value(mutex, deadline = nil)
				# Loop to guard against spurious wake-ups:
				while !self.signaled && self.fiber&.alive?
					if deadline.nil?
						condition.wait(mutex)
					else
						remaining = deadline - Clock.now
						return nil if remaining <= 0

						condition.wait(mutex, remaining)
					end
				end

				return self.value
			end

			# Invalidate this waiter, making it unusable and detectable as abandoned.
			def invalidate!
				self.fiber = nil
			end

			# Check if this waiter is still backed by a live fiber.
			def valid?
				self.fiber&.alive?
			end
		end
		
		private_constant :Waiter
		
		# Create a new priority queue.
		#
		# @parameter parent [Interface(:async) | Nil] The parent task to use for async operations.
		# @parameter aging_threshold [Numeric] Number of seconds a consumer may wait before receiving an anti-starvation priority boost.
		def initialize(parent: nil, aging_threshold: DEFAULT_AGING_THRESHOLD)
			@items = []
			@closed = false
			@parent = parent
			@waiting = IO::Event::PriorityHeap.new
			@sequence = 0
			@aging_threshold = aging_threshold
			
			@mutex = Mutex.new
		end
		
		# @returns [Numeric] The number of seconds a consumer waits before it is boosted.
		attr :aging_threshold
		
		# Close the queue, causing all waiting tasks to return `nil`.
		# Any subsequent calls to {enqueue} will raise an exception.
		def close
			@mutex.synchronize do
				@closed = true

				# Drain and signal every waiter. Even waiters whose fibers have
				# stopped are signaled so they never remain parked on a condition
				# variable that would otherwise never be woken:
				while waiter = @waiting.pop
					waiter.signal(nil)
				end
			end
		end
		
		# @returns [Boolean] Whether the queue is closed.
		def closed?
			@closed
		end
		
		# @returns [Array] The items accepted into the queue which have not been delivered yet.
		attr :items
		
		# @returns [Integer] The number of items accepted but not yet delivered to a consumer.
		def size
			@items.size
		end
		
		# @returns [Boolean] Whether the queue has no undelivered items.
		def empty?
			@items.empty?
		end
		
		# @returns [Integer] The number of live fibers waiting to dequeue.
		#
		# Waiters whose fibers have stopped or timed out are pruned and never counted.
		def waiting_count
			@mutex.synchronize do
				prune_invalid_waiters
				@waiting.size
			end
		end
		
		# @deprecated Use {#waiting_count} instead.
		alias waiting waiting_count
		
		# A consistent view of the queue state for monitoring and diagnostics.
		#
		# @returns [Hash] The number of undelivered items, live waiting consumers and closed state.
		def snapshot
			@mutex.synchronize do
				prune_invalid_waiters
				{
					size: @items.size,
					waiting_count: @waiting.size,
					closed: @closed,
				}
			end
		end
		
		# @returns [Numeric, nil] How long the oldest live consumer has been waiting, in seconds.
		def oldest_wait
			@mutex.synchronize do
				prune_invalid_waiters
				oldest_waiter&.age
			end
		end
		
		# Add an item to the queue.
		#
		# @parameter item [Object] The item to add to the queue.
		def push(item)
			@mutex.synchronize do
				if @closed
					raise ClosedError, "Cannot push items to a closed queue."
				end
				
				@items << item
				deliver_to_next_waiter
			end
		end
		
		# Compatibility with {::Queue#push}.
		def <<(item)
			self.push(item)
		end
		
		# Add multiple items to the queue.
		#
		# @parameter items [Array] The items to add to the queue.
		def enqueue(*items)
			@mutex.synchronize do
				if @closed
					raise ClosedError, "Cannot enqueue items to a closed queue."
				end
				
				@items.concat(items)
				
				while !@items.empty? && !@waiting.empty?
					break unless deliver_to_next_waiter
				end
			end
		end
		
		# Remove and return the next item from the queue.
		#
		# If the queue is empty, this method will block until an item is available or timeout expires.
		# Fibers are served in priority order, with higher priority fibers receiving
		# items first.
		#
		# @parameter priority [Numeric] The priority of this consumer (higher = served first).
		# @parameter timeout [Numeric, nil] Maximum time to wait for an item. If nil, waits indefinitely. If 0, returns immediately.
		# @returns [Object, nil] The next item in the queue, or nil if timeout expires.
		def dequeue(priority: 0, timeout: nil)
			@mutex.synchronize do
				# If queue is closed and empty, return nil immediately:
				if @closed && @items.empty?
					return nil
				end
				
				# Fast path: if items are available and no live waiter outranks us:
				unless @items.empty?
					head = live_head
					if head.nil? or priority > head.effective_priority
						return @items.shift
					end
				end
				
				# Handle immediate timeout (non-blocking):
				return nil if timeout == 0
				
				# Need to wait - create our own condition variable and add to waiting heap:
				sequence = @sequence
				@sequence += 1
				
				condition = ConditionVariable.new
				waiter = Waiter.new(Fiber.current, priority, sequence, condition, nil, Clock.now, false, false)
				@waiting.push(waiter)

				# Lazily boost long-running waiters before blocking:
				apply_aging

				deadline = timeout.nil? ? nil : Clock.now + timeout

				begin
					# Wait for our specific condition variable to be signaled:
					return waiter.wait_for_value(@mutex, deadline)
				ensure
					# A timed out, stopped or otherwise abandoned waiter must not linger in
					# the heap where it would leak memory and block lower priority consumers:
					if !waiter.signaled || !waiter.valid?
						@waiting.delete(waiter)
						waiter.invalidate!
					end
				end
			end
		end
		
		# Compatibility with {::Queue#pop}.
		#
		# @parameter priority [Numeric] The priority of this consumer.
		# @parameter timeout [Numeric, nil] Maximum time to wait for an item. If nil, waits indefinitely. If 0, returns immediately.
		# @returns [Object, nil] The dequeued item, or nil if timeout expires.
		def pop(priority: 0, timeout: nil)
			self.dequeue(priority: priority, timeout: timeout)
		end
		
		# Process each item in the queue.
		#
		# @asynchronous Executes the given block concurrently for each item.
		#
		# @parameter priority [Numeric] The priority for processing items.
		# @parameter parent [Interface(:async) | Nil] The parent task to use for async operations.
		# @parameter options [Hash] The options to pass to the task.
		# @yields {|task| ...} When the system is idle, the block will be executed in a new task.
		def async(priority: 0, parent: (@parent or Task.current), **options, &block)
			while item = self.dequeue(priority: priority)
				parent.async(item, **options, &block)
			end
		end
		
		# Enumerate each item in the queue.
		#
		# @parameter priority [Numeric] The priority for dequeuing items.
		def each(priority: 0)
			while item = self.dequeue(priority: priority)
				yield item
			end
		end
		
		# Signal the queue with a value, the same as {#enqueue}.
		def signal(value = nil)
			self.enqueue(value)
		end
		
		# Wait for an item to be available, the same as {#dequeue}.
		#
		# @parameter priority [Numeric] The priority of this consumer.
		def wait(priority: 0)
			self.dequeue(priority: priority)
		end
		
		private
		
		# Remove waiters whose backing fibers are no longer alive.
		def prune_invalid_waiters
			@waiting.delete_if { |waiter| !waiter.valid? }
		end
		
		# Boost waiters which have been blocked beyond the aging threshold, then
		# rebuild the heap so the boosted ordering takes effect.
		def apply_aging
			now = Clock.now
			changed = false

			@waiting.heapify do |waiters|
				waiters.each do |waiter|
					if waiter.valid? && !waiter.aged && (now - waiter.created_at) >= @aging_threshold
						waiter.aged = true
						changed = true
					end
				end
			end

			return changed
		end
		
		# @returns [Waiter, nil] The oldest live waiter by insertion sequence.
		def oldest_waiter
			oldest = nil
			@waiting.heapify do |waiters|
				waiters.each do |waiter|
					if waiter.valid? && (oldest.nil? || waiter.sequence < oldest.sequence)
						oldest = waiter
					end
				end
			end
			return oldest
		end
		
		# @returns [Waiter, nil] The highest priority live waiter, pruning dead entries.
		def live_head
			until @waiting.empty?
				head = @waiting.peek
				return head if head.valid?
				@waiting.pop
			end
			
			return nil
		end
		
		# Deliver the next undelivered item to the highest priority live waiter.
		#
		# @returns [Boolean] Whether an item was delivered.
		def deliver_to_next_waiter
			apply_aging
			
			until @waiting.empty?
				waiter = @waiting.pop
				
				if waiter.valid?
					value = @items.shift
					waiter.signal(value)
					return true
				end
				# Dead/invalid waiter discarded, try the next one.
			end
			
			return false
		end
	end
end
