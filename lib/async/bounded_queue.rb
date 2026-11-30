# frozen_string_literal: true

# Released under the MIT License.
# Copyright, 2026, by Samuel Williams.

require "thread"

require_relative "notification"

module Async
	# A fiber-aware bounded (capacity limited) queue.
	#
	# Unlike {LimitedQueue}, which is built on a blocking {Thread::SizedQueue}, this queue is
	# implemented on top of {Notification} so that waiting suspends the current fiber rather than
	# the whole thread.
	#
	# Beyond the familiar {#enqueue}/{#dequeue} interface, it supports *reservation*. A consumer can
	# {#reserve} the front item without removing it. The reserved item keeps occupying capacity while
	# the consumer performs asynchronous work (for example, validating whether it can handle the
	# item's version). Only once a decision is reached does the consumer either:
	#
	# - {#commit} the reservation, removing the item and freeing capacity, or
	# - {#reject} the reservation, removing the item, freeing capacity and returning a terminal
	#   {Rejection} receipt that the producer can recognize.
	#
	# Because the item is never removed before the decision, a consumer that is stopped while the
	# decision is still pending leaves the item at its original position, ready to be reserved again
	# by another consumer.
	#
	# @asynchronous This class is designed for use within a single process, cooperatively scheduled
	#   by an {Async::Reactor}. The mutating operations are only ever entered from non-blocking
	#   fibers, so they do not require an internal lock.
	# @public Since *Async v2*.
	class BoundedQueue
		# An error raised when trying to enqueue items to a closed queue.
		class ClosedError < RuntimeError
		end
		
		# A terminal receipt returned when a reserved item is explicitly rejected.
		#
		# The producer can recognize this object (for example via `case result in BoundedQueue::Rejection`)
		# to distinguish a definitive rejection from work that is still pending.
		class Rejection
			# @parameter item [Object] The item that was rejected.
			# @parameter reason [Object] The reason supplied by the consumer, if any.
			def initialize(item, reason: nil)
				@item = item
				@reason = reason
			end
			
			# @attribute [Object] The item that was rejected.
			attr :item
			
			# @attribute [Object] Why the item was rejected.
			attr :reason
			
			# Rejections always represent a decided, terminal outcome.
			# @returns [Boolean]
			def rejected?
				true
			end
			
			# @returns [String]
			def inspect
				if @reason.nil?
					"#<#{self.class} item=#{@item.inspect}>"
				else
					"#<#{self.class} item=#{@item.inspect} reason=#{@reason.inspect}>"
				end
			end
			
			alias to_s inspect
		end
		
		# Create a new bounded queue.
		#
		# @parameter limit [Integer] The maximum number of items that count toward capacity.
		def initialize(limit = 1)
			@limit = limit
			@items = []
			@closed = false
			
			# Producers wait on this when the queue is at capacity:
			@available_space = Notification.new
			
			# Consumers wait on this when the queue is empty:
			@available_item = Notification.new
		end
		
		# @attribute [Integer] The maximum number of items that count toward capacity.
		attr :limit
		
		# @returns [Integer] The number of items currently occupying capacity, including any item
		#   that has been reserved but not yet committed or rejected.
		def size
			@items.size
		end
		
		# @returns [Boolean] Whether there are no items in the queue.
		def empty?
			@items.empty?
		end
		
		# @returns [Boolean] Whether trying to enqueue another item would currently block.
		def limited?
			!@closed && @items.size >= @limit
		end
		
		# @returns [Boolean] Whether the queue has been closed.
		def closed?
			@closed
		end
		
		# Close the queue.
		#
		# Tasks currently blocked in {#enqueue} or {#reserve}/{#dequeue} are released: waiting
		# consumers receive `nil`, while waiting producers raise {ClosedError}. Any items still in
		# the queue remain available to be drained.
		def close
			return if @closed
			
			@closed = true
			
			@available_item.signal
			@available_space.signal
		end
		
		# Add an item to the queue, blocking (suspending the current fiber) while at capacity.
		#
		# @parameter item [Object] The item to enqueue.
		# @returns [self]
		def push(item)
			until @items.size < @limit
				raise ClosedError, "Cannot enqueue items to a closed queue!" if @closed
				
				@available_space.wait
			end
			
			raise ClosedError, "Cannot enqueue items to a closed queue!" if @closed
			
			@items << item
			@available_item.signal
			
			return self
		end
		
		# Compatibility with {::Queue#push} and {Queue#<<}.
		def <<(item)
			self.push(item)
		end
		
		# Add one or more items to the queue, blocking while at capacity.
		def enqueue(*items)
			items.each do |item|
				self.push(item)
			end
			
			return self
		end
		
		# Wait until an item is available without removing it.
		#
		# The returned item stays at the front of the queue and continues to count toward {#size}
		# and the capacity {#limit} until it is {#commit}ted or {#reject}ed. This lets a consumer
		# perform asynchronous validation without freeing space for producers to push extra work.
		#
		# If the consumer is stopped before reaching a decision, the item is untouched and can be
		# reserved again by another consumer.
		#
		# @returns [Object] The front item, or `nil` if the queue is closed and empty.
		def reserve
			until !@items.empty?
				return nil if @closed
				
				@available_item.wait
			end
			
			return @items.first
		end
		
		# Remove and return the front item, the same as {#dequeue}.
		#
		# This is the simple, non-reserving interface: the item is removed immediately. Prefer
		# {#reserve}/{#commit} when you need to validate before deciding.
		#
		# @parameter timeout [Numeric, nil] Accepted for interface compatibility. A non-nil timeout
		#   is not supported by this fiber-native queue.
		# @returns [Object, nil] The front item, or `nil` if the queue is closed and empty.
		def pop(timeout: nil)
			raise ArgumentError, "Non-nil timeout is not supported!" unless timeout.nil?
			
			until !@items.empty?
				return nil if @closed
				
				@available_item.wait
			end
			
			return shift_item
		end
		
		# Compatibility with {Queue#dequeue}.
		def dequeue(timeout: nil)
			self.pop(timeout: timeout)
		end
		
		# Finish a reservation by removing the front item and freeing one unit of capacity.
		#
		# @parameter expected [Object, nil] If given, the front item must equal this value. This
		#   guards against committing a different item than the one that was reserved.
		# @returns [Object] The item that was removed.
		def commit(expected: nil)
			item = front!("commit")
			
			if expected && item != expected
				raise ArgumentError, "Reserved item #{item.inspect} does not match expected #{expected.inspect}!"
			end
			
			return shift_item
		end
		
		# Finish a reservation by refusing the front item.
		#
		# The item is removed and its capacity freed, and a terminal {Rejection} receipt is returned
		# so the producer can recognize the definitive outcome.
		#
		# @parameter reason [Object, nil] Why the item was rejected.
		# @parameter expected [Object, nil] If given, the front item must equal this value.
		# @returns [Rejection]
		def reject(reason: nil, expected: nil)
			item = front!("reject")
			
			if expected && item != expected
				raise ArgumentError, "Reserved item #{item.inspect} does not match expected #{expected.inspect}!"
			end
			
			shift_item
			
			return Rejection.new(item, reason: reason)
		end
		
		# Signal the queue with a value, the same as {#enqueue}.
		def signal(value = nil)
			self.push(value)
		end
		
		# Wait for an item to be available and remove it, the same as {#dequeue}.
		def wait
			self.dequeue
		end
		
		private
		
		# Verify that there is a reserved front item to act upon.
		def front!(operation)
			raise "Cannot #{operation} a reservation: the queue is empty!" if @items.empty?
			
			return @items.first
		end
		
		# Remove the front item and wake a producer waiting for space.
		def shift_item
			item = @items.shift
			@available_space.signal
			return item
		end
	end
end
