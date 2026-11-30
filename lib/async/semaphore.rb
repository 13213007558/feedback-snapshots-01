# frozen_string_literal: true

# Released under the MIT License.
# Copyright, 2018-2024, by Samuel Williams.

require_relative "list"

module Async
	# A synchronization primitive, which limits access to a given resource.
	# @public Since *Async v1*.
	class Semaphore
		# @parameter limit [Integer] The maximum number of times the semaphore can be acquired before it blocks.
		# @parameter parent [Task | Semaphore | Nil] The parent for holding any children tasks.
		def initialize(limit = 1, parent: nil)
			@count = 0
			@limit = limit
			@waiting = List.new
			
			@parent = parent
		end
		
		# The current number of tasks that have acquired the semaphore.
		attr :count
		
		# The maximum number of tasks that can acquire the semaphore.
		attr :limit
		
		# The tasks waiting on this semaphore.
		attr :waiting
		
		# Allow setting the limit. This is useful for cases where the semaphore is used to limit the number of concurrent tasks, but the number of tasks is not known in advance or needs to be modified.
		#
		# On increasing the limit, some tasks may be immediately scheduled. On decreasing the limit, some tasks may execute until the count is < than the limit.
		#
		# @parameter limit [Integer] The new limit.
		def limit= limit
			@limit = limit
			
			# Grant any newly available capacity:
			grant
		end
		
		# Is the semaphore currently acquired?
		def empty?
			@count.zero?
		end
		
		# Whether trying to acquire this semaphore would block.
		def blocking?
			@count >= @limit
		end
		
		# Run an async task. Will wait until the semaphore is ready until spawning and running the task.
		def async(*arguments, parent: (@parent or Task.current), **options)
			acquire_permit
			
			released = false
			release_permit = proc do
				unless released
					released = true
					self.release
				end
			end
			
			begin
				parent.async(**options) do |task|
					begin
						yield task, *arguments
					ensure
						release_permit.call
					end
				end
			rescue Exception
				# If the task could not be scheduled, the permit must not be leaked:
				release_permit.call
				raise
			end
		end
		
		# Acquire the semaphore, block if we are at the limit.
		# If no block is provided, you must call release manually.
		# @yields {...} When the semaphore can be acquired.
		# @returns The result of the block if invoked.
		def acquire
			acquire_permit
			
			return unless block_given?
			
			begin
				return yield
			ensure
				self.release
			end
		end
		
		# Release the semaphore. Must match up with a corresponding call to `acquire`. Will release waiting fibers in FIFO order.
		def release
			# Extra releases must not manufacture capacity:
			@count -= 1 if @count > 0
			
			grant
		end
		
		private
		
		# A fiber waiting for a permit. The permit is reserved by {#grant} before the fiber is resumed, so a concurrent cancellation can return it exactly once:
		class FiberNode < List::Node
			def initialize(fiber)
				@fiber = fiber
				@granted = false
			end
			
			def alive?
				@fiber.alive?
			end
			
			def granted?
				@granted
			end
			
			# Mark the permit as granted, and schedule the fiber to continue on the next iteration of the event loop. Scheduling rather than transferring means the cancel operation that released the permit can finish cancelling the rest of the group first.
			def resume
				@granted = true
				Fiber.scheduler.push(self)
			end
			
			# Consume the grant, returning true if the fiber now owns a permit.
			def consume
				if @granted
					@granted = false
					return true
				end
				
				return false
			end
			
			def transfer
				@fiber.transfer
			end
		end
		
		private_constant :FiberNode
		
		# Reserve a permit, waiting for one to become available if necessary. When this method returns, the caller owns one permit.
		def acquire_permit
			return if @count < @limit and (@count += 1)
			
			node = FiberNode.new(Fiber.current)
			@waiting.append(node)
			
			begin
				# The node is removed from the waiting list when it is granted, so a grant can't be handed out twice:
				Fiber.scheduler.transfer until node.consume
			rescue Exception
				# If we were cancelled after the permit was reserved but before we could use it, return the permit to the semaphore:
				release if node.consume
				
				raise
			ensure
				@waiting.remove?(node)
			end
		end
		
		# Grant available permits to waiting fibers in FIFO order. Permits are reserved immediately, so releasing a permit can't be lost or handed out more than once.
		def grant
			while @count < @limit and node = @waiting.first
				@waiting.remove(node)
				
				if node.alive?
					@count += 1
					node.resume
				end
			end
		end
	end
end
