# frozen_string_literal: true

# Released under the MIT License.
# Copyright, 2019-2026, by Samuel Williams.
# Copyright, 2026, by Tavian Barnes.

require_relative "list"
require_relative "task"
require_relative "queue"

module Async
	# A general purpose synchronisation primitive, which allows one task to wait for a number of other tasks to complete. It can be used in conjunction with {Semaphore}.
	#
	# @public Since *Async v1*.
	class Barrier
		# Initialize the barrier.
		# @parameter parent [Task | Semaphore | Nil] The parent for holding any children tasks.
		# @public Since *Async v1*.
		def initialize(parent: nil)
			@tasks = List.new
			@finished = Queue.new
			@condition = Condition.new

			# Monotonic counter stamping nodes with their actual completion order:
			@completion_sequence = 0

			# Active point-in-time scopes which receive a fan-out of completion events:
			@scopes = []

			@parent = parent
		end

		class TaskNode < List::Node
			def initialize(task)
				@task = task

				# Assigned by the barrier when the task finishes; lets a scope replay
				# already-completed members in the order they actually completed.
				@sequence = nil
			end

			attr :task
			attr_accessor :sequence
		end

		private_constant :TaskNode
		
		# Number of tasks being held by the barrier.
		def size
			@tasks.size
		end
		
		# All tasks which have been invoked into the barrier.
		attr :tasks
		
		# Execute a child task and add it to the barrier.
		# @asynchronous Executes the given block concurrently.
		# @returns [Task] The task which was created to execute the block.
		def async(*arguments, parent: (@parent or Task.current), **options, &block)
			raise "Barrier is stopped!" if @finished.closed?
			
			waiting = nil
			
			task = parent.async(*arguments, **options) do |task, *arguments|
				# Create a new list node for the task and add it to the list of waiting tasks:
				node = TaskNode.new(task)
				@tasks.append(node)
				
				# Signal the outer async block that we have added the task to the list of waiting tasks, and that it can now wait for it to finish:
				waiting = node
				@condition.signal
				
				# Invoke the block, which may raise an error. If it does, we will still signal that the task has finished:
				block.call(task, *arguments)
			ensure
				# Stamp the node with its position in actual completion order before
				# any observer is notified:
				node.sequence = (@completion_sequence += 1)

				# Signal that the task has finished, which will unblock the waiting task:
				@finished.signal(node) unless @finished.closed?

				# Fan the completion out to every active scope; each scope owns a
				# private stream so observers never consume each other's notifications:
				notify_scopes(node)
			end
			
			# `parent.async` may yield before the child block executes, so we wait here until the child has appended itself to `@tasks`, ensuring `wait` cannot return early and miss tracking it:
			@condition.wait while waiting.nil?
			
			return task
		end
		
		# Whether there are any tasks being held by the barrier.
		# @returns [Boolean]
		def empty?
			@tasks.empty?
		end
		
		# Wait for all tasks to complete by invoking {Task#wait} on each waiting task, which may raise an error. As long as the task has completed, it will be removed from the barrier.
		#
		# @yields {|task| ...} If a block is given, the unwaited task is yielded. You must invoke {Task#wait} yourself. In addition, you may `break` if you have captured enough results.
		# @returns [Integer | Nil] The number of tasks which were waited for, or `nil` if there were no tasks to wait for.
		#
		# @asynchronous Will wait for tasks to finish executing.
		def wait
			return nil if @tasks.empty?
			count = 0
			
			while true
				# Wait for a task to finish (we get the task node):
				break unless waiting = @finished.wait
				count += 1
				
				# Remove the task as it is now finishing:
				@tasks.remove?(waiting)
				
				# Get the task:
				task = waiting.task
				
				# If a block is given, the user can implement their own behaviour:
				if block_given?
					yield task
				else
					# Wait for it to either complete or raise an error:
					task.wait
				end
				
				break if @tasks.empty?
			end

			return count
		end

		# Capture the tasks currently registered with this barrier as a fixed wait
		# range. The returned {Scope} only observes this registration-point snapshot;
		# tasks registered after the call are excluded and are left for later reports.
		#
		# Multiple scopes may overlap. Every scope receives its own completion stream,
		# so reading one scope's results or exceptions never consumes the completion
		# notifications of another scope; overlapping scopes independently receive
		# the same outcome, including the task's original exception. The shared
		# {#wait} behaviour is unchanged and still consumes the global completion queue.
		#
		# @returns [Scope] A point-in-time scope over the currently registered tasks.
		# @asynchronous This method does not wait; wait on the returned scope later.
		# @public Since *Async v2.47*.
		def scope
			Scope.new(self, @tasks.to_a)
		end

		# Alias for {#scope}: the returned range is a snapshot of the registration point.
		# @public Since *Async v2.47*.
		alias snapshot scope

		# @private Register a scope to receive completion fan-out events.
		def register_scope(scope)
			@scopes << scope
		end

		# @private Remove a scope from completion fan-out.
		def unregister_scope(scope)
			@scopes.delete(scope)
		end

		# @private Deliver a finished node to every active scope that contains it.
		def notify_scopes(node)
			@scopes.each do |scope|
				scope.deliver(node)
			end
		end

		# Cancel all tasks held by the barrier.
		# @asynchronous May wait for tasks to finish executing.
		def cancel
			@tasks.each do |waiting|
				waiting.task.cancel
			end
			
			@finished.close
		end
		
		# Backward compatibility alias for {#cancel}.
		# @deprecated Use {#cancel} instead.
		def stop
			cancel
		end

		# A fixed wait range captured by {Barrier#scope} at the registration point.
		#
		# A scope snapshots exactly the tasks already registered with the barrier.
		# Tasks registered afterwards are not members and never block this scope.
		# Each scope owns a private completion stream: the barrier fans every task
		# completion out to all active scopes that contain the task. Consequently,
		# overlapping scopes can be read independently, and after one observer has
		# read a result or an exception another observer still receives the same
		# outcome for the shared task (the task's promise replays its result or
		# raises its original exception to every waiter).
		#
		# Use {#each} to receive the member tasks in actual completion order and call
		# {Task#wait} on each one to obtain its result or raise its real error, or use
		# {#wait} for the same blocking semantics as {Barrier#wait}.
		#
		# @public Since *Async v2.47*.
		class Scope
			include Enumerable

			# @private Create a scope from a snapshot of barrier task nodes.
			def initialize(barrier, nodes)
				@barrier = barrier
				@nodes = nodes.dup
				@members = {}
				@nodes.each {|node| @members[node] = true}

				# Private, ordered completion stream. Unlike Barrier's shared
				# `@finished` queue, events pushed here are consumed by this scope only:
				@completions = Queue.new

				barrier.register_scope(self)

				# A member may already have finished before this scope was created
				# (e.g. a task that completed immediately after registration). Replay
				# such nodes in their stamped completion order before live events:
				already_finished = @nodes.select {|node| node.task.finished?}
				already_finished.sort_by! {|node| node.sequence || 0}
				already_finished.each {|node| @completions.push(node)}
			end

			# The tasks captured at the registration point, in registration order.
			# @returns [Array(Task)]
			def tasks
				@nodes.map(&:task)
			end

			# Alias for {#tasks}: the members of this scope.
			# @returns [Array(Task)]
			alias members tasks

			# Number of tasks captured by this scope.
			# @returns [Integer]
			def size
				@nodes.size
			end

			# Whether this scope captured no tasks.
			# @returns [Boolean]
			def empty?
				@nodes.empty?
			end

			# Whether the given task is one of the captured members.
			# @parameter task [Task]
			# @returns [Boolean]
			def include?(task)
				@nodes.any? {|node| node.task.equal?(task)}
			end

			# @private Receive a completion event from the barrier's fan-out.
			def deliver(node)
				@completions.push(node) if @members.key?(node)
			end

			# Iterate over the captured tasks in the order they actually completed.
			#
			# The order is the order in which each task's finishing ensure ran (the
			# same order consumed by {Barrier#wait}). Members that finished before
			# the scope was created are replayed first in that same order.
			#
			# @yields {|task| ...} Each member {Task} as it completes. Call {Task#wait}
			#   inside the block to read its result or raise its original error.
			# @returns [Scope] self when a block is given, otherwise an Enumerator.
			# @asynchronous Will wait for member tasks to finish executing.
			def each
				return to_enum(:each) unless block_given?

				begin
					@nodes.size.times do
						node = @completions.wait
						break if node.nil?
						yield node.task
					end
				ensure
					close
				end

				return self
			end

			# Wait for every task in this scope.
			#
			# With a block, each member task is yielded in completion order, mirroring
			# {Barrier#wait}; the caller invokes {Task#wait} to read outcomes. Without
			# a block, every member is waited on in completion order and the array of
			# results is returned; the first failure raises the task's original
			# exception, matching {Barrier#wait}.
			#
			# @yields {|task| ...} Each member {Task} as it completes.
			# @returns [Array(Object) | Scope] Results without a block, otherwise self.
			# @asynchronous Will wait for tasks to finish executing.
			def wait(&block)
				if block_given?
					each(&block)
				else
					results = []
					each {|task| results << task.wait}
					return results
				end
			end

			# Detach this scope from the barrier's completion fan-out before all of
			# its members have been consumed. The scope's private stream is abandoned;
			# other scopes and {Barrier#wait} are unaffected.
			# @returns [Scope]
			def close
				@barrier.unregister_scope(self)
				return self
			end
		end
	end
end
