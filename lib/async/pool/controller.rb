# frozen_string_literal: true

# Released under the MIT License.
# Copyright, 2019-2026, by Samuel Williams.
# Copyright, 2020, by Simon Perepelitsa.
# Copyright, 2024, by Thomas Morgan.
# Copyright, 2025, by Jean Boussier.
# Copyright, 2026, by William T. Nelson.

require "console/logger"

require "async"
require "async/semaphore"

require "set"
require "thread"

module Async
	module Pool
		# A resource pool controller.
		class Controller
			# Raised when a caller would have to wait but the waiting limit for its group has already been reached.
			class WaitLimitError < RuntimeError
				# @parameter group [Object] The group which reached its waiting limit.
				# @parameter limit [Integer] The waiting limit for the group.
				def initialize(group, limit)
					@group = group
					@limit = limit

					super("The waiting limit of #{limit} for group #{group.inspect} has been reached!")
				end

				# @attribute [Object] The group which reached its waiting limit.
				attr :group

				# @attribute [Integer] The waiting limit for the group.
				attr :limit
			end

			# Create a new resource pool, using the given block to create new resources.
			def self.wrap(**options, &block)
				self.new(block, **options)
			end

			# Create a new resource pool.
			#
			# @parameter constructor [Proc] A block which creates a new resource.
			# @parameter limit [Integer | Nil] The maximum number of resources that this pool can have at any given time. If nil, the pool can have an unlimited number of resources.
			# @parameter concurrency [Integer] The maximum number of concurrent tasks that can be creating a new resource. Defaults to 1 to ensure the pool limit is enforced. Higher values may result in more resources being created than the limit under high load.
			# @parameter policy [Policy] The pool policy.
			# @parameter waiting_limit [Integer | Nil] The default maximum number of tasks which may wait for a resource, per group. If nil, there is no limit.
			# @parameter waiting_limits [Hash(Object, Integer) | Integer | Nil] Per-group waiting limits, or a single default waiting limit.
			def initialize(constructor, limit: nil, concurrency: 1, policy: nil, tags: nil, waiting_limit: nil, waiting_limits: nil)
				@constructor = constructor
				@limit = limit

				# This semaphore is used to limit the number of concurrent tasks which are creating new resources.
				@guard = Async::Semaphore.new(concurrency)

				@policy = policy
				@gardener = nil

				@tags = tags

				# Per-group limits and the default for groups which don't specify one:
				if waiting_limits.is_a?(Hash)
					@waiting_limits = waiting_limits.dup
				else
					@waiting_limits = {}
					waiting_limit ||= waiting_limits
				end
				@waiting_limit = waiting_limit

				# All allocated resources. Each resource is tracked by identity, irrespective of any value equality it may define:
				@resources = {}.compare_by_identity

				# Resources which may be available to be acquired. Resources are compared by identity and acquired in insertion order. Adding an existing resource preserves its position; a fully utilized resource is removed and reinserted at the end when capacity becomes available again.
				# This set may contain false positives, or resources which were okay but have since entered a state which is unusable.
				@available = Set.new.compare_by_identity

				# Tasks waiting to acquire a resource, in the order in which they started waiting. Waiting tasks share the same resource pool, regardless of their group.
				@waiting = []
				@waiting_sequence = 0

				# Incremented whenever the pool's state changes, so that waiting requests know when to re-check:
				@generation = 0

				# Used to signal when a resource has been released:
				@mutex = Thread::Mutex.new
				@condition = Thread::ConditionVariable.new
			end

			# A waiting request.
			class Waiter
				def initialize(group, sequence, task)
					@group = group
					@sequence = sequence
					@task = task
					@state = :waiting
				end

				attr :group
				attr :sequence
				attr :task
				attr_accessor :state
			end
			
			# @attribute [Proc] The constructor used to create new resources.
			attr :constructor
			
			# @attribute [Integer] The maximum number of resources that this pool can have at any given time.
			attr_accessor :limit
			
			# Generate a human-readable representation of the pool.
			def to_s
				if @resources.empty?
					"\#<#{self.class}(#{usage_string})>"
				else
					"\#<#{self.class}(#{usage_string}) #{availability_summary.join(';')}>"
				end
			end
			
			# Generate a JSON representation of the pool.
			def as_json(...)
				{
					limit: @limit,
					concurrency: @guard.limit,
					usage: @resources.size,
					availability_summary: self.availability_summary,
				}
			end
			
			# Generate a JSON representation of the pool.
			def to_json(...)
				as_json.to_json(...)
			end
			
			# @attribute [Integer] The maximum number of concurrent tasks that can be creating a new resource.
			def concurrency
				@guard.limit
			end
			
			# Set the maximum number of concurrent tasks that can be creating a new resource.
			def concurrency= value
				@guard.limit = value
			end
			
			# @attribute [Policy] The pool policy.
			attr_accessor :policy
			
			# @attribute [Hash(Resource, Integer)] all allocated resources, and their associated usage.
			attr :resources

			# @attribute [Array(String)] The name of the pool.
			attr_accessor :tags

			# @attribute [Integer | Nil] The default maximum number of tasks which may wait for a resource, per group.
			attr_accessor :waiting_limit

			# The number of resources in the pool.
			def size
				@resources.size
			end
			
			# Whether the pool has any active resources.
			def active?
				!@resources.empty?
			end
			
			# Whether there are resources which are currently in use.
			def busy?
				@resources.collect do |_, usage|
					return true if usage > 0
				end
				
				return false
			end
			
			# Whether there are available resources, i.e. whether {#acquire} can reuse an existing resource.
			def available?
				@available.any?
			end
			
			# Wait until a pool resource has been freed.
			# @deprecated Use {wait_until_free} instead.
			def wait
				@mutex.synchronize do
					@condition.wait(@mutex)
				end
			end
			
			# Wait until the pool is not busy (no resources in use).
			def wait_until_free
				@mutex.synchronize do
					if busy?
						yield self if block_given?
						
						# Wait until the pool is not busy:
						@condition.wait(@mutex) while busy?
					end
				end
			end
			
			# Whether the pool is empty.
			def empty?
				@resources.empty?
			end

			# Acquire a resource from the pool. If a block is provided, the resource will be released after the block has been executed.
			#
			# @parameter group [Object] The group this request belongs to. Groups share the same resources but have independent waiting limits. Defaults to `nil`.
			# @parameter waiting_limit [Integer | Nil] The maximum number of requests from this group which may wait for a resource. If nil, the group's configured limit is used.
			# @yields {|resource| ...} The resource.
			# @raises [WaitLimitError] If the group already has the maximum number of waiting requests.
			def acquire(group: nil, waiting_limit: nil)
				resource = wait_for_resource(group, waiting_limit)

				return resource unless block_given?

				begin
					yield resource
				ensure
					release(resource)
				end
			end

			# The number of requests waiting to acquire a resource.
			#
			# @parameter group [Object] If given, only count requests from this group.
			def waiting_count(group: nil)
				@mutex.synchronize do
					if group.nil?
						@waiting.size
					else
						@waiting.count{|waiter| waiter.group == group}
					end
				end
			end

			# Make the resource resources and let waiting tasks know that there is something resources.
			def release(resource)
				unless usage = decrement_usage(resource)
					return false
				end

				if resource.reusable?
					@available.add(resource)
				else
					# The resource must not be acquired again, but it cannot be retired until all existing users have released it:
					@available.delete(resource)

					if usage.zero?
						retire(resource)
						resource = nil
						return true
					end
				end

				@mutex.synchronize{notify}

				# @policy.released(self, resource)

				resource = nil
				return true
			ensure
				retire(resource) if resource
			end
			
			# Drain the pool, closing all resources.
			def drain
				Console.debug(self, "Draining pool...", size: @resources.size)
				
				# Enumerate all existing resources and retire them:
				while resource = acquire_existing_resource
					retire(resource)
				end
			end
			
			# Drain the pool, clear all resources, and stop the gardener.
			def close
				self.drain
				
				@available.clear
				@gardener&.stop
			end
			
			# Retire (and close) all unused resources. If a block is provided, it should implement the desired functionality for unused resources.
			# @parameter retain [Integer] the minimum number of resources to retain.
			# @yields {|resource| ...} Any unused resource.
			def prune(retain = 0)
				unused = []
				
				# This code must not context switch:
				@resources.each do |resource, usage|
					if usage.zero?
						unused << resource
					end
				end
				
				# It's okay for this to context switch:
				unused.each do |resource|
					if block_given?
						yield resource
					else
						retire(resource)
					end
					
					break if @resources.size <= retain
				end
				
				# Update availability list:
				@available.clear
				@resources.each do |resource, usage|
					if usage < resource.concurrency and resource.reusable?
						@available << resource
					end
				end
				
				return unused.size
			end
			
			# Retire a specific resource.
			def retire(resource)
				Console.debug(self){"Retire #{resource}"}
				
				return false unless @resources.delete(resource)
				
				resource.close

				@mutex.synchronize{notify}

				return true
			end
			
			protected
			
			def start_gardener
				return if @gardener
				
				@gardener = true
				
				Async(transient: true, annotation: "#{self.class} Gardener") do |task|
					@gardener = task
					
					while true
						@policy&.call(self)
						self.wait
					end
				ensure
					@gardener = nil
					self.close
				end
			end
			
			def usage_string
				"#{@resources.size}/#{@limit || '∞'}"
			end
			
			def availability_summary
				@resources.collect do |resource, usage|
					"#{usage}/#{resource.concurrency}#{resource.viable? ? nil : '*'}/#{resource.count}"
				end
			end
			
			# def usage
			# 	@resources.count{|resource, usage| usage > 0}
			# end
			#
			# def free
			# 	@resources.count{|resource, usage| usage == 0}
			# end
			
			def wait_for_resource(group = nil, waiting_limit = nil)
				# If nobody is waiting, we may acquire a resource directly. This preserves the ability
				# to create resources concurrently:
				nobody_waiting = @mutex.synchronize do
					prune_cancelled_waiters
					@waiting.empty?
				end

				if nobody_waiting
					if resource = available_resource
						return resource
					end
				end

				waiter = enqueue_waiter(group, waiting_limit)
				resource = nil

				begin
					resource = wait_for_waiter(waiter)
				rescue Exception
					# The request is no longer valid: release its waiting slot. If it had already been
					# given a resource which it never accepted, return that resource to the pool:
					abandon_waiter(waiter, resource)
					raise
				end

				# Be careful not to context switch or fail here.
				return resource
			end

			# Register a request in the ordered waiting queue. This must not introduce a context switch between checking for an available resource and becoming visible to other waiting requests.
			# @raises [WaitLimitError] If the group's waiting limit has been reached.
			def enqueue_waiter(group, waiting_limit)
				limit = waiting_limit || group_waiting_limit(group)

				@mutex.synchronize do
					prune_cancelled_waiters

					if limit and @waiting.count{|waiter| waiter.group == group} >= limit
						raise WaitLimitError.new(group, limit)
					end

					waiter = Waiter.new(group, @waiting_sequence += 1, Async::Task.current?)
					@waiting.push(waiter)

					return waiter
				end
			end

			# Wait until this request is at the front of the queue, then let it borrow or create a resource. Only the first waiting request is allowed to do this, so requests receive resources in the order in which they started waiting.
			def wait_for_waiter(waiter)
				generation = nil

				while true
					@mutex.synchronize do
						while @waiting.first != waiter
							raise_cancelled if waiter.state == :canceled
							@condition.wait(@mutex)
						end

						raise_cancelled if waiter.state == :canceled

						generation = @generation
					end

					resource = available_resource

					if resource
						accepted = false

						begin
							@mutex.synchronize do
								if waiter.state == :canceled or task_cancelled?
									# We were cancelled before accepting the resource; don't keep it:
									accepted = false
								else
									waiter.state = :acquired
									remove_waiter(waiter)
									notify
									accepted = true
								end
							end
						rescue Exception
							# A cancellation may arrive while we are acquiring the lock. The resource
							# must not be lost: return it to the pool before propagating:
							release(resource) unless accepted
							raise
						end

						if accepted
							return resource
						else
							release(resource)
							raise_cancelled
						end
					end

					@mutex.synchronize do
						while @waiting.first == waiter and @generation == generation
							raise_cancelled if waiter.state == :canceled
							@condition.wait(@mutex)
						end
					end
				end
			end

			# Remove a waiting request which can no longer proceed. If it was handed a resource, make that resource, and the waiting slot, available to subsequent requests.
			def abandon_waiter(waiter, resource = nil)
				@mutex.synchronize do
					waiter.state = :canceled
					remove_waiter(waiter)
					notify
				end

				if resource
					release(resource)
				end
			end

			def remove_waiter(waiter)
				if index = @waiting.index(waiter)
					@waiting.delete_at(index)
					return true
				end

				return false
			end

			# Waiting requests whose tasks have been cancelled must not continue to occupy waiting slots.
			def prune_cancelled_waiters
				pruned = false

				@waiting.delete_if do |waiter|
					if waiter.task&.cancelled?
						waiter.state = :canceled
						pruned = true
					else
						false
					end
				end

				# Let the next request proceed if we removed the head:
				notify if pruned
			end

			def raise_cancelled
				raise Async::Cancel, "Task was cancelled!"
			end

			def task_cancelled?
				Async::Task.current?&.cancelled?
			end

			# @returns [Integer | Nil] The waiting limit configured for the given group.
			def group_waiting_limit(group)
				if @waiting_limits.key?(group)
					@waiting_limits[group]
				else
					@waiting_limit
				end
			end

			# Notify waiting requests that the pool has changed. Must be called while holding the mutex.
			def notify
				@generation += 1
				@condition.broadcast
			end

			# @returns [Object] A new resource in a "used" state.
			def create_resource
				self.start_gardener
				
				# This might return nil, which means creating the resource failed.
				if resource = @constructor.call
					@resources[resource] = 1
					
					# Make the resource available if it can be used multiple times:
					if resource.concurrency > 1
						@available.add(resource)
					end
				end
				
				# @policy.created(self, resource)
				
				return resource
			end
			
			# @returns [Object] An existing resource in a "used" state.
			def available_resource
				resource = nil
				
				@guard.acquire do
					resource = acquire_or_create_resource
				end
				
				return resource
			rescue Exception
				release(resource) if resource
				raise
			end
			
			private
			
			def decrement_usage(resource)
				usage = @resources[resource]
				return unless usage
				
				if usage.zero?
					raise "Trying to reuse unacquired resource: #{resource}!"
				end
				
				return @resources[resource] = usage - 1
			end
			
			# Acquire an existing resource with zero usage.
			# If there are resources that are in use, wait until they are released.
			def acquire_existing_resource
				while @resources.any?
					@resources.each do |resource, usage|
						if usage == 0
							return resource
						end
					end
					@mutex.synchronize{@condition.wait(@mutex)}
				end
				# Only when the pool has been completely drained, return nil:
				return nil
			end
			
			def acquire_or_create_resource
				while resource = @available.first
					if usage = @resources[resource] and usage < resource.concurrency
						if resource.viable?
							usage = (@resources[resource] += 1)
							
							if usage == resource.concurrency
								# The resource is used up to it's limit:
								@available.delete(resource)
							end
							
							return resource
						else
							@available.delete(resource)
							retire(resource) if usage.zero?
						end
					else
						# The resource has been removed already, so skip it and remove it from the availability list.
						@available.delete(resource)
					end
				end
				
				if @limit.nil? or @resources.size < @limit
					Console.debug(self){"No available resources, allocating new one..."}
					
					return create_resource
				end
			end
		end
	end
end
