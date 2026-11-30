# frozen_string_literal: true

# Released under the MIT License.
# Copyright, 2026, by Samuel Williams.

require_relative "clock"

module Async
	# A resource whose release is tied to the task that currently owns it.
	#
	# A resource is created in an unreleased state and can be released exactly once. Releasing a resource more than once is a no-op, which makes it safe for an owner's `ensure` cleanup and a parent's final reaping to coexist without double-freeing the underlying resource.
	#
	# The object itself is intentionally minimal: it only tracks whether it has been released, and by whom. {ResourceGuard} is responsible for deciding *which* task is allowed to release it.
	#
	# @example Wrapping an in-memory resource.
	# 	resource = Async::Resource.new(:connection) do
	# 		# Release the underlying resource exactly once:
	# 		pool.close(:connection)
	# 	end
	class Resource
		# Create a new, unreleased resource.
		#
		# @parameter name [Object] An optional identifier used for debugging and assertions.
		# @yields {} The block that performs the actual release, invoked at most once.
		def initialize(name = nil, &block)
			@name = name
			@block = block
			
			@released = false
			@released_by = nil
		end
		
		# @returns [Object | Nil] The identifier supplied to the constructor.
		attr :name
		
		# @returns [Object | Nil] The owner that performed the release, or nil if it has not been released.
		attr :released_by
		
		# Whether the resource has already been released.
		# @returns [Boolean]
		def released?
			@released
		end
		
		# Release the resource, invoking the release block at most once.
		#
		# Subsequent calls are no-ops, so a resource can never be released twice even if both a child task and a parent task attempt it.
		#
		# @parameter by [Object] The owner performing the release, recorded for diagnostics.
		# @returns [Boolean] `true` if this call performed the release, `false` if it was already released.
		def release!(by: nil)
			return false if @released
			
			@released = true
			@released_by = by
			
			@block&.call
			
			return true
		end
	end
	
	# Coordinates the lifecycle of {Resource} instances across a parent task and its children, ensuring every resource is released exactly once.
	#
	# Ownership is explicit. A child that creates a resource registers itself as the owner via {#acquire} or {#register}. If that responsibility moves to another task (for example, a worker hands a connection to a dedicated closer), the new task calls {#transfer} and becomes the sole owner. When the owner finishes, it calls {#release} from an `ensure` block; the guard ignores a release from any task that is not the current owner, which prevents a parent and a child from both freeing the same resource during a concurrent shutdown.
	#
	# When the parent task is stopped, {#stop} waits for resources that are already in their cleanup section to be released within a configurable grace window. A task that never acquired a resource has nothing registered and therefore exits immediately on cancellation.
	class ResourceGuard
		# The outcome of a {ResourceGuard#stop} call, allowing the caller to distinguish a clean shutdown from a cleanup failure or an expired grace window.
		class Result
			# Create a result.
			#
			# @parameter status [Symbol] One of `:clean`, `:failed`, or `:timeout`.
			# @parameter released [Array(Resource)] Resources released while waiting.
			# @parameter remaining [Array(Resource)] Resources still registered when the call returned.
			# @parameter errors [Array(Exception)] Exceptions raised while releasing resources.
			def initialize(status, released, remaining, errors)
				@status = status
				@released = released
				@remaining = remaining
				@errors = errors
			end
			
			# @returns [Symbol] `:clean`, `:failed`, or `:timeout`.
			attr :status
			
			# @returns [Array(Resource)] Resources that were released while waiting.
			attr :released
			
			# @returns [Array(Resource)] Resources still registered when the call returned.
			attr :remaining
			
			# @returns [Array(Exception)] Exceptions raised by release blocks.
			attr :errors
			
			# All registered resources were released without error.
			def clean?
				@status == :clean
			end
			
			# At least one release block raised an exception.
			def failed?
				@status == :failed
			end
			
			# The grace window elapsed before every resource was released.
			def timeout?
				@status == :timeout
			end
			
			# @returns [String] A description of the result.
			def to_s
				"#<#{self.class} #{@status} released=#{@released.size} remaining=#{@remaining.size} errors=#{@errors.size}>"
			end
			
			alias inspect to_s
		end
		
		# Default grace window, in seconds, given to in-flight cleanup during {#stop}.
		DEFAULT_GRACE = 5
		
		# Create a new resource guard.
		#
		# @parameter grace [Numeric] The maximum time {#stop} waits for cleanup to finish.
		# @parameter clock [Object] The clock used to measure the grace window and to park the waiting task. Defaults to a wall clock backed by the fiber scheduler.
		def initialize(grace: DEFAULT_GRACE, clock: WallClock.new)
			@grace = grace
			@clock = clock
			
			# Maps each registered resource to its current owner:
			@owners = {}
			
			# The fiber currently parked inside {#stop}, if any:
			@waiter = nil
			
			# State collected by an in-progress {#stop} call:
			@released = nil
			@errors = nil
		end
		
		# @returns [Numeric] The configured grace window.
		attr :grace
		
		# @returns [Array(Resource)] The resources that are currently registered (not yet released).
		def resources
			@owners.keys
		end
		
		# Whether every registered resource has been released.
		def empty?
			@owners.empty?
		end
		
		# Register ownership of an existing resource.
		#
		# The given owner becomes responsible for eventually calling {#release}. Registering a resource that is already tracked updates its owner and is equivalent to an explicit {#transfer}.
		#
		# @parameter resource [Resource] The resource being acquired.
		# @parameter by [Object] The task taking ownership.
		# @returns [Resource] The registered resource.
		def register(resource, by: Task.current)
			@owners[resource] = by
			
			return resource
		end
		
		# Create and register a resource in one step.
		#
		# @parameter name [Object] An optional identifier.
		# @parameter by [Object] The task taking ownership.
		# @yields {} The release block forwarded to {Resource}.
		# @returns [Resource] The newly registered resource.
		def acquire(name = nil, by: Task.current, &block)
			register(Resource.new(name, &block), by: by)
		end
		
		# Transfer ownership of a resource to another task.
		#
		# After the transfer, only the new owner may release the resource. The previous owner's cleanup becomes a no-op for this resource, so responsibility is pinned to exactly one task.
		#
		# @parameter resource [Resource] The resource being handed off.
		# @parameter to [Object] The task taking ownership.
		# @raises [ArgumentError] If the resource is unknown or already released.
		# @returns [Object] The new owner.
		def transfer(resource, to:)
			raise ArgumentError, "Unknown resource!" unless @owners.key?(resource)
			raise ArgumentError, "Resource has already been released!" if resource.released?
			
			@owners[resource] = to
			
			return to
		end
		
		# Release a resource if the caller is its current owner.
		#
		# A release from a task that no longer owns the resource (for example, a parent racing with a child that already handed ownership away) is ignored, guaranteeing the resource is freed by exactly one task.
		#
		# When called during {#stop}, an exception raised by the resource's release block is captured into the {Result} rather than propagated. Outside of {#stop}, such an exception is re-raised so a failing cleanup is never silently lost.
		#
		# @parameter resource [Resource] The resource to release.
		# @parameter by [Object] The task attempting the release.
		# @returns [Boolean] `true` if this call released the resource, otherwise `false`.
		def release(resource, by: Task.current)
			# Only the current owner may release, and removing the resource from the registry happens a single time:
			return false unless @owners[resource].equal?(by)

			@owners.delete(resource)
			@released&.<<(resource)

			begin
				resource.release!(by: by)
			rescue => error
				# While a `#stop` is in progress, surface the failure through the result; otherwise let it propagate:
				raise unless @errors
				@errors << error
			ensure
				# Wake a parked `#stop` so it can re-evaluate the remaining resources:
				wake_waiter!
			end

			return true
		end
		
		# Wait for all registered resources to be released within the grace window.
		#
		# Resources already inside their cleanup section are given until the deadline to finish. The call returns as soon as the registry drains, or when the window elapses. The returned {Result} distinguishes a clean release, a cleanup exception, and an unfinished-but-expired shutdown.
		#
		# @returns [Result] The outcome of the shutdown.
		def stop
			# Collect everything that happens during this shutdown:
			released = @released = []
			errors = @errors = []
			
			deadline = @clock.now + @grace
			@waiter = Fiber.current
			
			begin
				until @owners.empty?
					remaining = deadline - @clock.now
					
					if remaining <= 0
						return Result.new(:timeout, released, @owners.keys, errors)
					end
					
					# Park until either a resource is released (an early wake) or the deadline passes:
					@clock.sleep(remaining)
				end
			ensure
				@waiter = nil
				@released = nil
				@errors = nil
			end
			
			status = errors.any? ? :failed : :clean
			
			return Result.new(status, released, [], errors)
		end
		
		private
		
		# Wake the fiber parked in {#stop}, if there is one. Safe to call when nobody is waiting.
		def wake_waiter!
			if waiter = @waiter
				@clock.wake(waiter)
			end
		end
		
		# A wall clock that parks a fiber through the scheduler's blocking interface and supports an explicit early wake via `unblock`.
		class WallClock
			def initialize
				@blocker = Object.new
			end
			
			# @returns [Numeric] The current monotonic time.
			def now
				Clock.now
			end
			
			# Park the given fiber for up to `duration` seconds or until {#wake} is called.
			def sleep(duration, fiber = Fiber.current)
				Fiber.scheduler.block(@blocker, duration)
			end
			
			# Resume a fiber parked in {#sleep} before its deadline.
			def wake(fiber)
				Fiber.scheduler.unblock(@blocker, fiber)
			end
		end
		
		private_constant :WallClock
	end
end
