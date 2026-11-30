# frozen_string_literal: true

# Released under the MIT License.
# Copyright, 2026, by Samuel Williams.

require "async"
require "async/resource_guard"
require "async/notification"
require "sus/fixtures/async"

# A manually advanced monotonic clock.
#
# Time only moves when {#advance} is called, so cleanup deadlines and ordering are deterministic and never depend on the operating system scheduler. Blocking fibers park without arming a real timer, which keeps the reactor responsive while the test drives time forward.
class VirtualClock
	Waiter = Struct.new(:deadline, :fiber)
	
	def initialize
		@now = 0
		@waiters = []
	end
	
	attr :now
	
	def sleep(duration, fiber = Fiber.current)
		@waiters << Waiter.new(@now + duration, fiber)
		Fiber.scheduler.transfer
	end
	
	def wake(fiber)
		@waiters.reject! { |waiter| waiter.fiber.equal?(fiber) }
		Fiber.scheduler.push(fiber)
	end

	def advance(amount)
		@now += amount

		due = @waiters.select { |waiter| waiter.deadline <= @now }
		@waiters -= due
		due.each { |waiter| Fiber.scheduler.push(waiter.fiber) }

		Fiber.scheduler.yield
	end
end

describe Async::Resource do
	it "releases at most once and records the owner" do
		owner = Object.new
		releases = 0
		resource = subject.new(:socket) { releases += 1 }
		
		expect(resource).not.to be(:released?)
		expect(resource.release!(by: owner)).to be == true
		expect(resource).to be(:released?)
		expect(resource.released_by).to be == owner
		expect(releases).to be == 1
		
		# A second release is a no-op, so double cleanup cannot double-free:
		expect(resource.release!(by: owner)).to be == false
		expect(releases).to be == 1
	end
end

describe Async::ResourceGuard do
	include Sus::Fixtures::Async::ReactorContext
	
	let(:clock) {VirtualClock.new}
	let(:grace) {10}
	let(:guard) {subject.new(grace: grace, clock: clock)}
	
	with "#acquire and #release" do
		it "tracks registered resources and drains on release" do
			resource = guard.acquire(:connection)
			
			expect(guard.resources).to be == [resource]
			expect(guard).not.to be(:empty?)
			
			expect(guard.release(resource)).to be == true
			expect(guard).to be(:empty?)
			expect(resource).to be(:released?)
		end
		
		it "ignores a release from a task that is not the owner" do
			resource = guard.acquire(:connection)
			stranger = Object.new
			
			expect(guard.release(resource, by: stranger)).to be == false
			expect(guard.resources).to be == [resource]
			expect(resource).not.to be(:released?)
			
			# The real owner can still release it exactly once:
			expect(guard.release(resource)).to be == true
			expect(guard).to be(:empty?)
		end
	end
	
	with "#release" do
		it "re-raises a cleanup exception outside of #stop" do
			failing = guard.acquire(:failing) { raise "boom" }

			expect do
				guard.release(failing)
			end.to raise_exception(RuntimeError, message: be =~ /boom/)

			# The resource is still unregistered exactly once despite the failure:
			expect(guard).to be(:empty?)
			expect(failing).to be(:released?)
		end
	end

	with "#transfer" do
		it "pins ownership to the receiving task" do
			resource = guard.acquire(:connection)
			new_owner = Object.new

			guard.transfer(resource, to: new_owner)

			# The previous owner can no longer release it:
			expect(guard.release(resource)).to be == false
			expect(resource).not.to be(:released?)

			# The new owner is the sole task allowed to release:
			expect(guard.release(resource, by: new_owner)).to be == true
			expect(guard).to be(:empty?)
		end

		it "rejects transferring an unknown resource" do
			expect do
				guard.transfer(Async::Resource.new(:orphan), to: Object.new)
			end.to raise_exception(ArgumentError, message: be =~ /Unknown resource/)
		end
	end
	
	with "#stop" do
		it "returns clean immediately when nothing is registered" do
			result = guard.stop
			
			expect(result).to be(:clean?)
			expect(result.status).to be == :clean
			expect(result.released).to be(:empty?)
			expect(result.remaining).to be(:empty?)
			expect(result.errors).to be(:empty?)
		end
		
		it "waits for in-flight cleanup and reports a clean release" do
			result = nil

			# Create the owning tasks first: greedy execution registers each resource and then parks it on the virtual clock, so both are tracked before shutdown begins:
			first_owner = Async::Task.current.async do
				first = guard.acquire(:first)
				clock.sleep(3)
				guard.release(first)
			end
			second_owner = Async::Task.current.async do
				second = guard.acquire(:second)
				clock.sleep(8)
				guard.release(second)
			end
			expect(guard.resources.map(&:name).sort).to be == [:first, :second]

			# The stopper now parks until both owners finish within the grace window:
			Async::Task.current.async { result = guard.stop }

			# Drive deterministic time past the last release (still within the grace of 10):
			5.times { clock.advance(2) }
			first_owner.wait
			second_owner.wait

			expect(result.status).to be == :clean
			expect(result.released.map(&:name).sort).to be == [:first, :second]
			expect(result.remaining).to be(:empty?)
			expect(guard).to be(:empty?)
		end

		it "captures a cleanup exception while still draining the resource" do
			result = nil

			owner = Async::Task.current.async do
				failing = guard.acquire(:failing) { raise "boom" }
				clock.sleep(2)
				guard.release(failing)
			end
			expect(guard.resources.map(&:name)).to be == [:failing]

			Async::Task.current.async { result = guard.stop }
			5.times { clock.advance(2) }
			owner.wait

			expect(result).to be(:failed?)
			expect(result.errors.size).to be == 1
			expect(result.errors.first.message).to be == "boom"
			expect(result.remaining).to be(:empty?)
			expect(guard).to be(:empty?)
		end

		it "returns timeout at the grace deadline when cleanup overruns the window" do
			result = nil
			returned_at = nil

			# The owner only finishes after the grace window has elapsed:
			slow_owner = Async::Task.current.async do
				slow = guard.acquire(:slow)
				clock.sleep(15)
				guard.release(slow)
			end
			expect(guard.resources.map(&:name)).to be == [:slow]

			Async::Task.current.async do
				result = guard.stop
				returned_at = clock.now
			end

			# Advance beyond the late release so every task settles, while the result was captured at the deadline:
			8.times { clock.advance(2) }
			slow_owner.wait

			expect(result).to be(:timeout?)
			expect(returned_at).to be == grace
			expect(result.remaining.map(&:name)).to be == [:slow]
		end

		it "can be reused after a timeout once the late resource is released" do
			# A shorter, dedicated grace so the first cycle deterministically overruns it:
			reuse_guard = subject.new(grace: 5, clock: clock)

			# First cycle overruns the grace window:
			slow_owner = Async::Task.current.async do
				slow = reuse_guard.acquire(:slow)
				clock.sleep(9)
				reuse_guard.release(slow)
			end

			first_result = nil
			Async::Task.current.async { first_result = reuse_guard.stop }
			5.times { clock.advance(2) }
			slow_owner.wait

			expect(first_result).to be(:timeout?)
			expect(reuse_guard).to be(:empty?)

			# The same guard coordinates a second, clean shutdown with its own result:
			second_owner = Async::Task.current.async do
				other = reuse_guard.acquire(:other)
				clock.sleep(2)
				reuse_guard.release(other)
			end

			second_result = nil
			Async::Task.current.async { second_result = reuse_guard.stop }
			2.times { clock.advance(2) }
			second_owner.wait

			expect(second_result).to be(:clean?)
			expect(second_result.released.map(&:name)).to be == [:other]
			expect(second_result.errors).to be(:empty?)
		end
	end

	with "parent shutdown" do
		it "releases each resource exactly once while a non-owner exits promptly" do
			first_work = Async::Notification.new
			first_cleanup = Async::Notification.new
			second_work = Async::Notification.new
			second_cleanup = Async::Notification.new
			first_done = Async::Notification.new
			second_done = Async::Notification.new

			inner_guard = nil
			first_child = second_child = idle_child = closer = nil
			events = []

			# A dedicated parent task is the one being stopped, leaving the outer task free to drive the scenario:
			parent = Async::Task.current.async do |task|
				inner_guard = subject.new(grace: 5, clock: clock)

				first_child = task.async do |owner|
					first = inner_guard.acquire(:first)
					begin
						first_work.wait
					ensure
						# Already inside the cleanup section: defer cancellation and only release once the cleanup gate opens:
						owner.defer_cancel do
							first_cleanup.wait
							inner_guard.release(first)
							events << :first_released
							first_done.signal
						end
					end
				end

				second_child = task.async do
					second = inner_guard.acquire(:second)

					# Ownership is handed to a dedicated closer before shutdown:
					closer = task.async do |closer_task|
						inner_guard.transfer(second, to: closer_task)
						begin
							second_work.wait
						ensure
							closer_task.defer_cancel do
								second_cleanup.wait
								inner_guard.release(second)
								events << :second_released
								second_done.signal
							end
						end
					end

					closer.wait
				end

				# This task never acquires a resource, so cancellation needs no cleanup:
				idle_child = task.async do
					Async::Notification.new.wait
				end

				Async::Notification.new.wait
			end

			# Let every child reach its deterministic blocking point:
			6.times { Fiber.scheduler.yield }

			expect(inner_guard.resources.map(&:name).sort).to be == [:first, :second]
			expect(first_child.status).to be == :running
			expect(closer.status).to be == :running

			# Stop the parent while the first owner is in its cleanup section and the second resource is mid hand-off:
			parent.cancel

			# The task that never acquired a resource exits promptly and never releases anything:
			idle_child.wait
			expect(idle_child.status).to be == :cancelled
			expect(events).to be(:empty?)
			# Both resources are still pending, held by their single owning task:
			expect(inner_guard.resources.map(&:name).sort).to be == [:first, :second]

			# Open the first owner's cleanup section: it releases its resource exactly once:
			first_cleanup.signal
			first_done.wait
			expect(events).to be == [:first_released]
			expect(inner_guard.resources.map(&:name)).to be == [:second]

			# Open the closer's cleanup section: the handed-off resource is released by the closer, not the original owner:
			second_cleanup.signal
			second_done.wait
			expect(events).to be == [:first_released, :second_released]

			result = inner_guard.stop

			expect(result).to be(:clean?)
			expect(inner_guard).to be(:empty?)

			# Every task, including the stopped parent and the non-owner, has settled:
			[parent, first_child, second_child, idle_child, closer].each do |task|
				expect(task.status).to be == :cancelled
			end
		end
	end
	
	with "the default wall clock" do
		it "coordinates a clean shutdown using real time" do
			wall_guard = subject.new(grace: 2)
			result = nil

			owner = Async::Task.current.async do
				resource = wall_guard.acquire(:real)
				Kernel.sleep(0.01)
				wall_guard.release(resource)
			end

			Async::Task.current.async { result = wall_guard.stop }
			owner.wait

			expect(result.status).to be == :clean
			expect(wall_guard).to be(:empty?)
		end
	end
end
