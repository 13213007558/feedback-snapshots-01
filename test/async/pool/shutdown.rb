# frozen_string_literal: true

# Released under the MIT License.
# Copyright, 2026, by Samuel Williams.

# Local acceptance for graceful pool shutdown (FB-20261208-WORK-57427).
#
# These specs drive the real Controller shutdown path with recording resources
# and deterministic event queues. They distinguish:
#
#   - idle resources already closed by the drain;
#   - resources still held by borrowers at the shutdown checkpoint;
#   - the point at which `close` returns and completion may be announced;
#   - a borrow waiter that is cancelled before the returns;
#   - a task that ends in a business error and whose resource is retired;
#   - the response to borrows attempted during/after shutdown;
#   - idempotent repeated shutdown (each underlying `close` exactly once).

require "async/pool/controller"
require "async/pool/resource"
require "async/queue"

require "nonblocking_resource"
require "sus/fixtures/async/reactor_context"

class ShutdownBusinessError < StandardError
end

# Records every underlying `close` in a shared audit log and exposes event
# queues so the orchestration is deterministic.
class ShutdownRecordingResource < Async::Pool::Resource
	attr_reader :label, :close_count, :close_signal, :business_entered

	def initialize(label, close_log)
		super(1)
		@label = label
		@close_log = close_log
		@close_count = 0
		@broken = false
		@close_signal = Async::Queue.new
		@business_entered = Async::Queue.new
	end

	def inspect
		"#<ShutdownRecordingResource #{@label} closed=#{@closed} broken=#{@broken}>"
	end

	def mark_broken!
		@broken = true
	end

	def viable?
		!@closed && !@broken
	end

	def reusable?
		!@closed && !@broken
	end

	def close
		@close_count += 1
		@close_log << [@label, @close_count]
		@close_signal.enqueue(@label)
		super
	end

	def await_close(timeout: 10)
		item = @close_signal.dequeue(timeout: timeout)
		raise "timed out waiting for close on #{@label}" if item.nil?

		return item
	end
end

describe Async::Pool::Controller do
	include Sus::Fixtures::Async::ReactorContext

	def wait_until(timeout: 10)
		deadline = Process.clock_gettime(Process::CLOCK_MONOTONIC) + timeout

		until yield
			raise "timed out waiting for condition" if Process.clock_gettime(Process::CLOCK_MONOTONIC) > deadline

			Async::Task.current.yield
		end
	end

	# Normalize a borrow attempt into a record of its actual response.
	def borrow_response(pool)
		resource = pool.acquire
		[:acquired, resource]
	rescue => error
		[:rejected, error.class, error.message]
	end

	def build_drill_pool(resources)
		construction = Async::Queue.new
		construction.enqueue(*resources)
		constructed = []

		pool = Async::Pool::Controller.new(
			lambda do
				resource = construction.dequeue(timeout: 10)
				raise "constructor queue exhausted" if resource.nil?

				constructed << resource
				resource
			end,
			limit: resources.size
		)

		return pool, constructed
	end

	with "graceful shutdown handover" do
		it "records closes, task results and borrow responses for the full drill" do
			close_log = []
			r_idle = ShutdownRecordingResource.new("idle", close_log)
			r_ok = ShutdownRecordingResource.new("ok", close_log)
			r_bad = ShutdownRecordingResource.new("bad", close_log)

			pool, constructed = build_drill_pool([r_idle, r_ok, r_bad])
			gardener = nil

			begin
				# Setup lease representing the idle object, held until drain reaps it.
				idle_lease = pool.acquire
				gardener = pool.instance_variable_get(:@gardener)
				expect(idle_lease).to be_equal(r_idle)

				# T-OK: normal task which returns `ok` when its work gate opens.
				ok_gate = Async::Queue.new
				ok = {resource: nil, outcome: nil, error: nil}
				t_ok = Async do
					begin
						pool.acquire do |resource|
							ok[:resource] = resource
							r_ok.business_entered.enqueue("ok-work")
							ok_gate.dequeue(timeout: 10)
						end
						ok[:outcome] = :returned
					rescue => error
						ok[:error] = error
						ok[:outcome] = [:error, error.class]
					end
				end

				expect(r_ok.business_entered.dequeue(timeout: 10)).to be == "ok-work"
				expect(ok[:resource]).to be_equal(r_ok)

				# T-BAD: task ends in a business error; its resource is retired.
				bad_gate = Async::Queue.new
				bad = {resource: nil, outcome: nil}
				t_bad = Async do
					resource = pool.acquire
					bad[:resource] = resource
					r_bad.business_entered.enqueue("bad-work")

					begin
						bad_gate.dequeue(timeout: 10)
						raise ShutdownBusinessError, "business failed on bad"
					rescue ShutdownBusinessError => error
						bad[:outcome] = [:business_error, error.class, error.message]
						resource.mark_broken!
						pool.release(resource)
					end
				end

				expect(r_bad.business_entered.dequeue(timeout: 10)).to be == "bad-work"
				expect(bad[:resource]).to be_equal(r_bad)

				# W: a queued borrow waiter while all three leases are held.
				w_started = Async::Queue.new
				w_outcome = nil
				w_task = Async do
					w_started.enqueue(:started)
					begin
						pool.acquire
						w_outcome = :acquired_unexpectedly
					rescue Async::Cancel => error
						w_outcome = [:cancelled, error.class]
					rescue => error
						w_outcome = [:error, error.class]
					end
				end

				expect(w_started.dequeue(timeout: 10)).to be == :started
				sleep(0.05)
				expect(w_outcome).to be_nil
				expect(pool.size).to be == 3
				expect(pool.resources[r_idle]).to be == 1
				expect(pool.resources[r_ok]).to be == 1
				expect(pool.resources[r_bad]).to be == 1

				# S: the task which performs shutdown and records completion.
				shutdown = {completed: false, closed_after: nil, closes_at_completion: nil, error: nil}
				s_task = Async do
					begin
						pool.close
						shutdown[:completed] = true
						shutdown[:closed_after] = pool.closed?
						shutdown[:closes_at_completion] = close_log.dup
					rescue => error
						shutdown[:error] = error
					end
				end

				wait_until { pool.closing? }
				sleep(0.02)
				expect(pool.closing?).to be == true
				expect(pool.closed?).to be == false
				expect(shutdown[:completed]).to be == false

				# New borrows are refused as soon as shutdown starts.
				closing_probe = borrow_response(pool)
				expect(closing_probe[0]).to be == :rejected
				expect(closing_probe[1]).to be == Async::Pool::ClosedError

				# Cancel W before any return; held leases must be unaffected.
				w_task.cancel
				w_task.wait
				expect(w_outcome&.first).to be == :cancelled
				expect(constructed.size).to be == 3
				expect(close_log).to be(:empty?)
				expect(pool.resources[r_idle]).to be == 1
				expect(pool.resources[r_ok]).to be == 1
				expect(pool.resources[r_bad]).to be == 1

				# (a) Return the setup idle lease: drain closes the idle object first.
				pool.release(idle_lease)
				r_idle.await_close
				expect(r_idle.close_count).to be == 1
				expect(r_idle).to be(:closed?)
				expect(close_log).to be == [["idle", 1]]
				expect(pool.resources).not.to be(:key?, r_idle)
				expect(r_ok.close_count).to be == 0
				expect(r_bad.close_count).to be == 0
				expect(r_ok).not.to be(:closed?)
				expect(r_bad).not.to be(:closed?)
				expect(pool.resources[r_ok]).to be == 1
				expect(pool.resources[r_bad]).to be == 1
				expect(pool.closing?).to be == true
				expect(pool.closed?).to be == false

				# (b) The normal task returns successfully and `ok` is closed once.
				ok_gate.enqueue(:go)
				t_ok.wait
				r_ok.await_close
				expect(ok[:outcome]).to be == :returned
				expect(ok[:error]).to be_nil
				expect(r_ok.close_count).to be == 1
				expect(close_log).to be == [["idle", 1], ["ok", 1]]
				expect(pool.resources[r_bad]).to be == 1

				# (c) The business-error task retires `bad` after the error.
				bad_gate.enqueue(:go)
				t_bad.wait
				r_bad.await_close
				expect(bad[:outcome]).to be == [:business_error, ShutdownBusinessError, "business failed on bad"]
				expect(r_bad.close_count).to be == 1
				expect(r_bad).to be(:closed?)
				expect(close_log).to be == [["idle", 1], ["ok", 1], ["bad", 1]]
				expect(pool.resources).not.to be(:key?, r_bad)

				# Completion is announced only after the drain is fully empty.
				s_task.wait
				expect(shutdown[:completed]).to be == true
				expect(shutdown[:error]).to be_nil
				expect(shutdown[:closed_after]).to be == true
				expect(pool.closed?).to be == true
				expect(pool.resources).to be(:empty?)
				expect(shutdown[:closes_at_completion]).to be == [["idle", 1], ["ok", 1], ["bad", 1]]

				# Repeated shutdown triggers never close objects again.
				pool.close
				pool.close
				duplicate = Async { pool.close }
				duplicate.wait
				expect(close_log).to be == [["idle", 1], ["ok", 1], ["bad", 1]]
				expect([r_idle, r_ok, r_bad].all? { |resource| resource.close_count == 1 }).to be == true
				expect(pool.closed?).to be == true

				# The response to a brand-new borrow after shutdown.
				post_probe = borrow_response(pool)
				expect(post_probe[0]).to be == :rejected
				expect(post_probe[1]).to be == Async::Pool::ClosedError

				block_entered = false
				expect do
					pool.acquire { block_entered = true }
				end.to raise_exception(Async::Pool::ClosedError)
				expect(block_entered).to be == false
				expect(constructed.size).to be == 3
				expect(close_log.size).to be == 3

				gardener&.wait
			ensure
				pool&.close
				gardener&.wait rescue nil
			end
		end

		it "closes an idle resource exactly once and rejects later borrows" do
			close_log = []
			resource = ShutdownRecordingResource.new("idle-only", close_log)
			pool = Async::Pool::Controller.new(-> { resource })

			borrowed = pool.acquire
			pool.release(borrowed)
			expect(pool.available.to_a).to be == [resource]

			pool.close
			expect(resource.close_count).to be == 1
			expect(resource).to be(:closed?)
			expect(pool.closed?).to be == true

			pool.close
			expect(resource.close_count).to be == 1

			expect do
				pool.acquire
			end.to raise_exception(Async::Pool::ClosedError)
		end

		it "propagates a business error from the acquire block and closes once at shutdown" do
			close_log = []
			resource = ShutdownRecordingResource.new("error-path", close_log)
			pool = Async::Pool::Controller.new(-> { resource }, limit: 1)

			captured = nil
			task = Async do
				pool.acquire do |_resource|
					raise ShutdownBusinessError, "uncaught business failure"
				end
			rescue => error
				captured = error
			end
			task.wait

			expect(captured.class).to be == ShutdownBusinessError
			expect(captured.message).to be == "uncaught business failure"
			expect(pool.resources[resource]).to be == 0
			expect(resource.close_count).to be == 0

			pool.close
			resource.await_close
			expect(resource.close_count).to be == 1
			expect(close_log).to be == [["error-path", 1]]

			expect do
				pool.acquire
			end.to raise_exception(Async::Pool::ClosedError)
		end

		it "fails a queued borrow with ClosedError when shutdown overtakes its wait" do
			close_log = []
			resource = ShutdownRecordingResource.new("held", close_log)
			pool = Async::Pool::Controller.new(-> { resource }, limit: 1)

			held = pool.acquire
			expect(pool.resources[resource]).to be == 1

			w_started = Async::Queue.new
			w_outcome = nil
			w_task = Async do
				w_started.enqueue(:started)
				begin
					pool.acquire
					w_outcome = :acquired
				rescue Async::Cancel => error
					w_outcome = [:cancelled, error.class]
				rescue => error
					w_outcome = [:rejected, error.class]
				end
			end
			expect(w_started.dequeue(timeout: 10)).to be == :started
			sleep(0.05)

			s_task = Async do
				pool.close
			end
			wait_until { pool.closing? }

			# Return the held lease: the drain retires the resource and broadcasts,
			# which wakes the queued waiter; the shutdown gate wins.
			pool.release(held)

			w_task.wait
			s_task.wait

			expect(w_outcome).to be == [:rejected, Async::Pool::ClosedError]
			expect(resource.close_count).to be == 1
			expect(close_log).to be == [["held", 1]]
			expect(pool.closed?).to be == true
		end
	end
end
