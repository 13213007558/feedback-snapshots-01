# frozen_string_literal: true

# Released under the MIT License.
# Copyright, 2026, by Samuel Williams.

# Verifies the optional per-borrow purpose authorization contract:
# health checks (viable?/probe) stay read-only, while the purpose is
# verified at the handoff boundary after the lease is claimed. A rejected
# or cancelled borrow rolls back only its own provisional lease.

require "async/pool/controller"
require "async/pool/resource"
require "async/queue"

require "sus/fixtures/async/reactor_context"

class Async::Pool::Controller
	attr :available
end

class PurposeRecordingResource < Async::Pool::Resource
	attr_reader :events, :business_calls, :auth_entered, :business_events, :close_count

	def initialize(concurrency: 1, allowed_purposes: nil, block_purpose: nil)
		super(concurrency)
		@events = []
		@business_calls = []
		@close_count = 0
		@allowed_purposes = allowed_purposes
		@block_purpose = block_purpose
		@auth_entered = Async::Queue.new
		@gate = Async::Queue.new
		@business_events = Async::Queue.new
	end

	def viable?
		@events << :health
		!@closed
	end

	def allow_purpose?(purpose)
		@events << [:authorize, purpose]
		@auth_entered.enqueue(purpose)
		@gate.dequeue(timeout: 10) if @block_purpose && purpose == @block_purpose

		allowed = @allowed_purposes.nil? || @allowed_purposes.include?(purpose)
		@events << [:authorize_result, purpose, allowed]
		return allowed
	end

	def handle(tag)
		@business_calls << tag
		@business_events.enqueue(tag)
	end

	def close
		@close_count += 1
		super
	end
end

describe Async::Pool::Controller do
	include Sus::Fixtures::Async::ReactorContext

	with "optional purpose authorization" do
		it "keeps the historical no-purpose behavior" do
			resource = Async::Pool::Resource.new
			pool = subject.new(-> { resource })

			acquired = pool.acquire
			expect(acquired).to be_equal(resource)
			pool.release(acquired)

			pool.acquire do |got|
				expect(got).to be_equal(resource)
			end

			expect(pool.resources[resource]).to be == 0
			pool.close
		end

		it "accepts the purpose as a keyword or positional argument" do
			resource = PurposeRecordingResource.new(allowed_purposes: [:read])
			pool = subject.new(-> { resource })

			pool.acquire(purpose: :read) do |got|
				expect(got).to be_equal(resource)
			end

			pool.acquire(:read) do |got|
				expect(got).to be_equal(resource)
			end

			authorize_purposes = resource.events.filter_map do |event|
				event[1] if event.is_a?(Array) && event[0] == :authorize
			end
			expect(authorize_purposes).to be == [:read, :read]
			pool.close
		end

		it "checks the purpose at handoff after the health check" do
			resource = PurposeRecordingResource.new(allowed_purposes: [:report])
			pool = subject.new(-> { resource })

			# The first borrow creates the resource; the constructor path does
			# not run the reuse health check or any purpose hook.
			first = pool.acquire
			expect(resource.events).to be == []
			pool.release(first)

			# The probe entry is read-only: it only observes health.
			expect(pool.probe(resource)).to be == true
			expect(pool.resources[resource]).to be == 0
			expect(resource.business_calls).to be == []

			pool.acquire(purpose: :report) do |got|
				expect(got).to be_equal(resource)
				got.handle(:business)
			end

			expect(resource.business_calls).to be == [:business]
			expect(resource.events.include?([:authorize, :report])).to be == true
			expect(resource.events.include?([:authorize_result, :report, true])).to be == true
			pool.close
		end

		it "raises PurposeDenied and rolls back the provisional lease on rejection" do
			resource = PurposeRecordingResource.new(allowed_purposes: [:report])
			pool = subject.new(-> { resource })
			pool.acquire { } # create and release, so the resource is reusable

			expect do
				pool.acquire(purpose: :admin)
			end.to raise_exception(Async::Pool::PurposeDenied) do |error|
				expect(error.resource).to be_equal(resource)
				expect(error.purpose).to be == :admin
			end

			expect(pool.resources[resource]).to be == 0
			expect(pool.available.to_a).to be == [resource]
			expect(resource.business_calls).to be == []
			expect(resource.events.include?([:authorize_result, :admin, false])).to be == true

			# The resource remains usable by a permitted (and normal) borrow.
			pool.acquire(purpose: :report) { |got| got.handle(:recovered) }
			expect(resource.business_calls).to be == [:recovered]
			expect(pool.resources[resource]).to be == 0
			pool.close
		end

		it "applies the purpose gate to a resource created during waiting" do
			resource = PurposeRecordingResource.new(allowed_purposes: [])
			pool = subject.new(-> { resource })

			expect do
				pool.acquire(purpose: :admin)
			end.to raise_exception(Async::Pool::PurposeDenied)

			# The newly created resource's single provisional lease is rolled back.
			expect(pool.resources[resource]).to be == 0
			expect(pool.available.to_a).to be == [resource]
			expect(resource.close_count).to be == 0
			pool.close
		end

		it "releases only the cancelled borrow's lease and admits another waiter" do
			resource = PurposeRecordingResource.new(
				concurrency: 1, allowed_purposes: [:report], block_purpose: :admin)
			pool = subject.new(-> { resource }, limit: 1)
			pool.acquire { } # seed the reusable resource

			cancelled_outcome = nil
			cancelled_task = Async do
				begin
					pool.acquire(purpose: :admin) { |got| got.handle(:cancelled) }
					cancelled_outcome = :acquired
				rescue Async::Cancel
					cancelled_outcome = :cancelled
				end
			end

			expect(resource.auth_entered.dequeue(timeout: 10)).to be == :admin
			expect(pool.resources[resource]).to be == 1

			# A second waiter finds the single resource fully claimed and the
			# pool at its resource limit, so it parks on the pool condition.
			admitted = nil
			next_task = Async do
				pool.acquire(purpose: :report) do |got|
					admitted = got
					got.handle(:admitted)
				end
			end

			sleep(0.1)
			expect(admitted).to be_nil

			cancelled_task.cancel
			cancelled_task.wait

			expect(cancelled_outcome).to be == :cancelled
			expect(resource.business_calls).to be == []
			expect(resource.events.include?([:authorize_result, :admin, true])).to be == false

			tag = resource.business_events.dequeue(timeout: 10)
			expect(tag).to be == :admitted
			expect(admitted).to be_equal(resource)
			expect(resource.business_calls).to be == [:admitted]

			next_task.wait
			expect(pool.resources[resource]).to be == 0
			expect(pool.available.to_a).to be == [resource]
			pool.close
		end

		it "keeps multiplex usage within concurrency for purpose borrows" do
			resource = PurposeRecordingResource.new(concurrency: 2, allowed_purposes: nil)
			pool = subject.new(-> { resource }, limit: 1)

			first = pool.acquire(purpose: :report)
			second = pool.acquire(purpose: :report)

			expect(first).to be_equal(resource)
			expect(second).to be_equal(resource)
			expect(pool.resources[resource]).to be == 2
			expect(pool.available).to be(:empty?)

			pool.release(first)
			pool.release(second)
			expect(pool.resources[resource]).to be == 0
			pool.close
		end

		it "does not revoke leases held by other tasks when a purpose borrow is rejected" do
			keeper = PurposeRecordingResource.new(allowed_purposes: nil)
			rejected = PurposeRecordingResource.new(allowed_purposes: [])
			construction = Async::Queue.new
			construction.enqueue(keeper, rejected)
			pool = subject.new(-> { construction.dequeue }, limit: 2)
			keep_exit = Async::Queue.new

			keeper_task = Async do
				pool.acquire do |resource|
					resource.handle(:keep)
					keep_exit.dequeue(timeout: 10)
				end
			end
			expect(keeper.business_events.dequeue(timeout: 10)).to be == :keep
			expect(pool.resources[keeper]).to be == 1

			expect do
				pool.acquire(purpose: :admin)
			end.to raise_exception(Async::Pool::PurposeDenied)

			# The already-held lease on the other resource is untouched.
			expect(pool.resources[keeper]).to be == 1
			expect(keeper.business_calls).to be == [:keep]
			expect(pool.resources[rejected]).to be == 0

			keep_exit.enqueue(:done)
			keeper_task.wait
			expect(pool.resources[keeper]).to be == 0
			pool.close
		end
	end
end
