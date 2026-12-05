# frozen_string_literal: true

# Released under the MIT License.
# Copyright, 2026, by Samuel Williams.
# Copyright, 2026, by William T. Nelson.

require "async/pool"
require "async/pool/resource"

require "sus/fixtures/async/reactor_context"

# A resource which records every real close, so tests can reconcile receipts with actual closures.
class RecordingResource < Async::Pool::Resource
	# All real close events, in order.
	def self.closes
		@closes ||= []
	end
	
	def self.reset!
		@closes = []
	end
	
	def initialize(concurrency = 1)
		super
		@closed_count = 0
	end
	
	attr :closed_count
	
	def close
		@closed_count += 1
		self.class.closes << self
		super
	end
end

# A minimal traces backend which records spans in memory, so tests can observe what the provider emits without
# depending on the process-wide backend selection.
module RecordingBackend
	class Span
		def initialize(name, attributes)
			@name = name
			@attributes = attributes
		end
		
		attr :name
		attr :attributes
		
		def []= key, value
			@attributes[key.to_s] = value
		end
	end
	
	# Record all spans produced during the test.
	def self.spans
		@spans ||= []
	end
	
	def self.reset!
		@spans = []
	end
	
	def trace(name, attributes: nil, &block)
		span = Span.new(name, attributes ? attributes.dup : {})
		RecordingBackend.spans << span
		
		# Yield our own span so attributes assigned by the provider are recorded for inspection. The configured backend
		# is not invoked here; this backend is only used to observe what the provider emits.
		if block.arity.zero?
			block.call
		else
			block.call(span)
		end
	end
end

describe Async::Pool::CapacityReceipt do
	include Sus::Fixtures::Async::ReactorContext
	
	# Load the instrumentation only once the traces library is available (it is prepared by `config/sus.rb`).
	def before
		super
		
		require "traces"
		require "traces/provider/async/pool/controller"
		
		# Put our recording backend ahead of the configured backend so spans are observable. Prefer {traces/backend/test}
		# in `config/sus.rb`; this backend records the spans our assertions inspect.
		unless Traces.singleton_class.ancestors.include?(RecordingBackend)
			Traces.singleton_class.prepend(RecordingBackend)
		end
		
		RecordingBackend.reset!
	end
	
	# A constructor script which yields resources, nil (silent failure), or raises, in a controlled order.
	def constructor_with(*script)
		lambda do
			action = script.shift
			
			case action
			when :fail
				raise IOError, "planned connect failure"
			when :nil
				nil
			else
				RecordingResource.new
			end
		end
	end
	
	def receipts_of(pool, kind)
		pool.capacity_receipts.select{|receipt| receipt.kind == kind}
	end
	
	with "an empty pool" do
		it "does not record receipts until asked" do
			pool = Async::Pool::Controller.new(Async::Pool::Resource)
			
			expect(pool.recording_capacity_receipts?).to be == false
			expect(pool.capacity_receipts).to be(:empty?)
			expect(pool.recording_capacity_receipts?).to be == true
		end
	end
	
	with "a normal acquisition" do
		it "records creation and reuse without changing the lease return value" do
			RecordingResource.reset!
			pool = Async::Pool::Controller.new(constructor_with(:ok))
			pool.capacity_receipts
			
			resource = pool.acquire
			expect(resource).to be_a(RecordingResource)
			pool.release(resource)
			
			borrowed_again = pool.acquire
			expect(borrowed_again).to be_equal(resource)
			pool.release(borrowed_again)
			
			created = receipts_of(pool, :created)
			reused = receipts_of(pool, :idle_reused)
			
			expect(created.size).to be == 1
			expect(reused.size).to be == 1
			expect(created.first.outcome).to be == :available
			expect(reused.first.outcome).to be == :available
			
			# Both receipts point at the same live resource, which was not closed:
			expect(created.first.resource_id).to be == reused.first.resource_id
			expect(resource.closed?).to be == false
		end
	end
	
	with "the three capacity events in order" do
		it "reconciles idle reclaim, holder return, creation failure, and the next borrow" do
			RecordingResource.reset!
			
			# Two resources: one becomes idle after release, the other stays in use. A third creation is attempted and
			# fails. The failed attempt must not consume capacity, and the next borrow must reuse the returned resource.
			pool = Async::Pool::Controller.new(constructor_with(:ok, :ok, :fail, :ok))
			pool.capacity_receipts
			
			idle = pool.acquire
			busy = pool.acquire
			expect(pool.size).to be == 2
			pool.release(idle)
			
			# (1) Reclaim the idle resource as maintenance; the real close must follow.
			reclaimed = pool.prune(0)
			expect(reclaimed).to be == 1
			expect(idle).to be(:closed?)
			expect(busy.closed?).to be == false
			expect(pool.size).to be == 1
			
			# (2) A planned creation failure: the constructor raises. The attempt is recorded, but it does not add a
			#     resource, so the pool's real capacity is unchanged.
			failed = nil
			borrower = Async do
				begin
					pool.acquire
				rescue => error
					failed = error
				end
			end
			borrower.wait
			
			expect(failed).to be_a(IOError)
			expect(pool.size).to be == 1
			
			# (3) Return the in-use resource; the next borrow succeeds and reuses it. The failure never created capacity.
			pool.release(busy)
			borrowed = pool.acquire
			expect(borrowed).to be_equal(busy)
			pool.release(borrowed)
			
			# The receipts must distinguish the three events and their real outcomes:
			failures = receipts_of(pool, :creation_failed)
			prunes = receipts_of(pool, :pruned)
			returns = receipts_of(pool, :returned)
			reuses = receipts_of(pool, :idle_reused)
			
			expect(failures.size).to be == 1
			expect(failures.first.outcome).to be == :failed
			
			expect(prunes.size).to be == 1
			expect(prunes.first.outcome).to be == :closed
			expect(prunes.first.resource_id).to be == idle.object_id
			
			# The idle resource was really closed exactly once, by the prune, and never reopened:
			expect(RecordingResource.closes).to be == [idle]
			expect(idle.closed_count).to be == 1
			
			# The in-use resource was returned, then reused by the next borrow:
			expect(returns.map(&:resource_id)).to be(:include?, busy.object_id)
			expect(reuses.first.resource_id).to be == busy.object_id
			
			# The failure sits between the reclaim and the successful borrow, and the borrow depends on the return:
			expect(failures.first.sequence).to be > prunes.first.sequence
			expect(reuses.first.sequence).to be > returns.first.sequence
			expect(reuses.first.sequence).to be > failures.first.sequence
		end
		
		it "records that a caller can only wait while the pool is saturated" do
			# A dedicated, saturated pool: one in-use resource at limit one.
			pool = Async::Pool::Controller.new(constructor_with(:ok), limit: 1)
			pool.capacity_receipts
			
			in_use = pool.acquire
			waiter = Async do
				pool.acquire
			end
			reactor.yield
			
			# The waiter has yielded into the pool but has not acquired anything yet:
			expect(waiter.status).to be == :running
			expect(pool).to be(:busy?)
			
			# The only event we can confirm at this moment is that the caller is waiting:
			waited = pool.capacity_receipts.select{|receipt| receipt.kind == :waited}
			expect(waited.size).to be == 1
			expect(waited.first.outcome).to be == :waiting
			
			pool.release(in_use)
			borrowed = waiter.wait
			expect(borrowed).to be_equal(in_use)
			pool.release(borrowed)
		end
		
		it "annotates each trace span with only its own event's receipt" do
			RecordingResource.reset!
			pool = Async::Pool::Controller.new(constructor_with(:ok, :ok, :fail, :ok))
			pool.capacity_receipts
			
			idle = pool.acquire
			busy = pool.acquire
			pool.release(idle)
			pool.prune(0)
			
			borrower = Async do
				begin
					pool.acquire
				rescue IOError
				end
			end
			borrower.wait
			
			pool.release(busy)
			borrowed = pool.acquire
			pool.release(borrowed)
			
			spans = RecordingBackend.spans
			
			# The prune span carries the real close for the idle resource:
			prune_span = spans.find{|span| span.name == "async.pool.prune"}
			expect(prune_span).not.to be_nil
			expect(prune_span.attributes["capacity.kind"]).to be == "pruned"
			expect(prune_span.attributes["capacity.outcome"]).to be == "closed"
			expect(prune_span.attributes["capacity.resource_id"]).to be == idle.object_id.to_s
			
			# The failed creation is surfaced on the acquisition span, with the failure outcome:
			failure_span = spans.find{|span| span.name == "async.pool.acquire" && span.attributes["capacity.kind"] == "creation_failed"}
			expect(failure_span).not.to be_nil
			expect(failure_span.attributes["capacity.outcome"]).to be == "failed"
			
			# The reuse span carries the busy resource identity, never the resource object itself:
			reuse_span = spans.find{|span| span.name == "async.pool.acquire" && span.attributes["capacity.kind"] == "idle_reused"}
			expect(reuse_span).not.to be_nil
			expect(reuse_span.attributes["capacity.resource_id"]).to be == busy.object_id.to_s
			
			spans.each do |span|
				if span.attributes["capacity.resource_id"]
					expect(span.attributes["capacity.resource_id"]).to be_a(String)
				end
			end
		end
	end
	
	with "a resource whose close is delayed until the final holder leaves" do
		it "links the reclaim receipt to the single real close" do
			RecordingResource.reset!
			# A single multiplexed resource can be acquired twice, so the first holder can return while the second
			# still holds it.
			constructor = lambda{RecordingResource.new(2)}
			pool = Async::Pool::Controller.new(constructor, limit: 1)
			pool.capacity_receipts
			
			first = pool.acquire
			second = pool.acquire
			expect(second).to be_equal(first)
			
			mock(first) do |mock|
				mock.replace(:reusable?){false}
			end
			
			# The first return cannot close while the second holder remains:
			pool.release(first)
			expect(first.closed?).to be == false
			
			# The final return closes it and links back to the reclaim:
			pool.release(second)
			expect(first).to be(:closed?)
			
			reclaims = receipts_of(pool, :returned).select{|receipt| receipt.reclaimed?}
			expect(reclaims.size).to be == 1
			expect(reclaims.first.outcome).to be == :closed
			
			close = receipts_of(pool, :reclaimed).last
			expect(close).not.to be_nil
			expect(close.outcome).to be == :closed
			expect(close.metadata[:linked_sequence]).to be == reclaims.first.sequence
			expect(RecordingResource.closes).to be == [first]
		end
	end
	
	with "a dedicated receipts buffer" do
		it "can be drained without affecting later events" do
			pool = Async::Pool::Controller.new(constructor_with(:ok))
			pool.capacity_receipts
			
			resource = pool.acquire
			drained = pool.clear_capacity_receipts
			expect(drained.size).to be == 1
			expect(pool.capacity_receipts).to be(:empty?)
			
			pool.release(resource)
			expect(pool.capacity_receipts.size).to be == 1
			expect(pool.capacity_receipts.first.kind).to be == :returned
		end
	end
end
