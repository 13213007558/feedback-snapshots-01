# frozen_string_literal: true

# Released under the MIT License.
# Copyright, 2026, by Samuel Williams.

require "async/consumer"
require "async/notification"
require "async/condition"
require "sus/fixtures/async"

# A validator that blocks gated items until the test releases that specific invocation.
class GatedConsumerValidator
	def initialize(decisions, gated_items)
		@decisions = decisions
		@gated_items = gated_items
		@invocations = []
		@waiters = []
	end
	
	attr :invocations
	
	def call(item)
		decision = @decisions.fetch(item)
		return decision unless @gated_items.include?(item)
		
		gate = Async::Notification.new
		@invocations << gate
		@waiters.shift&.signal
		gate.wait
		decision
	end
	
	def wait_until_started(count)
		until @invocations.size >= count
			condition = Async::Condition.new
			@waiters << condition
			condition.wait
		end
	end
	
	def release(index)
		@invocations[index].signal
	end
end

describe Async::Consumer do
	include Sus::Fixtures::Async::ReactorContext
	
	let(:queue) {Async::BoundedQueue.new(1)}
	let(:handled) {[]}
	let(:handler) {->(item) {handled << item; item}}
	
	with "without a validator" do
		it "handles every item directly using the enqueue/dequeue interface" do
			queue.enqueue(:a)
			queue.enqueue(:b)
			
			consumer = Async::Consumer.new(queue, &handler)
			
			expect(consumer.consume).to be == :a
			expect(consumer.consume).to be == :b
			expect(consumer.processed).to be == 2
			expect(handled).to be == [:a, :b]
		end
	end
	
	with "a validator that accepts" do
		it "commits the item and runs the business handler once" do
			queue.enqueue(:ok)
			consumer = Async::Consumer.new(queue, validator: ->(_) {true}, &handler)
			
			expect(consumer.consume).to be == :ok
			expect(consumer.processed).to be == 1
			expect(queue).to be(:empty?)
		end
	end
	
	with "a validator that refuses" do
		it "removes the item and returns a recognizable terminal rejection" do
			queue.enqueue(:bad)
			consumer = Async::Consumer.new(queue, validator: ->(_) {false}, &handler)
			
			result = consumer.consume
			
			expect(result).to be_a(Async::BoundedQueue::Rejection)
			expect(result).to be(:rejected?)
			expect(result.item).to be == :bad
			expect(consumer.processed).to be == 0
			expect(handled).to be(:empty?)
			expect(queue).to be(:empty?)
		end
	end
	
	with "a validator that raises" do
		it "treats the error as a rejection carrying the error as the reason" do
			queue.enqueue(:boom)
			error = StandardError.new("invalid version")
			consumer = Async::Consumer.new(queue, validator: ->(_) {raise error}, &handler)
			
			result = consumer.consume
			
			expect(result).to be_a(Async::BoundedQueue::Rejection)
			expect(result.reason).to be == error
			expect(queue).to be(:empty?)
		end
	end
	
	with "a consumer stopped while validating" do
		it "leaves the undecided item in place for another consumer to reject, then handles the next item" do
			# :a is refused (and gated so validation can be pending); :b is accepted immediately.
			validator = GatedConsumerValidator.new({a: false, b: true}, [:a])
			
			queue.enqueue(:a)
			
			# A second item must wait outside while :a still occupies the only slot.
			producer = reactor.async do
				queue.enqueue(:b)
			end
			sleep(0.001)
			expect(queue.size).to be == 1
			expect(queue).to be(:limited?)
			
			# First consumer reserves :a and begins the pending validation.
			first = Async::Consumer.new(queue, validator: validator, &handler)
			first_task = first.start
			validator.wait_until_started(1)
			
			expect(queue.size).to be == 1
			expect(first.processed).to be == 0
			
			# Stop it before a decision is reached.
			first_task.stop
			first_task.wait
			
			# The undecided item stays at its original position.
			expect(first.processed).to be == 0
			expect(queue.size).to be == 1
			expect(queue.reserve).to be == :a
			
			# A second consumer takes over the exact same item and refuses it.
			second = Async::Consumer.new(queue, validator: validator, &handler)
			takeover = reactor.async do
				second.consume
			end
			validator.wait_until_started(2)
			validator.release(1)
			
			rejection = takeover.wait
			expect(rejection).to be_a(Async::BoundedQueue::Rejection)
			expect(rejection.item).to be == :a
			expect(queue.size).to be == 0
			
			# Only now can the producer place :b, which the second consumer handles exactly once.
			producer.wait
			expect(queue.size).to be == 1
			
			expect(second.consume).to be == :b
			expect(handled).to be == [:b]
			expect(second.processed).to be == 1
			expect(queue).to be(:empty?)
		end
	end
	
	with "#run" do
		it "drains until the queue is closed and empty" do
			consumer = Async::Consumer.new(queue, &handler)
			task = consumer.start
			
			queue.enqueue(1)
			queue.enqueue(2)
			
			sleep(0.001)
			queue.close
			task.wait
			
			expect(handled).to be == [1, 2]
			expect(consumer.processed).to be == 2
		end
	end
end
