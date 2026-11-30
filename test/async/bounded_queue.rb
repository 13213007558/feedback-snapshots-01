# frozen_string_literal: true

# Released under the MIT License.
# Copyright, 2026, by Samuel Williams.

require "async/bounded_queue"
require "sus/fixtures/async"

describe Async::BoundedQueue do
	include Sus::Fixtures::Async::ReactorContext
	
	let(:queue) {subject.new(2)}
	
	with "basic interface" do
		it "has the given limit" do
			expect(queue.limit).to be == 2
		end
		
		it "is initially empty and not limited" do
			expect(queue).to be(:empty?)
			expect(queue).not.to be(:limited?)
			expect(queue.size).to be == 0
		end
		
		it "enqueues and dequeues in FIFO order" do
			queue.enqueue(1, 2)
			expect(queue.size).to be == 2
			expect(queue).to be(:limited?)
			
			expect(queue.dequeue).to be == 1
			expect(queue.pop).to be == 2
			expect(queue).to be(:empty?)
		end
		
		it "supports #<<, #signal and #wait" do
			queue << :a
			expect(queue.wait).to be == :a
			queue.signal(:b)
			expect(queue.dequeue).to be == :b
		end
	end
	
	with "capacity" do
		let(:queue) {subject.new(1)}
		
		it "blocks the producer while full and resumes once space frees" do
			queue.enqueue(:a)
			
			producer = reactor.async do
				queue.enqueue(:b)
			end
			
			sleep(0.001)
			expect(queue.size).to be == 1
			expect(queue).to be(:limited?)
			
			expect(queue.dequeue).to be == :a
			producer.wait
			
			expect(queue.dequeue).to be == :b
		end
	end
	
	with "#reserve" do
		let(:queue) {subject.new(1)}
		
		it "keeps the item in the queue and counting toward capacity" do
			queue.enqueue(:job)
			
			expect(queue.reserve).to be == :job
			expect(queue.size).to be == 1
			expect(queue).to be(:limited?)
		end
		
		it "waits for an item without removing it" do
			waiter = reactor.async do
				queue.reserve
			end
			
			queue.enqueue(:late)
			expect(waiter.wait).to be == :late
			expect(queue.size).to be == 1
		end
	end
	
	with "#commit" do
		it "removes the reserved item and frees capacity" do
			queue.enqueue(:job)
			queue.reserve
			
			expect(queue.commit).to be == :job
			expect(queue).to be(:empty?)
		end
		
		it "raises when the expected item does not match" do
			queue.enqueue(:job)
			queue.reserve
			
			expect do
				queue.commit(expected: :other)
			end.to raise_exception(ArgumentError)
			
			expect(queue.size).to be == 1
		end
	end
	
	with "#reject" do
		it "removes the item, frees capacity and returns a terminal receipt" do
			queue.enqueue(:job)
			queue.reserve
			
			rejection = queue.reject(reason: "unsupported version")
			
			expect(rejection).to be_a(Async::BoundedQueue::Rejection)
			expect(rejection).to be(:rejected?)
			expect(rejection.item).to be == :job
			expect(rejection.reason).to be == "unsupported version"
			expect(queue).to be(:empty?)
		end
		
		it "raises when there is nothing reserved" do
			expect do
				queue.reject
			end.to raise_exception(RuntimeError)
		end
	end
	
	with "#close" do
		it "releases a waiting consumer with nil" do
			waiting = reactor.async do
				queue.dequeue
			end
			
			queue.close
			
			expect(waiting.wait).to be_nil
			expect(queue).to be(:closed?)
		end
		
		it "releases a waiting producer and makes enqueue raise" do
			small = subject.new(1)
			small.enqueue(:a)
			
			waiting = reactor.async do
				small.enqueue(:b)
			end
			
			small.close
			
			expect do
				waiting.wait
			end.to raise_exception(Async::BoundedQueue::ClosedError)
			
			expect do
				small.enqueue(:c)
			end.to raise_exception(Async::BoundedQueue::ClosedError)
		end
	end
	
	with "timeouts" do
		it "does not support a non-nil dequeue timeout" do
			expect do
				queue.dequeue(timeout: 1)
			end.to raise_exception(ArgumentError)
		end
	end
end
