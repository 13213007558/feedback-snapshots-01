# frozen_string_literal: true

# Released under the MIT License.
# Copyright, 2025, by Shopify Inc.
# Copyright, 2025, by Samuel Williams.

require "async/deadline"

describe Async::Deadline do
	with ".start" do
		it "returns nil for nil timeout" do
			deadline = subject.start(nil)
			expect(deadline).to be_nil
		end
		
		it "returns Zero module for zero timeout" do
			deadline = subject.start(0)
			expect(deadline).to be == Async::Deadline::Zero
		end
		
		it "returns Zero module for negative timeout" do
			deadline = subject.start(-1)
			expect(deadline).to be == Async::Deadline::Zero
		end
		
		it "returns new instance for positive timeout" do
			deadline = subject.start(5.0)
			expect(deadline).to be_a(Async::Deadline)
		end
	end
	
	describe Async::Deadline::Zero do
		let(:zero) {subject}
		
		it "is always expired" do
			expect(zero.expired?).to be == true
		end
		
		it "has zero remaining time" do
			expect(zero.remaining).to be == 0
		end
	end
	
	with "#remaining" do
		it "initializes with reasonable remaining time" do
			deadline = subject.new(5.0)
			expect(deadline.remaining).to be <= 5.0
		end
		
		it "decreases remaining time as time passes" do
			deadline = subject.new(1.0)
			
			# Get initial remaining time
			first_remaining = deadline.remaining
			expect(first_remaining).to be <= 1.0
			
			# Wait a tiny bit and check again
			sleep(0.001)
			
			second_remaining = deadline.remaining
			expect(second_remaining).to be < first_remaining
		end
		
		it "can return negative remaining time when expired" do
			# Create a deadline with very short timeout
			deadline = subject.new(0.001)  # 1 millisecond
			
			# Wait longer than the timeout
			sleep(0.002)
			
			remaining = deadline.remaining
			expect(remaining).to be < 0  # Should be negative
		end
	end
	
	with "#expired?" do
		it "returns false for fresh deadline" do
			deadline = subject.new(2.0)
			expect(deadline.expired?).to be == false
		end
		
		it "returns true when deadline has expired" do
			# Create very short deadline that will expire quickly
			deadline = subject.new(0.001)
			
			# Wait for it to expire
			sleep(0.01)
			
			expect(deadline.expired?).to be == true
		end
		
		it "updates remaining time when checked" do
			deadline = subject.new(1.0)
			
			# Get initial remaining time
			first_remaining = deadline.remaining
			
			# Check if expired (which calls remaining internally)
			expired = deadline.expired?
			expect(expired).to be == false
			
			# Get remaining time again - should be less
			second_remaining = deadline.remaining
			expect(second_remaining).to be < first_remaining
		end
	end
	
	it "handles sequential operations correctly" do
		deadline = subject.new(1.0)  # 1 second timeout
		
		# First check - should have close to full time
		first_remaining = deadline.remaining
		expect(first_remaining).to be <= 1.0
		expect(first_remaining).to be > 0.5  # Should still have most of the time
		
		# Short delay
		sleep(0.001)
		
		# Second check - should be less
		second_remaining = deadline.remaining
		expect(second_remaining).to be < first_remaining
		
		# Should still not be expired
		expect(deadline.expired?).to be == false
	end
end

describe Async::Deadline::Source do
	it "records the installing layer" do
		source = subject.new(kind: :local, label: "step", task: "task-1")
		
		expect(source.kind).to be == :local
		expect(source.label).to be == "step"
		expect(source.task).to be == "task-1"
	end
	
	it "can be derived as inherited while preserving the installer" do
		source = subject.new(kind: :local, label: "root", task: "task-1")
		inherited = source.inherited
		
		expect(inherited.kind).to be == :inherited
		expect(inherited.label).to be == "root"
		expect(inherited.task).to be == "task-1"
	end
	
	it "serializes without timing information" do
		source = subject.new(kind: :local, label: "root", task: "task-1")
		
		expect(source.as_json).to be == {kind: :local, label: "root", task: "task-1"}
	end
end

describe Async::Deadline::Limit do
	let(:source) {Async::Deadline::Source.new(kind: :local, label: "root", task: "task-1")}
	
	it "expires after the given duration" do
		limit = subject.after(0.01, source: source)
		
		expect(limit).not.to be(:expired?)
		
		sleep(0.02)
		
		expect(limit).to be(:expired?)
	end
	
	it "selects the earliest limit" do
		first = subject.after(1.0, source: source)
		second = subject.after(2.0, source: source)
		
		expect(subject.earliest(second, first)).to be_equal(first)
		expect(subject.earliest(nil, first)).to be_equal(first)
		expect(subject.earliest(nil, nil)).to be_nil
	end
	
	it "builds an exception carrying provenance and coarse buckets" do
		limit = subject.after(1.0, source: source)
		error = limit.build_exception(duration: :short)
		
		expect(error).to be_a(Async::Deadline::Expired)
		expect(error.source).to be_equal(source)
		expect(error.duration).to be == :short
		expect(error.window).to be == :ten_seconds
	end
end

describe Async::Deadline::Expired do
	it "is a TimeoutError for backwards compatibility" do
		expect(subject.new).to be_a(Async::TimeoutError)
	end
	
	it "serializes status, source and coarse buckets" do
		source = Async::Deadline::Source.new(kind: :inherited, label: "root", task: "task-1")
		error = subject.new("execution expired", source: source, duration: :short, window: :second)
		
		expect(error.status).to be == :expired
		expect(error.as_json).to be == {
			status: :expired,
			source: {kind: :inherited, label: "root", task: "task-1"},
			duration: :short,
			window: :second,
		}
	end
end

describe Async::Deadline::Record do
	it "serializes without precise timing" do
		source = Async::Deadline::Source.new(kind: :local, label: "step", task: "task-2")
		record = subject.new(task: "task-2", parent: "task-1", status: :expired, source: source, duration: :short, window: :second)
		
		expect(record.to_h).to be == {
			task: "task-2",
			parent: "task-1",
			status: :expired,
			source: {kind: :local, label: "step", task: "task-2"},
			duration: :short,
			window: :second,
		}
	end
end

describe Async::Deadline::Recorder do
	it "collects records" do
		recorder = subject.new
		record = Async::Deadline::Record.new(task: "task-1", status: :completed)
		
		recorder.call(record)
		
		expect(recorder.size).to be == 1
		expect(recorder.to_a).to be == [record]
	end
	
	it "can be cleared" do
		recorder = subject.new
		recorder << Async::Deadline::Record.new(task: "task-1", status: :completed)
		recorder.clear

		expect(recorder.size).to be == 0
	end
end

describe Async::Deadline do
	with ".bucket" do
		it "maps durations to coarse buckets" do
			expect(subject.bucket(nil)).to be == :unknown
			expect(subject.bucket(0.001)).to be == :instant
			expect(subject.bucket(0.05)).to be == :short
			expect(subject.bucket(0.5)).to be == :second
			expect(subject.bucket(5)).to be == :ten_seconds
			expect(subject.bucket(60)).to be == :long
		end
	end
end
