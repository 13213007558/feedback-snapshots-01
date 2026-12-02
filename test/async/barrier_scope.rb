# frozen_string_literal: true

require "async/barrier"
require "async/condition"
require "async/queue"

require "sus/fixtures/async"

describe Async::Barrier do
	include Sus::Fixtures::Async::ReactorContext

	let(:barrier) {subject.new}

	with "#scope" do
		it "returns an empty scope for an empty barrier" do
			scope = barrier.scope

			expect(scope).to be_a(Async::Barrier::Scope)
			expect(scope.size).to be == 0
			expect(scope.empty?).to be == true
			expect(scope.tasks).to be == []
			expect(scope.members).to be == []
			expect(scope.wait).to be == []
			expect(scope.to_a).to be == []
		end

		it "snapshots exactly the tasks registered at the scope point" do
			first = barrier.async(finished: false) {"first"}
			scope = barrier.scope

			second = barrier.async(finished: false) {"second"}

			expect(scope.size).to be == 1
			expect(scope.tasks).to be == [first]
			expect(scope.include?(first)).to be == true
			expect(scope.include?(second)).to be == false

			expect(scope.wait).to be == ["first"]

			# Scopes are observers only: they never consume the shared completion queue
			# or reap barrier nodes, so the global wait still owns the whole group:
			expect(barrier.size).to be == 2
			expect(barrier.wait).to be == 2
			expect(first.wait).to be == "first"
			expect(second.wait).to be == "second"
			expect(barrier.empty?).to be == true
			expect(barrier.wait).to be_nil
		end

		it "delivers member results in completion order" do
			gate = Async::Condition.new

			gated = barrier.async(finished: false) do
				gate.wait
				"gated-result"
			end
			immediate = barrier.async(finished: false) {"immediate-result"}

			scope = barrier.scope

			records = Async::Queue.new
			reader = reactor.async do
				scope.each do |task|
					records.push(task.wait)
				end
			end

			# The immediately completed member is replayed before the gated one:
			expect(records.pop).to be == "immediate-result"

			gate.signal
			reader.wait

			expect(records.pop).to be == "gated-result"
			expect(gated.completed?).to be == true
			expect(immediate.completed?).to be == true
		end

		it "returns results in completion order from #wait without a block" do
			gate = Async::Condition.new

			barrier.async(finished: false) do
				gate.wait
				"later"
			end
			barrier.async(finished: false) {"first"}

			scope = barrier.scope

			result = nil
			reader = reactor.async do
				result = scope.wait
			end

			# The reader greedily consumes the already-finished first member and parks
			# on the gated one; release it so completion order becomes [first, later].
			gate.signal
			reader.wait

			expect(result).to be == ["first", "later"]
		end

		it "keeps overlapping scopes independent when one observes an exception" do
			sync = Async::Queue.new
			boom_gate = Async::Condition.new
			late_gate = Async::Condition.new

			quick = barrier.async(finished: false) {"quick-result"}
			boom = barrier.async(finished: false) do
				sync.push(:boom_parked)
				boom_gate.wait
				raise RuntimeError, "OVERLAP_BOOM_REAL_ERROR"
			end

			expect(sync.pop).to be == :boom_parked
			expect(quick.finished?).to be == true

			report1 = barrier.scope
			expect(report1.tasks).to be == [quick, boom]

			records1 = []
			progress1 = Async::Queue.new
			reader1 = reactor.async do
				report1.each do |task|
					begin
						records1 << [:ok, task.wait]
					rescue => error
						records1 << [:error, error]
					end
					progress1.push(task)
				end
			end

			expect(progress1.pop).to be == quick
			expect(records1[0]).to be == [:ok, "quick-result"]

			late = barrier.async(finished: false) do
				sync.push(:late_parked)
				late_gate.wait
				"late-result"
			end
			expect(sync.pop).to be == :late_parked

			report2 = barrier.scope
			expect(report2.tasks).to be == [quick, boom, late]
			expect((report1.tasks & report2.tasks)).to be == [quick, boom]

			# The later-registered task finishes first among the gated tasks:
			late_gate.signal
			expect(late.wait).to be == "late-result"

			# The first report only contains its two members and is still waiting on boom:
			expect(records1.size).to be == 1
			expect(reader1.alive?).to be == true

			# Release the overlapping task, which fails with the real exception:
			boom_gate.signal
			reader1.wait

			expect(records1.map(&:first)).to be == [:ok, :error]
			boom_error = records1[1][1]
			expect(boom_error).to be_a(RuntimeError)
			expect(boom_error.message).to be == "OVERLAP_BOOM_REAL_ERROR"

			# The second overlapping scope was not drained by the first reader; its
			# private stream replayed/buffered every completion in completion order:
			records2 = []
			report2.each do |task|
				begin
					records2 << [task, :ok, task.wait]
				rescue => error
					records2 << [task, :error, error]
				end
			end

			expect(records2.map {|entry| entry[0]}).to be == [quick, late, boom]
			expect(records2[0][1..]).to be == [:ok, "quick-result"]
			expect(records2[1][1..]).to be == [:ok, "late-result"]
			expect(records2[2][1]).to be == :error
			expect(records2[2][2]).to be_a(RuntimeError)
			expect(records2[2][2].message).to be == "OVERLAP_BOOM_REAL_ERROR"
			expect(records2[2][2]).to be == boom_error

			# The ordinary whole-barrier wait sees the same completion order and error:
			canonical = []
			canonical_error = nil
			begin
				barrier.wait do |task|
					canonical << task
					task.wait
				end
			rescue => error
				canonical_error = error
			end

			expect(canonical).to be == [quick, late, boom]
			expect(canonical_error).to be == boom_error
			expect(barrier.empty?).to be == true
			expect(barrier.wait).to be_nil
		end

		it "does not let one scope's consumption affect Barrier#wait" do
			barrier.async(finished: false) {"one"}
			scope = barrier.scope
			expect(scope.wait).to be == ["one"]

			expect(barrier.wait).to be == 1
		end

		it "can be closed early without affecting other observers" do
			gate = Async::Condition.new
			task = barrier.async(finished: false) {gate.wait; "done"}
			scope = barrier.scope

			expect(scope.size).to be == 1
			scope.close
			expect(barrier.instance_variable_get(:@scopes)).to be == []

			gate.signal
			expect(task.wait).to be == "done"
			expect(barrier.wait).to be == 1
		end
	end
end
