# frozen_string_literal: true

# Released under the MIT License.
# Copyright, 2026, by Samuel Williams.

require "async"
require "sus/fixtures/async"

describe Async::Task do
	include Sus::Fixtures::Async::ReactorContext

	let(:recorder) {Async::Deadline::Recorder.new}

	# A deterministic clock for replaying deadline attribution without waiting.
	class ControlledClock
		def initialize(time = 0.0)
			@time = time
		end

		attr :time

		def now
			@time
		end

		def advance(duration)
			@time += duration
		end
	end

	with "#with_deadline" do
		it "exposes the local deadline source" do
			source = nil

			Sync do |task|
				task.with_deadline(1.0, label: "step") do
					source = task.deadline_source
				end
			end

			expect(source.kind).to be == :local
			expect(source.label).to be == "step"
		end

		it "narrows the effective deadline to the earliest window" do
			outer = inner = nil

			Sync do |task|
				task.with_deadline(10.0, label: "outer") do
					outer = task.effective_deadline
					task.with_deadline(1.0, label: "inner") do
						inner = task.effective_deadline
					end
				end
			end

			expect(inner.source.label).to be == "inner"
			expect(inner.expires_at).to be <= outer.expires_at
		end

		it "restores the previous deadline when the block exits" do
			before = inside = after = nil

			Sync do |task|
				task.with_deadline(10.0, label: "outer") do
					before = task.deadline_source&.label
					task.with_deadline(1.0, label: "inner") do
						inside = task.deadline_source&.label
					end
					after = task.deadline_source&.label
				end
			end

			expect(before).to be == "outer"
			expect(inside).to be == "inner"
			expect(after).to be == "outer"
		end
	end

	with "inheritance" do
		it "propagates the deadline to child tasks" do
			child_source = nil

			Sync do |task|
				task.with_deadline(1.0, label: "root") do
					child = task.async do |child_task|
						child_source = child_task.deadline_source
					end

					child.wait
				end
			end

			expect(child_source.kind).to be == :inherited
			expect(child_source.label).to be == "root"
		end

		it "terminates a child with an inherited deadline" do
			child_error = nil

			Sync do |task|
				task.with_deadline(0.05, label: "root") do
					child = task.async do
						begin
							sleep(1)
						rescue Async::Deadline::Expired => error
							child_error = error
						end
					end

					begin
						child.wait
					rescue Async::Deadline::Expired
						# The parent has its own local deadline which may fire at the same time.
					end
				end
			end

			expect(child_error).to be_a(Async::Deadline::Expired)
			expect(child_error.source.kind).to be == :inherited
			expect(child_error.source.label).to be == "root"
		end
	end

	with "sibling isolation" do
		it "does not let one task's local deadline affect its sibling" do
			a_error = b_result = nil

			Sync do |task|
				task.with_deadline(1.0, label: "root") do
					a = task.async do |child|
						child.with_deadline(0.05, label: "a") do
							begin
								sleep(1)
							rescue Async::Deadline::Expired => error
								a_error = error
							end
						end
					end

					b = task.async do |child|
						child.with_deadline(0.5, label: "b") do
							sleep(0.05)
							:b_completed
						end
					end

					a.wait
					b_result = b.wait
				end
			end

			expect(a_error.source.label).to be == "a"
			expect(b_result).to be == :b_completed
		end
	end

	with "records" do
		it "records the effective source and terminal status" do
			Sync do |task|
				task.with_deadline_recorder(recorder) do
					task.with_deadline(1.0, label: "root") do
						child = task.async do |child_task|
							child_task.with_deadline(0.05, label: "a") do
								begin
									sleep(1)
								rescue Async::Deadline::Expired
									# Expected.
								end
							end
						end

						child.wait
					end
				end
			end

			record = recorder.to_a.find{|record| record.source&.label == "a"}

			expect(record).not.to be_nil
			expect(record.status).to be == :completed
			expect(record.source.label).to be == "a"
		end

		it "records coarse duration buckets only" do
			Sync do |task|
				task.with_deadline_recorder(recorder) do
					task.with_deadline(1.0, label: "root") do
						child = task.async do |child_task|
							child_task.with_deadline(0.05, label: "a") do
								begin
									sleep(1)
								rescue Async::Deadline::Expired
									# Expected.
								end
							end
						end

						child.wait
					end
				end
			end

			record = recorder.to_a.find{|record| record.source&.label == "a"}

			expect(record.duration).to be_a(Symbol)
			expect(record.window).to be_a(Symbol)
			expect([:instant, :short, :second, :ten_seconds, :long, :unknown]).to be(:include?, record.duration)
		end
	end

	with "controlled clock replay" do
		it "attributes each of two tasks to its own deadline" do
			clock = ControlledClock.new
			observed = {}

			Async::Deadline.with_clock(clock) do
				Sync do |task|
					task.with_deadline_recorder(recorder) do
						task.with_deadline(10.0, label: "total", clock: clock) do
							a = task.async do |child|
								child.with_deadline(2.0, label: "a", clock: clock) do
									observed[:a] = child.observed_deadline
									clock.advance(3.0)
								end
							end

							b = task.async do |child|
								child.with_deadline(5.0, label: "b", clock: clock) do
									observed[:b] = child.observed_deadline
									clock.advance(1.0)
								end
							end

							a.wait
							b.wait
						end
					end
				end
			end

			expect(observed[:a].source.label).to be == "a"
			expect(observed[:a].window).to be == 2.0
			expect(observed[:a]).to be(:expired?)

			expect(observed[:b].source.label).to be == "b"
			expect(observed[:b].window).to be == 5.0
			expect(observed[:b]).not.to be(:expired?)
		end
	end
end
