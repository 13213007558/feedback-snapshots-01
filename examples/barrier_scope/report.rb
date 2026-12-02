#!/usr/bin/env ruby
# frozen_string_literal: true

# Acceptance scenario for Async::Barrier#scope (registration-point wait ranges).
#
# The scenario mirrors the backend-report story: one long-lived Barrier tracks tasks
# that keep arriving. The first report captures the two tasks registered at the first
# registration point; after a third task is registered a second, overlapping scope is
# taken. The later-registered task finishes first, the task shared by both scopes
# fails with a real exception, and one already-registered task completes immediately.
#
# Run with the project's feedback environment (no extra gems required):
#
#   sh .feedback/ruby-env.sh ruby examples/barrier_scope/report.rb
#
# The script prints every checked property and exits 0 only when all checks pass.

require "async"
require "async/barrier"

module Acceptance
	@checks = 0
	@failures = []

	def self.section(title)
		puts
		puts "== #{title} =="
	end

	def self.check(name, condition, detail = nil)
		@checks += 1
		if condition
			puts "[PASS] #{name}"
		else
			@failures << [name, detail]
			puts "[FAIL] #{name}#{detail ? " -- #{detail.inspect}" : ""}"
		end
	end

	def self.summary!
		puts
		puts "Checks run: #{@checks}, failures: #{@failures.size}"
		if @failures.empty?
			puts "ACCEPTANCE PASSED: scoped reports keep registration-time ranges, completion order, real errors and independent notifications."
			exit 0
		else
			@failures.each {|name, detail| puts "FAILED: #{name}#{detail ? " (#{detail.inspect})" : ""}"}
			puts "ACCEPTANCE FAILED"
			exit 1
		end
	end
end

# Read one task's outcome without letting an error escape the ordering collector.
def capture_outcome(task, labels)
	begin
		value = task.wait
		{label: labels[task], ok: true, value: value, error: nil}
	rescue => error
		{label: labels[task], ok: false, value: nil, error: error}
	end
end

Async do |root|
	Acceptance.section("Scenario: overlapping report scopes on one Async::Barrier")

	barrier = Async::Barrier.new

	# Local synchronization points: gates the two gated tasks park on, plus a buffered
	# queue used to observe that each task reached its sync point deterministically.
	sync = Async::Queue.new
	boom_gate = Async::Condition.new
	late_gate = Async::Condition.new

	labels = {}

	# ---------------------------------------------------------------------------
	# Registration point 1: register two tasks, then take the first scope.
	# ---------------------------------------------------------------------------
	quick = barrier.async(finished: false) do
		# This task is already registered and completes immediately (greedy execution
		# runs the block to completion before `barrier.async` returns).
		"quick-result"
	end
	labels[quick] = :quick

	boom = barrier.async(finished: false) do
		sync.push([:boom, :parked])
		boom_gate.wait
		sync.push([:boom, :released])
		raise RuntimeError, "OVERLAP_BOOM_REAL_ERROR"
	end
	labels[boom] = :boom

	# Wait on the local sync point: the overlapping task is parked at its gate.
	parked = sync.pop
	Acceptance.check("two tasks registered; overlapping task reached its sync point",
		parked == [:boom, :parked], parked)

	Acceptance.check("the already-registered quick task completed immediately",
		quick.finished? && quick.completed? && quick.result == "quick-result",
		{status: quick.status, result: quick.result})

	report1 = barrier.scope

	Acceptance.check("first scope returns exactly its two registered members",
		report1.size == 2 && report1.tasks.size == 2,
		{size: report1.size, tasks: report1.tasks.map(&:object_id)})
	Acceptance.check("first scope members are [quick, boom] in registration order",
		report1.tasks.map {|task| labels[task]} == [:quick, :boom],
		report1.tasks.map {|task| labels[task]})
	Acceptance.check("first scope knows both members by identity",
		report1.include?(quick) && report1.include?(boom))

	# Open the first report's observer in a concurrent task. Greedy execution drains
	# the already-finished quick member, then the reader parks waiting for boom.
	r1_records = []
	r1_progress = Async::Queue.new
	reader1 = root.async do
		report1.each do |task|
			record = capture_outcome(task, labels)
			r1_records << record
			r1_progress.push(record[:label])
		end
	end

	first_seen = r1_progress.pop
	Acceptance.check("first report reader receives the immediate task first",
		first_seen == :quick && r1_records[0]&.[](:ok) && r1_records[0][:value] == "quick-result",
		{first_seen: first_seen, records: r1_records.map {|r| r[:label]}})
	Acceptance.check("first report reader is now parked waiting for the overlapping task",
		reader1.alive? && r1_records.map {|r| r[:label]} == [:quick],
		{alive: reader1.alive?, records: r1_records.map {|r| r[:label]}})

	# ---------------------------------------------------------------------------
	# Registration point 2: add one more task and take the second scope.
	# ---------------------------------------------------------------------------
	late = barrier.async(finished: false) do
		sync.push([:late, :parked])
		late_gate.wait
		sync.push([:late, :released])
		"late-result"
	end
	labels[late] = :late

	parked_late = sync.pop
	Acceptance.check("third task registered and reached its sync point",
		parked_late == [:late, :parked], parked_late)

	report2 = barrier.scope

	Acceptance.check("second scope returns all three registered members",
		report2.size == 3 && report2.tasks.size == 3,
		{size: report2.size})
	Acceptance.check("second scope members are [quick, boom, late] in registration order",
		report2.tasks.map {|task| labels[task]} == [:quick, :boom, :late],
		report2.tasks.map {|task| labels[task]})
	Acceptance.check("the two scopes overlap exactly on [quick, boom]",
		(report1.tasks & report2.tasks).map {|task| labels[task]}.sort == [:boom, :quick],
		(report1.tasks & report2.tasks).map {|task| labels[task]})
	Acceptance.check("the later task belongs only to the second scope",
		report2.include?(late) && !report1.include?(late))

	# ---------------------------------------------------------------------------
	# Completion order: release the later-registered task first.
	# ---------------------------------------------------------------------------
	late_gate.signal
	late_value = late.wait
	late_released = sync.pop

	Acceptance.check("later-registered task finishes first with its own result",
		late_value == "late-result" && late_released == [:late, :released],
		{value: late_value, marker: late_released})

	Acceptance.check("first report is not blocked or advanced by the out-of-scope late task",
		r1_records.map {|r| r[:label]} == [:quick] && reader1.alive?,
		{records: r1_records.map {|r| r[:label]}, reader_alive: reader1.alive?})

	# ---------------------------------------------------------------------------
	# Release the shared overlapping task: it ends with the real exception.
	# ---------------------------------------------------------------------------
	boom_gate.signal
	reader1.wait
	boom_released = sync.pop

	r1_order = r1_records.map {|record| record[:label]}
	r1_quick = r1_records[0]
	r1_boom = r1_records[1]
	boom_error = r1_boom&.[](:error)

	Acceptance.check("overlapping task ran its release sync point",
		boom_released == [:boom, :released], boom_released)
	Acceptance.check("first report completion order is [quick, boom]",
		r1_order == [:quick, :boom], r1_order)
	Acceptance.check("first report reports quick's real success value",
		r1_quick && r1_quick[:ok] && r1_quick[:value] == "quick-result", r1_quick)
	Acceptance.check("first report reports boom's real RuntimeError (not wrapped)",
		r1_boom && !r1_boom[:ok] && boom_error.is_a?(RuntimeError) &&
			boom_error.message == "OVERLAP_BOOM_REAL_ERROR",
		boom_error.inspect)

	# The first observer has fully read both a success and the exception. Now read the
	# second, overlapping scope: its private stream buffered every completion and must
	# still hand over the same members in the same completion order with the same error.
	r2_records = []
	report2.each do |task|
		r2_records << capture_outcome(task, labels)
	end

	r2_order = r2_records.map {|record| record[:label]}
	r2_quick, r2_late, r2_boom = r2_records
	r2_boom_error = r2_boom&.[](:error)

	Acceptance.check("second report completion order is [quick, late, boom] " \
		"(later-registered late precedes the failing overlap)",
		r2_order == [:quick, :late, :boom], r2_order)
	Acceptance.check("second report returns all three members",
		r2_records.size == 3, r2_records.size)
	Acceptance.check("second report reports quick's success",
		r2_quick && r2_quick[:ok] && r2_quick[:value] == "quick-result", r2_quick)
	Acceptance.check("second report reports late's success even though it was registered last",
		r2_late && r2_late[:ok] && r2_late[:value] == "late-result", r2_late)
	Acceptance.check("second report reports the same real boom error",
		r2_boom && !r2_boom[:ok] && r2_boom_error.is_a?(RuntimeError) &&
			r2_boom_error.message == "OVERLAP_BOOM_REAL_ERROR",
		r2_boom_error.inspect)
	Acceptance.check("reading the first report did not exhaust the second report's " \
		"notifications: both observers share the identical exception object",
		r2_boom_error.equal?(boom_error),
		{r1: boom_error.inspect, r2: r2_boom_error.inspect})

	Acceptance.check("both drained scopes unregistered from the barrier fan-out",
		barrier.instance_variable_get(:@scopes).empty?,
		barrier.instance_variable_get(:@scopes).size)

	# ---------------------------------------------------------------------------
	# Ordinary Barrier#wait still sees the whole group via the shared completion queue.
	# ---------------------------------------------------------------------------
	Acceptance.section("Ordinary Barrier#wait on the same barrier")

	canonical_order = []
	canonical_error = nil
	begin
		barrier.wait do |task|
			canonical_order << labels[task]
			task.wait
		end
	rescue => error
		canonical_error = error
	end

	Acceptance.check("Barrier#wait yields the whole group in completion order [quick, late, boom]",
		canonical_order == [:quick, :late, :boom], canonical_order)
	Acceptance.check("Barrier#wait surfaces the same real overlapping exception",
		canonical_error.is_a?(RuntimeError) &&
			canonical_error.message == "OVERLAP_BOOM_REAL_ERROR",
		canonical_error.inspect)
	Acceptance.check("Barrier#wait sees the identical exception object as both scopes",
		canonical_error.equal?(boom_error),
		{canonical: canonical_error.inspect, scope: boom_error.inspect})
	Acceptance.check("Barrier#wait removed every task from the barrier",
		barrier.empty? && barrier.size == 0, {empty: barrier.empty?, size: barrier.size})
	Acceptance.check("a further Barrier#wait returns nil with no tasks",
		barrier.wait.nil?)

	# ---------------------------------------------------------------------------
	# Existing no-block Barrier#wait contract: raise the real error, keep draining.
	# ---------------------------------------------------------------------------
	Acceptance.section("Existing Barrier#wait behaviour preserved (no block)")

	plain_barrier = Async::Barrier.new
	plain_ok = plain_barrier.async(finished: false) { "plain-ok" }
	plain_bad = plain_barrier.async(finished: false) { raise "PLAIN_WAIT_BOOM" }

	plain_error = nil
	begin
		plain_barrier.wait
	rescue => error
		plain_error = error
	end

	Acceptance.check("no-block Barrier#wait raises the task's real error",
		plain_error.is_a?(RuntimeError) && plain_error.message == "PLAIN_WAIT_BOOM",
		plain_error.inspect)
	Acceptance.check("the failing task is recorded failed and the other completed",
		plain_bad.failed? && plain_ok.completed?,
		{bad: plain_bad.status, ok: plain_ok.status})
	Acceptance.check("Barrier#wait drained the barrier despite the raise",
		plain_barrier.empty?)
	Acceptance.check("subsequent Barrier#wait returns nil",
		plain_barrier.wait.nil?)

	# ---------------------------------------------------------------------------
	# Edge: an empty registration point yields an empty scope.
	# ---------------------------------------------------------------------------
	Acceptance.section("Empty scope")

	empty_barrier = Async::Barrier.new
	empty_scope = empty_barrier.scope
	Acceptance.check("empty scope reports size 0 and empty?",
		empty_scope.size == 0 && empty_scope.empty?)
	Acceptance.check("empty scope#wait returns an empty result array",
		empty_scope.wait == [])
	Acceptance.check("empty scope#to_a yields no tasks",
		empty_scope.to_a == [])
end

Acceptance.summary!
