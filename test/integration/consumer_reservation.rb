# frozen_string_literal: true

# Deterministic, framework-only verification of the validate/reserve/reject flow.
#
# This mirrors the required scenario without relying on `sus` (which is not installed in this
# environment). All ordering is fixed with Async::Notification gates rather than sleeps, and every
# validation waits on its own fresh gate because notifications are edge triggered. Run with:
#
#   ruby test/integration/consumer_reservation.rb

$LOAD_PATH.unshift File.expand_path("../../lib", __dir__)

require "async"
require "async/notification"
require "async/bounded_queue"
require "async/consumer"
require "async/condition"

# A validator whose decision is held until the test releases that specific validation.
class GatedValidator
	attr_reader :invocations
	
	# Items listed in `gated_items` block until released; everything else decides immediately,
	# which models an accepted item whose validation needs no external input.
	def initialize(decision_by_item, gated_items: decision_by_item.keys)
		@decision_by_item = decision_by_item
		@gated_items = gated_items
		@invocations = []
		# A fresh condition per awaited invocation, so a signal can never be missed:
		@waiters = []
	end
	
	# Block until the test calls #release for this invocation, then return the decision.
	def call(item)
		decision = @decision_by_item.fetch(item)
		return decision unless @gated_items.include?(item)
		
		gate = Async::Notification.new
		@invocations << {item: item, gate: gate}
		@waiters.shift&.signal
		gate.wait
		decision
	end
	
	# Wait until at least `count` validations have started. Waiting in a loop is robust even when
	# the notification was signalled before we got here.
	def wait_until_started(count)
		until @invocations.size >= count
			condition = Async::Condition.new
			@waiters << condition
			condition.wait
		end
		@invocations[count - 1]
	end
	
	# Allow the validation with the given zero-based index to finish.
	def release(index)
		@invocations[index][:gate].signal
	end
end

failures = []
check = ->(name, actual, expected) do
	if actual == expected
		puts "  ok  #{name}: #{actual.inspect}"
	else
		puts "FAIL  #{name}: expected #{expected.inspect}, got #{actual.inspect}"
		failures << name
	end
end

Sync do
	puts "Scenario: capacity-1 queue, two consumers, first stopped while validating"
	
	queue = Async::BoundedQueue.new(1)
	# :a is refused by every validator; :b is accepted.
	validator = GatedValidator.new({a: false, b: true}, gated_items: [:a])
	
	handled = []
	handler = ->(item) { handled << item; item }
	
	# Producer fills the single slot with :a.
	queue.enqueue(:a)
	check.call("capacity after first enqueue", queue.size, 1)
	check.call("queue is at capacity", queue.limited?, true)
	
	# A second item waits outside the queue while :a occupies the slot.
	producer = Async { queue.enqueue(:b) }
	sleep(0.001) # let the producer suspend on the full queue
	check.call("waiting item adds no extra capacity", queue.size, 1)
	check.call("producer cannot overfill during validation", queue.limited?, true)
	
	# First consumer reserves :a and begins validation, which blocks on its own gate.
	consumer_one = Async::Consumer.new(queue, validator: validator, &handler)
	task_one = consumer_one.start
	first = validator.wait_until_started(1)
	check.call("first validation is for :a", first[:item], :a)
	check.call("reserving keeps :a in the queue", queue.size, 1)
	check.call("business handler not run yet", consumer_one.processed, 0)
	
	# Stop the first consumer while the decision is still pending. Its blocked validation is
	# abandoned, so it never commits or rejects: the item must remain exactly where it was.
	task_one.stop
	task_one.wait
	check.call("stopped consumer processed nothing", consumer_one.processed, 0)
	check.call("undecided :a stays at original position", queue.size, 1)
	check.call(":a is still the front item", queue.reserve, :a)
	
	# A brand-new consumer reserves the exact same item and validates it again, step by step.
	consumer_two = Async::Consumer.new(queue, validator: validator, &handler)
	drive_two = Async { consumer_two.consume }
	second = validator.wait_until_started(2)
	check.call("second consumer validates the same :a", second[:item], :a)
	check.call("validator invoked twice for :a", validator.invocations.size, 2)
	check.call(":a still occupies capacity during second validation", queue.size, 1)
	
	# Release the second validation: :a is refused, freeing the slot and yielding a receipt.
	validator.release(1)
	rejection = drive_two.wait
	check.call("rejection is a terminal receipt", rejection.class, Async::BoundedQueue::Rejection)
	check.call("rejection names the refused item", rejection.item, :a)
	check.call("rejection is marked rejected", rejection.rejected?, true)
	check.call("refusal frees the only slot", queue.size, 0)
	
	# The waiting producer can now place :b, which the second consumer accepts and handles.
	producer.wait
	check.call(":b entered only after :a was removed", queue.size, 1)
	result_b = consumer_two.consume
	check.call("accepted item returns handler result", result_b, :b)
	check.call("only :b reached the business handler", handled, [:b])
	check.call("business handler ran exactly once", consumer_two.processed, 1)
	check.call("queue drained", queue.size, 0)
end

puts(failures.empty? ? "\nALL CHECKS PASSED" : "\n#{failures.size} CHECK(S) FAILED: #{failures.inspect}")
exit(failures.empty? ? 0 : 1)
