A synchronization primitive, which allows one task to wait for a number of other tasks to complete. It can be used in conjunction with {Semaphore}.

## Example

~~~ ruby
require 'async'
require 'async/barrier'

barrier = Async::Barrier.new
Sync do
	Console.info("Barrier Example: sleep sort.")
	
	# Generate an array of 10 numbers:
	numbers = 10.times.map{rand(10)}
	sorted = []
	
	# Sleep sort the numbers:
	numbers.each do |number|
		barrier.async do |task|
			sleep(number)
			sorted << number
		end
	end
	
	# Wait for all the numbers to be sorted:
	barrier.wait
	
	Console.info("Sorted", sorted)
ensure
	# Ensure all the tasks are stopped when we exit:
	barrier.stop
end
~~~

### Output

~~~
0.0s     info: Barrier Example: sleep sort.
9.0s     info: Sorted
             | [3, 3, 3, 4, 4, 5, 5, 5, 8, 9]
~~~

## Scoped reports

A long-lived barrier can keep accepting tasks while reports are generated over time.
`Barrier#scope` captures exactly the tasks registered at the call site; tasks added
afterwards belong to later scopes and never block the current report:

~~~ ruby
require 'async'
require 'async/barrier'

Sync do
	barrier = Async::Barrier.new

	# First report: the two tasks registered so far.
	first = barrier.async { 'first' }
	second = barrier.async(finished: false) { raise 'boom' }
	report1 = barrier.scope

	# A third task arrives before the next report is taken.
	third = barrier.async { 'third' }
	report2 = barrier.scope # members: first, second, third

	# Each scope yields its members in actual completion order. Each scope has a
	# private completion stream, so overlapping scopes can be read independently:
	# reading the exception from `second` in `report1` does not consume it for `report2`.
	report1.each do |task|
		begin
			puts task.wait
		rescue => error
			puts error.message # => boom (the original exception)
		end
	end

	report2.each do |task|
		begin
			puts task.wait
		rescue => error
			puts error.message # => boom (the same original exception)
		end
	end

	# The classic whole-barrier wait is unchanged and still observes every task via
	# the shared completion queue. It raises the first failure in completion order:
	begin
		barrier.wait
	rescue RuntimeError => error
		puts error.message # => boom (the same original exception)
	end

	# Drain any tasks left after the raised wait, per the existing Barrier#wait contract:
	barrier.wait until barrier.empty?

	barrier.stop
end
~~~

`Scope#tasks` (or `Scope#members`) returns the captured tasks in registration order,
while `Scope#each` / `Scope#wait` deliver them in completion order. `Scope#wait`
without a block returns the results as an array and raises the first failure, matching
`Barrier#wait`; with a block it yields each completed task so the caller can handle
success and failure per member.
