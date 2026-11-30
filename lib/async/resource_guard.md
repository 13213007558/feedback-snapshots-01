A coordination primitive that assigns every temporary resource to exactly one owning task, so a parent and its children never release the same resource twice when they shut down together.

A task that creates a resource becomes its owner via {ResourceGuard#acquire}. If that responsibility moves to another task, {ResourceGuard#transfer} makes the receiving task the sole owner. Releasing a resource is accepted only from its current owner, which makes racing cleanups idempotent without extra locking.

When the parent is stopped, {ResourceGuard#stop} waits for resources already inside their cleanup section to be released within a grace window, and returns a {ResourceGuard::Result} distinguishing a clean release (`:clean`), a cleanup exception (`:failed`), and a window that elapsed before cleanup finished (`:timeout`). A task that never acquired a resource has nothing registered, so it exits immediately on cancellation.

## Example

~~~ ruby
require 'async'
require 'async/resource_guard'

Sync do |task|
	guard = Async::ResourceGuard.new(grace: 5)

	worker = task.async do |owner|
		resource = guard.acquire(:connection)

		begin
			# ... use the resource ...
		ensure
			# Allow an in-flight release to finish if the parent is stopped:
			owner.defer_cancel do
				guard.release(resource)
			end
		end
	end

	# Hand ownership to a dedicated closer before shutting down:
	closer = task.async do |closer_task|
		# guard.transfer(resource, to: closer_task)
		# guard.release(resource)
	end

	result = guard.stop

	case result.status
	when :clean
		# Every resource was released exactly once.
	when :failed
		# A release block raised; see result.errors.
	when :timeout
		# result.remaining lists resources still held when the grace window elapsed.
	end
end
~~~

## Deterministic testing

{ResourceGuard#initialize} accepts a `clock:` object. Supplying a manually advanced clock lets a test drive deadlines without sleeping, so shutdown ordering and the grace window are asserted deterministically rather than by waiting on wall-clock timing.
