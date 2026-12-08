# Getting Started

This guide explains how to use `async-container` to build basic scalable systems.

## Installation

Add the gem to your project:

~~~ bash
$ bundle add async-container
~~~

## Core Concepts

`async-container` has several core concepts:

- {ruby Async::Container::Forked} and {ruby Async::Container::Threaded} are used to manage one or more child processes and threads respectively for parallel execution. While threads share the address space which can reduce overall memory usage, processes have better isolation and fault tolerance.
- {ruby Async::Container::Controller} manages one or more containers and handles graceful restarts. Containers should be implemented in such a way that multiple containers can be running at the same time.

## Containers

A container represents a set of child processes (or threads) which are doing work for you.

``` ruby
require "async/container"

Console.logger.debug!

container = Async::Container.new

container.spawn do |task|
	Console.debug task, "Sleeping..."
	sleep(1)
	Console.debug task, "Waking up!"
end

Console.debug "Waiting for container..."
container.wait
Console.debug "Finished."
```

### Stopping Child Processes

Containers provide three approaches for stopping child processes (or threads). When you call `container.stop()`, a progressive approach is used:

- **Interrupt** means **"Please start shutting down gracefully"**. This is the gentlest shutdown request, giving applications maximum time to finish current work and cleanup resources.

- **Terminate** means **"Shut down now"**. This is more urgent - the process should stop what it's doing and terminate promptly, but still has a chance to cleanup.

- **Kill** means **"Die immediately"**. This forcefully terminates the process with no cleanup opportunity. This is the method of last resort.

The escalation sequence follows this pattern:
1. interrupt → wait for timeout → still running?
2. terminate → wait for timeout → still running? 
3. kill → process terminated.

This gives well-behaved processes multiple opportunities to shut down gracefully, while ensuring that unresponsive processes are eventually killed.

**Implementation Note:** For forked containers, these methods send Unix signals (`SIGINT`, `SIGTERM`, `SIGKILL`). For threaded containers, they use different mechanisms appropriate to threads. The container abstraction hides these implementation details.

### Health Checking and Timeouts

Containers can monitor child processes to detect hung or unresponsive processes using two timeout mechanisms:

- **`startup_timeout`**: Maximum time a process can take to become ready (call `instance.ready!`) before being terminated. This detects processes that hang during startup.
- **`health_check_timeout`**: Maximum time between health check messages after a process has become ready. This detects processes that stop responding after they've started.

Both timeouts use a single clock that starts when the process starts. The clock resets when the process becomes ready, transitioning from startup timeout monitoring to health check timeout monitoring.

``` ruby
require "async/container"

container = Async::Container.new

container.run(
	count: 2,
	restart: true,
	# Allow up to 60 seconds for startup:
	startup_timeout: 60,
	# Require health checks every 30 seconds after ready:
	health_check_timeout: 30
) do |instance|
	# Send status updates during startup:
	instance.status!("Preparing...")
	
	# Do initialization work...
	
	# Signal readiness:
	instance.ready!
	
	# After ready, send periodic health checks:
	while true
		instance.ready!
		sleep(10)
	end
end

container.wait
```

**Note:** Any message sent through the notification pipe (including `status!` and `ready!`) resets the timeout clock. This allows processes to take time during startup while still detecting hung processes.

### Exit Credentials

When a child exits, the container records its outcome. The record is keyed by the child instance itself — the actual run identity — rather than by name or key. A newer child which reuses the same name or key therefore cannot replace the record of an older run.

Each record is an {ruby Async::Container::Exit} and reports:

- `outcome`: `:success`, `:failure` or `:unknown`.
- `cleanup`: who finished the run. `:in_flight` means the run has not finished yet, `:child_exit` means the child ended on its own, `:container_stop` means the container was stopping, and `:waiter_exited` means the waiting fiber left before the child exited.
- `status`: the status the waiting fiber observed. It is `nil` when the waiter left first, in which case the outcome is `:unknown`.

``` ruby
container.spawn(name: "worker") do |instance|
	instance.ready!
	sleep
rescue Async::Container::Interrupt
	# Graceful exit.
end

container.wait_until_ready

# The record of the currently registered run is available immediately.
# Its `outcome` is `:unknown` until the run finishes:
child = container.state.keys.first
record = container.exits[child]

container.stop(true)

# The record of a run is complete once the run finishes:
Console.info(self, "Exited",
	name: record.name,
	run: child.as_json,
	outcome: record.outcome,
	cleanup: record.cleanup)
```

If a waiter leaves before the child exits, the record cannot name the finishing actor. Once the run is dealt with out-of-band, complete the record with `reconcile`:

``` ruby
child.kill!
status = child.wait
record = container.exits.fetch(child)
record.reconcile(status, by: :handover)
```

`reconcile` never replaces a status which the waiter already observed.

## Controllers

The controller provides the life-cycle management for one or more containers of processes. It provides behaviour like starting, restarting, reloading and stopping. You can see some [example implementations in Falcon](https://github.com/socketry/falcon/blob/master/lib/falcon/controller/). If the process running the controller receives `SIGHUP` it will recreate the container gracefully.

``` ruby
require "async/container"

Console.logger.debug!

class Controller < Async::Container::Controller
	def create_container
		Async::Container::Forked.new
		# or Async::Container::Threaded.new
		# or Async::Container::Hybrid.new
	end
	
	def setup(container)
		container.run count: 2, restart: true do |instance|
			while true
				Console.debug(instance, "Sleeping...")
				sleep(1)
			end
		end
	end
end

controller = Controller.new

controller.run

# If you send SIGHUP to this process, it will recreate the container.
```

### Controller Signal Handling

Controllers are designed to run at the process level and are therefore responsible for processing signals. When your controller process receives these signals:

- `SIGHUP` → Gracefully reload the container (restart with new configuration).
- `SIGINT` → Begin graceful shutdown of the entire controller and all children.
- `SIGTERM` → Begin immediate shutdown of the controller and all children.

Ideally, do not send `SIGKILL` to a controller, as it will immediately terminate the controller without giving it a chance to gracefully shut down child processes. This can leave orphaned processes running and prevent proper cleanup.
