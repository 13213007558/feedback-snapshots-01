# frozen_string_literal: true

# Released under the MIT License.
# Copyright, 2018-2026, by Samuel Williams.

require "fiber"
require "console"
require "async/clock"

require_relative "error"

module Async
	module Container
		# The default timeout for graceful termination, used when the `graceful` argument is true.
		DEFAULT_GRACEFUL_TIMEOUT = 10.0
		
		# Manages a group of running processes.
		class Group
			# Represents a single waiting period for one {Channel}. Each wait is bound to a concrete startup identity (for example, the child instance that owns the channel), so a notification from an earlier worker cannot be mistaken for the current worker merely because the workers share a name.
			#
			# Within a run, three states are kept distinct:
			# - `received`: the message was read from the channel while this run was active.
			# - `applied`: the message was handed to the controlling block (or the run's state).
			# - `closed`: the channel reached EOF while this run was active.
			#
			# A run that has been retired retains its received/applied history for diagnostics, but no new message can advance it.
			class Run
				# Initialize a run.
				#
				# @parameter channel [Channel] The channel being waited on.
				# @parameter identity [Object] The concrete startup identity this wait belongs to.
				# @parameter fiber [Fiber] The fiber resumed by the group.
				def initialize(channel, identity, fiber)
					@channel = channel
					@identity = identity
					@fiber = fiber
					
					@received = []
					@applied = []
					@signals = []
					
					@closed = false
					@finished = false
				end
				
				# @attribute [Channel] The channel being waited on.
				attr :channel
				
				# @attribute [Object] The concrete startup identity this run belongs to.
				attr :identity
				
				# @attribute [Fiber] The controlling fiber resumed by the group.
				attr :fiber
				
				# @attribute [Array] Messages that arrived while this run was active.
				attr :received
				
				# @attribute [Array] Messages that were applied to the controlling block.
				attr :applied
				
				# @attribute [Array] Control signals delivered while this run was active.
				attr :signals
				
				# Whether the channel reached EOF while this run was active.
				# @returns [Boolean]
				def closed?
					@closed
				end
				
				# Whether the controlling fiber has left this run.
				# @returns [Boolean]
				def finished?
					@finished
				end
				
				# Whether this run is still the active run for its channel.
				# @returns [Boolean]
				def active?
					not @finished
				end
				
				# Resume the controlling fiber with a control signal, recording it on the run.
				#
				# @parameter signal [Object] The control signal (e.g. {Interrupt}).
				def signal!(signal)
					return if @finished
					
					@signals << signal
					@fiber.resume(signal)
				end
				
				# Read the next event from the channel, recording it as received or closed.
				#
				# @returns [Object] `:closed` at EOF, or the received message.
				def receive!
					if message = @channel.receive
						@received << message
						
						return message
					else
						@closed = true
						
						return :closed
					end
				end
				
				# Record that a message was applied to the controlling block.
				#
				# @parameter message [Object] The applied message.
				def applied!(message)
					@applied << message
				end
				
				# Mark the run as finished once the controlling fiber stops waiting.
				def finish!
					@finished = true
				end
				
				# A human readable representation of the run.
				# @returns [String]
				def inspect
					"\#<#{self.class} identity=#{@identity.inspect} received=#{@received.size} applied=#{@applied.size} closed=#{@closed} finished=#{@finished}>"
				end
			end
			
			# Initialize an empty group.
			#
			# @parameter health_check_interval [Numeric | Nil] The (biggest) interval at which health checks are performed.
			def initialize(health_check_interval: 1.0)
				@health_check_interval = health_check_interval
				
				# The running fibers, indexed by IO:
				@running = {}
				
				# The active runs, indexed by the same IO as {#running}:
				@runs = {}
			end
			
			# @returns [String] A human-readable representation of the group.
			def inspect
				"#<#{self.class} running=#{@running.size}>"
			end
			
			# @attribute [Hash(IO, Fiber)] the running tasks, indexed by IO.
			attr :running
			
			# @attribute [Hash(IO, Run)] the active runs, indexed by channel IO.
			attr :runs
			
			# @returns [Integer] The number of running processes.
			def size
				@running.size
			end
			
			# Whether the group contains any running processes.
			# @returns [Boolean]
			def running?
				@running.any?
			end
			
			# Whether the group contains any running processes.
			# @returns [Boolean]
			def any?
				@running.any?
			end
			
			# Whether the group is empty.
			# @returns [Boolean]
			def empty?
				@running.empty?
			end
			
			# Sleep for at most the specified duration until some state change occurs.
			def sleep(duration)
				self.wait_for_children(duration)
			end
			
			# Begin any outstanding queued processes and wait for them indefinitely.
			def wait
				with_health_checks do |duration|
					self.wait_for_children(duration)
				end
			end
			
			private def with_health_checks
				if @health_check_interval
					health_check_clock = Clock.start
					
					while self.running?
						duration = [@health_check_interval - health_check_clock.total, 0].max
						
						yield duration
						
						if health_check_clock.total > @health_check_interval
							self.health_check!
							health_check_clock.reset!
						end
					end
				else
					while self.running?
						yield nil
					end
				end
			end
			
			private def each_running(&block)
				# We create a copy of the entries here, in case the block modifies the running set.
				# The run is passed when the fiber was registered through {#wait_for}; fibers registered directly into {#running} still receive signals on the fiber itself.
				@running.to_a.each do |io, fiber|
					block.call(fiber, @runs[io])
				end
			end
			
			# Resume each running fiber with a control signal, recording it on the associated run when one exists.
			private def signal_running(signal)
				each_running do |fiber, run|
					if run
						run.signal!(signal)
					else
						fiber.resume(signal)
					end
				end
			end
			
			# Perform a health check on all running processes.
			def health_check!
				signal_running(:health_check!)
			end
			
			# Interrupt all running processes.
			# This resumes the controlling fiber with an instance of {Interrupt}.
			def interrupt
				Console.info(self, "Sending interrupt to #{@running.size} running processes...")
				signal_running(Interrupt)
			end
			
			# Terminate all running processes.
			# This resumes the controlling fiber with an instance of {Terminate}.
			def terminate
				Console.info(self, "Sending terminate to #{@running.size} running processes...")
				signal_running(Terminate)
			end
			
			# Kill all running processes.
			# This resumes the controlling fiber with an instance of {Kill}.
			def kill
				Console.info(self, "Sending kill to #{@running.size} running processes...")
				signal_running(Kill)
			end
			
			private def wait_for_exit(clock, timeout)
				while self.any?
					duration = timeout - clock.total
					
					if duration >= 0
						self.wait_for_children(duration)
					else
						self.wait_for_children(0)
						break
					end
				end
			end
			
			# Stop all child processes with a multi-phase shutdown sequence.
			#
			# A graceful shutdown performs the following sequence:
			# 1. Send SIGINT and wait up to `graceful` seconds if specified.
			# 2. Send SIGKILL and wait indefinitely for process cleanup.
			#
			# If `graceful` is true, default to `DEFAULT_GRACEFUL_TIMEOUT` (10 seconds).
			# If `graceful` is false, skip the SIGINT phase and go directly to SIGKILL.
			#
			# @parameter graceful [Boolean | Numeric] Whether to send SIGINT first or skip directly to SIGKILL.
			def stop(graceful = true)
				Console.debug(self, "Stopping all processes...", graceful: graceful)
				
				# If a timeout is specified, interrupt the children first:
				if graceful
					# Send SIGINT to the children:
					self.interrupt
					
					if graceful == true
						graceful = DEFAULT_GRACEFUL_TIMEOUT
					end
					
					clock = Clock.start
					
					# Wait for the children to exit:
					self.wait_for_exit(clock, graceful)
				end
			ensure
				# Do our best to clean up the children:
				if any?
					if graceful
						Console.warn(self, "Killing processes after graceful shutdown failed...", size: self.size, clock: clock)
					end
					
					self.kill
					self.wait
				end
			end
			
			# Wait for a message in the specified {Channel} on behalf of a single startup identity.
			#
			# The wait is bound to a {Run}. Only a message received while that run is still the active run for the channel is applied; a notification that arrives after the run has been retired (for example, a readiness message from an old worker delivered after a same-named replacement was registered) remains recorded on the retired run for diagnostics, but never advances the current run.
			#
			# @parameter channel [Channel] The channel to wait on.
			# @parameter identity [Object] The concrete startup identity the wait belongs to. Defaults to the channel itself.
			# @yields {|message, run| ...} The controlling block, invoked with each applied message and its originating run.
			# @returns [Object] The result of `channel.wait` once the channel closes.
			def wait_for(channel, identity: channel)
				io = channel.in
				
				run = Run.new(channel, identity, Fiber.current)
				
				@running[io] = run.fiber
				@runs[io] = run
				
				while @runs[io].equal?(run)
					# Wait for some event on the channel:
					result = Fiber.yield
					
					if result == Interrupt
						channel.interrupt!
					elsif result == Terminate
						channel.terminate!
					elsif result == Kill
						channel.kill!
					elsif result
						# A control signal injected by the group.
						run.applied!(result)
						yield(result, run)
					elsif (event = run.receive!) == :closed
						# The channel reached EOF: wait for the child to fully exit.
						return channel.wait
					elsif @runs[io].equal?(run)
						# A readiness or status message received while this run is active.
						# Guard against the run having been retired while the fiber was being resumed:
						run.applied!(event)
						yield(event, run)
					else
						# A late notification received for a run that is no longer active.
						# It stays recorded on the retired run for diagnostics, but never advances the current run's state.
						Console.warn(self, "Ignoring late notification for an inactive run!", identity: identity, message: event, run: run)
					end
				end
			ensure
				# Retire the run while preserving any received notifications for diagnostics.
				# Only remove our own registrations: a newer run may have reused the same IO key while this fiber was finishing.
				run&.finish!
				
				if @runs[io].equal?(run)
					@running.delete(io)
					@runs.delete(io)
				end
			end
			
			protected
			
			def wait_for_children(duration = nil)
				# This log is a bit noisy and doesn't really provide a lot of useful information:
				Console.debug(self, "Waiting for children...", duration: duration, running: @running)
				
				unless @running.empty?
					# Maybe consider using a proper event loop here:
					if ready = self.select(duration)
						ready.each do |io|
							if fiber = @running[io]
								# This method can be re-entered. While resuming a fiber, a policy hook may be invoked, which may invoke operations on the container. In that case, select may be called again on the same set of waiting fibers. On returning, those fibers may have already completed and removed themselves from @running, so we need to check for that.
								fiber.resume
							end
						end
					end
				end
			end
			
			# Wait for a child process to exit OR a signal to be received.
			def select(duration)
				::Thread.handle_interrupt(SignalException => :immediate) do
					readable, _, _ = ::IO.select(@running.keys, nil, nil, duration)
					
					return readable
				end
			end
		end
	end
end
