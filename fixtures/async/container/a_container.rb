# frozen_string_literal: true

# Released under the MIT License.
# Copyright, 2019-2026, by Samuel Williams.

require "async"

module Async
	module Container
		AContainer = Sus::Shared("a container") do
			let(:policy) {Async::Container::Policy::DEFAULT}
			let(:container) {subject.new(policy: policy)}
			
			with "#run" do
				it "can run several instances concurrently" do
					container.run do
						sleep(1)
					end
					
					expect(container).to be(:running?)
					
					container.stop(true)
					
					expect(container).not.to be(:running?)
				end
				
				it "can stop an uncooperative child process" do
					container.run do
						while true
							begin
								sleep(1)
							rescue Interrupt
								# Ignore.
							end
						end
					end
					
					expect(container).to be(:running?)
					
					# TODO Investigate why without this, the interrupt can occur before the process is sleeping...
					sleep 0.001
					
					container.stop(true)
					
					expect(container).not.to be(:running?)
				end
			end
			
			with "#async" do
				it "can run concurrently" do
					input, output = IO.pipe
					
					container.async do
						output.write "Hello World"
					end
					
					container.wait
					
					output.close
					expect(input.read).to be == "Hello World"
				end
				
				it "can run concurrently" do
					container.async(name: "Sleepy Jerry") do |task, instance|
						3.times do |i|
							instance.name = "Counting Sheep #{i}"
							
							sleep 0.01
						end
					end
					
					container.wait
				end
			end
			
			with "Async{}" do
				it "can wait inside an Async task after spawning outside Async" do
					input, output = IO.pipe
					
					container.spawn do
						output.write(".")
					end
					
					Async do
						container.wait
					end.wait
					
					output.close
					expect(input.read).to be == "."
				end
				
				it "can spawn and wait inside the same Async task" do
					input, output = IO.pipe
					
					Async do
						container.spawn do
							output.write(".")
						end
						
						container.wait
					end.wait
					
					output.close
					expect(input.read).to be == "."
				end
				
				it "can wait while a health monitor is active" do
					container.spawn(health_check_timeout: 10.0) do |instance|
						instance.ready!
					end
					
					Async do |task|
						task.with_timeout(2.0) do
							container.wait
						end
					end.wait
					
					expect(container.statistics).to have_attributes(failures: be == 0)
				end
				
				it "can start, wait until ready, and stop inside Sync" do
					Sync do
						begin
							2.times do |i|
								container.spawn(name: "worker #{i}") do |instance|
									instance.ready!
									sleep
								end
							end
							
							container.wait_until_ready
							
							expect(container.group.running).to have_attributes(size: be == 2)
						ensure
							container.stop if container.running?
						end
					end
				end
			end
			
			it "should be blocking" do
				skip "Fiber.blocking? is not supported!" unless Fiber.respond_to?(:blocking?)
				
				input, output = IO.pipe
				
				container.spawn do
					output.write(Fiber.blocking? != false)
				end
				
				container.wait
				
				output.close
				expect(input.read).to be == "true"
			end
			
			with "instance" do
				it "can generate JSON representation" do
					IO.pipe do |input, output|
						container.spawn do |instance|
							output.write(instance.to_json)
						end
						
						container.wait
						
						expect(container.statistics).to have_attributes(failures: be == 0)
						
						output.close
						instance = JSON.parse(input.read, symbolize_names: true)
						expect(instance).to have_keys(
							process_id: be_a(Integer),
							name: be_a(String),
						)
						# Threaded children also name the thread, so two short-lived
						# runs in the same process can still be told apart:
						if !container.class.multiprocess?
							expect(instance[:thread_id]).to be_a(Integer)
						end
					end
				end
				
				it "can exec with ready: true without premature termination" do
					container.spawn(restart: false) do |instance|
						# Using exec with ready: true should not cause the process to be killed
						# by hang prevention, even though the notification pipe stays open.
						instance.exec("sleep", "1", ready: true)
					end
					
					# Wait for the process to become ready:
					container.wait_until_ready
					
					# Sleep longer than the hang prevention timeout (0.1s) to verify
					# the process isn't prematurely killed:
					sleep(0.2)
					
					# The process should still be running (not killed by hang prevention):
					expect(container).to be(:running?)
					
					# Now stop the container:
					container.stop(false)
				end
			end
			
			with "#sleep" do
				it "can sleep for a short time" do
					container.spawn do
						sleep(0.01)
						raise "Boom"
					end
					
					expect(container.statistics).to have_attributes(failures: be == 0)
					
					container.wait
					
					expect(container.statistics).to have_attributes(failures: be == 1)
				end
			end
			
			with "#stop" do
				let(:policy) do
					Class.new(Async::Container::Policy) do
						def initialize
							@events = []
						end
						
						attr :events
						
						def child_exit(container, child, status, name:, key:, **options)
							# Capture the state of `stopping?`:
							@events << [:child_exit, container.stopping?]
						end
					end.new
				end
				
				it "can gracefully stop the child process" do
					container.spawn do
						sleep(1)
					rescue Interrupt
						# Ignore.
					end
					
					expect(container).to be(:running?)
					expect(container).not.to be(:stopping?)
					
					# See above.
					sleep 0.001
					
					container.stop(true)
					
					expect(container).not.to be(:running?)
					expect(policy.events).to be == [[:child_exit, true]]
				end
				
				it "can forcefully stop the child process" do
					container.spawn do
						sleep(1)
					rescue Interrupt
						# Ignore.
					end
					
					expect(container).to be(:running?)
					
					# See above.
					sleep 0.001
					
					container.stop(false)
					
					expect(container).not.to be(:running?)
					expect(policy.events).to be == [[:child_exit, true]]
				end
				
				it "can stop an uncooperative child process" do
					container.spawn do
						while true
							begin
								sleep(1)
							rescue Interrupt
								# Ignore.
							end
						end
					end
					
					expect(container).to be(:running?)
					
					# See above.
					sleep 0.001
					
					container.stop(true)
					
					expect(container).not.to be(:running?)
				end
			end
			
			with "#ready" do
				it "can notify the ready pipe in an asynchronous context" do
					container.run do |instance|
						Async do
							instance.ready!
						end
					end
					
					expect(container).to be(:running?)
					
					container.wait
					
					container.stop
					
					expect(container).not.to be(:running?)
				end
			end
			
			with "health_check_timeout:" do
				let(:container) {subject.new(health_check_interval: 1.0)}
				
				it "should not terminate a child process if it updates its state within the specified time" do
					# We use #run here to hit the Hybrid container code path:
					container.run(count: 1, health_check_timeout: 1.0) do |instance|
						instance.ready!
						
						10.times do
							instance.ready!
							sleep(0.5)
						end
					end
					
					container.wait
					
					expect(container.statistics).to have_attributes(failures: be == 0)
				end
				
				it "can terminate a child process if it does not update its state within the specified time" do
					container.spawn(health_check_timeout: 1.0) do |instance|
						instance.ready!
						
						# This should trigger the health check - since restart is false, the process will be terminated:
						sleep
					end
					
					container.wait
					
					expect(container.statistics).to have_attributes(failures: be > 0)
				end
				
				it "can kill a child process even if it ignores exceptions/signals" do
					# This process never calls ready!, so we need startup_timeout to kill it
					container.spawn(health_check_timeout: 1.0, startup_timeout: 1.0) do |instance|
						while true
							begin
								sleep 1
							rescue Exception => error
								# Ignore.
							end
						end
					end
					
					container.wait
					
					expect(container.statistics).to have_attributes(failures: be > 0)
				end
			end
			
			with "startup_timeout:" do
				let(:container) {subject.new(health_check_interval: 1.0)}
				
				it "should not terminate a child process if it becomes ready within the startup timeout" do
					container.spawn(startup_timeout: 2.0) do |instance|
						instance.status!("Starting...")
						sleep(0.5)
						
						instance.status!("Preparing...")
						sleep(0.5)
						
						instance.ready!
						
						# Keep running
						sleep(1)
					end
					
					container.wait
					
					expect(container.statistics).to have_attributes(failures: be == 0)
				end
				
				it "can terminate a child process if it does not become ready within the startup timeout" do
					container.spawn(startup_timeout: 1.0) do |instance|
						instance.status!("Starting...")
						
						# Never call ready! - should be killed by startup timeout
						sleep
					end
					
					container.wait
					
					expect(container.statistics).to have_attributes(failures: be > 0)
				end
				
				it "can terminate a child process that sends status messages but never becomes ready" do
					container.spawn(startup_timeout: 1.0) do |instance|
						# Send status messages but never become ready
						while true
							instance.status!("Still starting...")
							sleep(0.3)
						end
					end
					
					container.wait
					
					expect(container.statistics).to have_attributes(failures: be > 0)
				end
				
				it "transitions from startup timeout to health check timeout after becoming ready" do
					container.spawn(startup_timeout: 2.0, health_check_timeout: 1.0) do |instance|
						instance.status!("Starting...")
						sleep(0.5)
						
						instance.ready!
						
						# After becoming ready, health_check_timeout should apply
						# Don't send any more messages - should be killed by health check timeout
						sleep
					end
					
					container.wait
					
					expect(container.statistics).to have_attributes(failures: be > 0)
				end
				
				it "resets the clock when the child becomes ready" do
					container.spawn(startup_timeout: 1.5, health_check_timeout: 1.0) do |instance|
						instance.status!("Starting...")
						sleep(1.0) # Use up most of startup timeout
						
						instance.ready! # Clock should reset here
						
						# After ready, health_check_timeout applies (1.0 seconds)
						# Send ready! messages periodically to stay alive
						5.times do
							sleep(0.4)
							instance.ready!
						end
					end
					
					container.wait
					
					expect(container.statistics).to have_attributes(failures: be == 0)
				end
			end
			
			with "broken children" do
				it "can handle children that ignore termination with SIGKILL fallback" do
					# Test behavior that works for both processes (signals) and threads (exceptions)
					container.spawn(restart: false) do |instance|
						instance.ready!
						
						# Ignore termination attempts in a way appropriate to the container type
						if container.class.multiprocess?
							# For multiprocess containers - ignore signals
							Signal.trap(:INT){}
							Signal.trap(:TERM){}
							while true
								sleep(0.1)
							end
						else
							# For threaded containers - ignore exceptions
							while true
								begin
									sleep(0.1)
								rescue Async::Container::Interrupt, Async::Container::Terminate
									# Ignore termination attempts
								end
							end
						end
					end
					
					container.wait_until_ready
					
					# Try to stop with a very short timeout to force escalation
					start_time = Time.now
					container.stop(0.1) # Very short timeout
					end_time = Time.now
					
					# Should stop successfully via SIGKILL/thread termination
					expect(container.size).to be == 0
					
					# Should not hang - escalation should work
					expect(end_time - start_time).to be < 2.0
				end
				
				it "can handle unresponsive children that close pipes but don't exit" do
					container.spawn(restart: false) do |instance|
						instance.ready!
						
						# Close communication pipe to simulate hung process:
						begin
							if instance.respond_to?(:out)
								instance.out.close if instance.out && !instance.out.closed?
							end
						rescue
							# Ignore close errors.
						end
						
						# Become unresponsive:
						if container.class.multiprocess?
							# For multiprocess containers - ignore signals and close file descriptors:
							Signal.trap(:INT){}
							Signal.trap(:TERM){}
							(4..256).each do |fd|
								begin
									IO.for_fd(fd).close
								rescue
									# Ignore errors
								end
							end
							loop {} # Tight loop
						else
							# For threaded containers - just become unresponsive
							loop{} # Tight loop, no exception handling
						end
					end
					
					container.wait_until_ready
					
					# Should not hang even with unresponsive children
					start_time = Time.now
					container.stop(1.0)
					end_time = Time.now
					
					expect(container.size).to be == 0
					# Should complete reasonably quickly via hang prevention
					expect(end_time - start_time).to be < 5.0
				end
			end

			with "#exits" do
				# A policy which captures the exact child instances it sees, so tests can refer to the actual run identity rather than the name:
				let(:exit_policy) do
					Class.new(Async::Container::Policy) do
						def initialize
							@spawned = []
							@exited = []
						end
						
						attr :spawned
						attr :exited
						
						def child_spawn(container, child, name:, key:, **options)
							@spawned << child
						end
						
						def child_exit(container, child, status, name:, key:, **options)
							@exited << [child, status]
						end
					end.new
				end
				
				# The container must use the capturing policy for these scenarios:
				let(:policy) {exit_policy}
				
				it "records the exit status of a child that exits normally" do
					container.spawn(name: "worker") {}
					container.wait
					
					child = exit_policy.spawned.first
					record = container.exits.fetch(child)
					waiter_status = exit_policy.exited.last.last

					expect(record).to be(:finished?)
					
					# The waiter observed the same status that was recorded for this run:
					expect(record.status).to be == waiter_status
					expect(record).to be(:observed?)
					expect(record.outcome).to be == :success
					expect(record.cleanup).to be == :child_exit
					expect(record.name).to be == "worker"
					expect(record.sequence).to be == 1
				ensure
					container&.stop(false)
				end
				
				it "records the exit status of a child stopped by the container" do
					container.spawn(name: "worker") do |instance|
						instance.ready!
						sleep(30)
					rescue Async::Container::Interrupt
						# Graceful exit.
					end
					
					container.wait_until_ready
					container.stop(true)
					
					child = exit_policy.spawned.first
					record = container.exits.fetch(child)
					
					expect(record).to be(:observed?)
					expect(record.outcome).to be == :success
					# The exit was observed while the container was stopping:
					expect(record.cleanup).to be == :container_stop
					expect(record.stopping?).to be == true
				ensure
					container&.stop(false)
				end
				
				it "records an unknown outcome when the waiter exits before the child" do
					container.spawn(name: "worker") do
						sleep(30)
					end
					
					child = exit_policy.spawned.first
					waiter = container.group.running.fetch(child.in)
					
					# The waiting fiber leaves mid-flight, before the child exits:
					waiter.raise(RuntimeError.new("Watcher walked away!"))
					
					record = container.exits.fetch(child)
					
					expect(record).not.to be(:observed?)
					expect(record.outcome).to be == :unknown
					expect(record.cleanup).to be == :waiter_exited
					# The waiter is gone, so the container no longer registers this run:
					expect(container.state).not.to be(:key?, child)
				ensure
					if child
						child.kill!
						child.wait
					end
					
					container&.stop(false)
				end
				
				it "attributes exits to each run when a same-named child takes over" do
					input, output = IO.pipe
					output.sync = true
					
					# Generation 1 exits normally when told to:
					container.spawn(name: "worker") do |instance|
						instance.ready!
						input.gets
					end
					
					container.wait_until_ready
					
					# Generation 2 registers while generation 1 is still running:
					container.spawn(name: "worker") do |instance|
						instance.ready!
						sleep(30)
					rescue Async::Container::Interrupt
						# Graceful exit.
					end
					
					container.wait_until_ready
					
					first, second = exit_policy.spawned
					
					expect(container.state.keys).to be(:include?, first)
					expect(container.state.keys).to be(:include?, second)
					
					# Each registered run has its own in-flight record:
					expect(container.exits.keys).to be(:include?, first)
					expect(container.exits.keys).to be(:include?, second)
					expect(container.exits.values.map{|record| record.cleanup}).to be == [:in_flight, :in_flight]
					
					# Generation 1 exits while generation 2 is still registered:
					output.puts "exit"
					
					deadline = Time.now + 5
					until container.exits.fetch(first).finished?
						container.sleep(0.01)

						if Time.now > deadline
							raise "Timed out waiting for the first generation to exit!"
						end
					end
					
					# The exit is recorded against the first run identity, and the second run's registration is untouched:
					expect(container.exits[first].outcome).to be == :success
					expect(container.exits[first].sequence).to be == 1
					expect(container.state.keys).to be(:include?, second)
					# Both records are present at this point, but only the first has finished:
					expect(container.exits.map{|child, record| [record.name, record.sequence]}).to be == [["worker", 1], ["worker", 2]]
					expect(container.exits[first]).to be(:finished?)
					expect(container.exits[second]).not.to be(:finished?)
					
					container.stop(true)
					
					# Both generations keep their own records, in registration order:
					expect(container.exits.keys).to be == [first, second]
					expect(container.exits.values.map{|record| record.sequence}).to be == [1, 2]
					expect(container.exits.values.map{|record| record.outcome}).to be == [:success, :success]
					expect(container.exits[second].cleanup).to be == :container_stop
					expect(container.state).to be(:empty?)
				ensure
					input&.close
					output&.close
					container&.stop(false) if container&.running?
				end
				
				it "keeps the records of previous generations when respawning with the same key" do
					2.times do
						container.spawn(name: "worker", key: :worker) {}
						container.wait
					end
					
					expect(container.key?(:worker)).to be == false
					
					records = container.exits.values
					expect(records.size).to be == 2
					expect(records.map{|record| record.sequence}).to be == [1, 2]
					expect(records.map{|record| record.outcome}).to be == [:success, :success]
					expect(records.map{|record| record.key}).to be == [:worker, :worker]
				ensure
					container&.stop(false)
				end
				
				it "can complete the record of a run whose waiter exited" do
					container.spawn(name: "worker") do
						sleep(30)
					end
					
					child = exit_policy.spawned.first
					waiter = container.group.running.fetch(child.in)
					waiter.raise(RuntimeError.new("Watcher walked away!"))
					
					record = container.exits.fetch(child)
					expect(record.cleanup).to be == :waiter_exited
					
					# The handover actor finishes the run and completes the record:
					child.kill!
					status = child.wait
					record.reconcile(status, by: :handover)
					
					expect(record).to be(:reconciled?)
					expect(record.cleanup).to be == :handover
					expect(record).to be(:observed?)
					# The outcome is recorded, but an aborting record cannot be mistaken for a clean exit:
					expect(record.outcome).to be == :failure
				ensure
					container&.stop(false)
				end
			end
		end
	end
end
