#!/usr/bin/env ruby
# frozen_string_literal: true

# Released under the MIT License.
# Copyright, 2026, by Samuel Williams.

# A local, deterministic replay of a handover investigation.
#
# Three generations of a same-named worker ("worker") interleave their
# registration and exit under a real controller:
#
#   1. Generation 1 exits normally while generation 2 is already registered.
#   2. Generation 2's waiter walks away mid-flight, so its outcome is never
#      observed by the waiter.
#   3. Generation 3 takes over and is stopped by the controller.
#
# The container records each run's outcome in `Generic#exits`, keyed by the
# child instance itself (the actual run identity) rather than by name or key.
# A same-named worker therefore cannot overwrite the record of the previous
# generation, and the handover can still explain who finished each run.
#
# The example uses a threaded container so the interleaving is deterministic.
# The shared container tests exercise the same scenarios for `Forked` and
# `Hybrid` containers.
#
# Run with: ruby -Ilib examples/exit_handover.rb

require_relative "../lib/async/container/controller"
require "json"

# Records the registration and exit of every run, plus the values the waiting
# fiber actually observed:
class HandoverPolicy < Async::Container::Policy
	def initialize
		@spawned = []
		@exited = []
		@trace = []
	end
	
	# All child instances ever spawned, in registration order.
	attr :spawned
	
	# One entry per child exit: `{child:, status:}`.
	attr :exited
	
	# A human readable interleaving of registration and exit events.
	attr :trace
	
	def child_spawn(container, child, name:, key:, **options)
		@spawned << child
		@trace << "register name=#{name.inspect} run=#{child.object_id} sequence=#{container.sequence}"
	end
	
	def child_exit(container, child, status, name:, key:, **options)
		@exited << {child: child, status: status}
		@trace << "exit     name=#{name.inspect} run=#{child.object_id} waiter=#{status.nil? ? "unknown" : (status.success? ? "success" : "failure")}"
	end
end

# A controller whose container is captured for the investigation, and whose
# setup starts the first generation of the same-named worker.
class HandoverController < Async::Container::Controller
	def initialize(policy:, gate:, **options)
		super(**options)
		
		@policy = policy
		@gate = gate
	end
	
	def make_policy
		@policy
	end
	
	# Use the threaded container so the replay interleaving is deterministic:
	def create_container
		Async::Container::Threaded.new(policy: self.make_policy)
	end
	
	def setup(container)
		container.spawn(name: "worker") do |instance|
			instance.ready!
			
			# Generation 1 waits here until the investigation releases it:
			@gate.pop
		end
	end
end

policy = HandoverPolicy.new
gate = Thread::Queue.new

controller = HandoverController.new(policy: policy, gate: gate, notify: nil)
controller.start

# The controller's container survives a normal start (it is only replaced on
# restart), so a reference taken here still points at the live container. This
# is what the controller's registered list is reporting on.
container = controller.container

# --- Generation 2 registers while generation 1 is still registered ----------

container.spawn(name: "worker") do |instance|
	instance.ready!
	
	# Generation 2 stays alive until its waiter walks away:
	sleep(30)
rescue Async::Container::Interrupt
	# Graceful exit.
end

container.wait_until_ready

gen1, gen2 = policy.spawned
registered_during_handover = container.state.keys
controller_during_handover = controller.state_string

# --- Generation 1 exits normally while generation 2 remains registered ------

gate << :exit

deadline = Time.now + 5
until container.exits.fetch(gen1).finished?
	container.sleep(0.01)
	
	if Time.now > deadline
		raise "Timed out waiting for generation 1 to exit!"
	end
end

# --- Generation 3 takes over while generation 2 is still registered ---------

container.spawn(name: "worker") do |instance|
	instance.ready!
	
	sleep(30)
rescue Async::Container::Interrupt
	# Graceful exit.
end

container.wait_until_ready

gen3 = policy.spawned[2]
registered_after_takeover = container.state.keys

# --- Generation 2's waiter walks away mid-flight ----------------------------
#
# The waiter leaves before generation 2 exits, so the waiting party never sees
# its final status. The record is kept, but its outcome is unknown.

container.group.running.fetch(gen2.in).raise(RuntimeError.new("Watcher walked away!"))

# --- The controller stops the remaining registered generation ---------------
#
# Generation 2 is no longer registered (its waiter is gone), so the controller
# only stops generation 3. Generation 2 is reaped out-of-band below.

before_stop_registered = container.state.keys
controller.stop(true)

# The controller no longer has a container after stopping:
final_controller_state = {
	state_string: controller.state_string,
	running: controller.running?,
	container: controller.container,
}
final_container_state = {
	running: container.running?,
	group_size: container.group.size,
	registered: container.state.keys,
}

# --- Finish the run whose waiter exited, and complete its record ------------
#
# The reaper is not the waiter, so the record keeps the fact that the original
# waiter left, and names the actor which actually finished the run.

gen2.kill!
status = gen2.wait
container.exits.fetch(gen2).reconcile(status, by: :handover)

def outcome_of(record)
	if !record.observed?
		"unknown (waiter exited before the child)"
	elsif record.success?
		"success"
	else
		"failure"
	end
end

puts "=== Registration and exit interleaving (by actual run identity) ==="
policy.trace.each do |line|
	puts "  #{line}"
end

puts
puts "=== What the waiting party actually saw ==="
policy.exited.each do |observation|
	child = observation[:child]
	record = container.exits.fetch(child)
	waiter_status = observation[:status]
	waiter_outcome = waiter_status.nil? ? "unknown" : (waiter_status.success? ? "success" : "failure")
	puts "  run=#{child.object_id} name=#{record.name.inspect} sequence=#{record.sequence}: waiter=#{waiter_outcome} record=#{outcome_of(record)} cleanup=#{record.cleanup} reconciled=#{record.reconciled?}"
end

puts
puts "=== Registered state during the handover ==="
puts "  controller: #{controller_during_handover}"
puts "  registered runs: #{registered_during_handover.map{|child| [child.name, child.object_id]}.inspect}"
puts "  registered after takeover: #{registered_after_takeover.map{|child| [child.name, child.object_id]}.inspect}"

puts
puts "=== Final registered state of the controller ==="
puts "  controller: #{final_controller_state[:state_string]} (running=#{final_controller_state[:running]})"
puts "  controller container: #{final_controller_state[:container].inspect}"
puts "  registered before stop: #{before_stop_registered.map{|child| [child.name, child.object_id]}.inspect}"
puts "  running children: #{final_container_state[:group_size]}"
puts "  registered runs: #{final_container_state[:registered].map{|child| [child.name, child.object_id]}.inspect}"

puts
puts "=== Transferable exit credentials ==="
puts JSON.pretty_generate(container.exits.map do |child, record|
	record.as_json
end)
