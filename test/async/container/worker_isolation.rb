# frozen_string_literal: true

# Released under the MIT License.
# Copyright, 2026, by Samuel Williams.

require "tmpdir"
require "json"

require "async/container"
require "sus/fixtures/async/scheduler_context"

# Local regression for the per-worker configuration baseline:
#
# Two worker jobs run concurrently in the *same* container, each with its own
# approved working directory and run level. A release process must be able to
# start the jobs together without mutating process-global state (`Dir.pwd` /
# `ENV`) to fabricate a qualifying value for one worker, because a process-wide
# change is shared by every other task in that process.
#
# The baseline therefore requires:
#   * the run level to travel on fiber storage (`Fiber[]`), which is isolated
#     per thread/fiber and inherited at spawn, instead of being written to `ENV`;
#   * the working directory to be applied with a block-form `Dir.chdir`, which
#     restores the previous directory, and serialized for threaded containers
#     because CRuby rejects concurrent `Dir.chdir` blocks in one process.
#
# A readiness notification alone does not prove a worker can accept work: each
# test also reads back the value the worker actually observed, and checks the
# sibling task and the controller still see the unmodified process baseline.
module WorkerIsolationSupport
	include Sus::Fixtures::Async::SchedulerContext
	
	# The two approved job configurations, each with a distinct run level.
	def jobs
		[
			{name: "worker-a", run_level: "batch"},
			{name: "worker-b", run_level: "interactive"},
		]
	end
	
	# Serializes the process-global working-directory switch. Separate forked
	# processes never contend for it; within a threaded container it is required.
	def chdir_mutex
		@chdir_mutex ||= ::Mutex.new
	end

	# Released once both workers have set their run level, so the levels are read
	# while the two workers are actually running concurrently rather than in lockstep.
	# Built from a condition variable because `Thread::Barrier` is Ruby 3.4+.
	# Forked workers run in separate processes, where an in-memory barrier cannot be
	# shared, so they synchronize through process isolation itself (a no-op).
	def start_barrier
		if container.class.multiprocess?
			@start_barrier ||= NullBarrier.new
		else
			@start_barrier ||= Barrier.new(2)
		end
	end

	# A barrier that returns immediately, used for independent forked processes.
	class NullBarrier
		def wait
		end
	end

	# A minimal count-down barrier usable on the project's Ruby 3.3 baseline.
	class Barrier
		def initialize(parties)
			@mutex = ::Mutex.new
			@condition = ::ConditionVariable.new
			@parties = parties
			@arrived = 0
		end

		def wait
			@mutex.synchronize do
				@arrived += 1
				@condition.broadcast if @arrived == @parties
				@condition.wait(@mutex) while @arrived < @parties
			end
		end
	end

	def approved_directories(root)
		jobs.map do |job|
			directory = File.join(root, job[:name])
			Dir.mkdir(directory)
			File.realdirpath(directory)
		end
	end
	
	# Run the two jobs concurrently and write their observed values to the pipe.
	def spawn_workers(container, directories, output)
		jobs.each_with_index do |job, index|
			container.spawn(name: job[:name]) do |instance|
				# The run level lives on fiber storage: writing it here changes neither
				# `ENV` nor the value seen by the sibling task or the controller.
				Fiber[:worker_run_level] = job[:run_level]

				# Block until both workers have published their own run level, then read it
				# concurrently. A process-global value cannot pass here: both threads would
				# observe whichever value was written last.
				start_barrier.wait
				run_level = Fiber[:worker_run_level]

				# The working directory is process-global, so the switch is wrapped in a
				# block (it always restores) and serialized so two threads never chdir at once.
				chdir_mutex.synchronize do
					Dir.chdir(directories[index]) do
						report = {
							name: job[:name],
							pid: ::Process.pid,
							working_directory: Dir.pwd,
							run_level: run_level,
							# The process environment must never be repurposed for the run level:
							env_run_level: ENV["ASYNC_CONTAINER_TEST_RUN_LEVEL"],
						}

						# Readiness is announced only after the approved configuration is live,
						# and carries the values the worker is actually acting on:
						instance.ready!(
							name: report[:name],
							working_directory: report[:working_directory],
							run_level: report[:run_level],
						)

						output.puts(JSON.generate(report))
						output.flush

						# Stay alive briefly so the two workers overlap in time.
						sleep(0.05)
					end
				end
			end
		end
	end
	
	def collect_reports(input, output)
		output.close
		lines = []
		while line = input.gets
			lines << line
		end
		return lines.map { |line| JSON.parse(line, symbolize_names: true) }
	end
	
	def assert_worker_reports(reports, directories)
		expect(reports.size).to be == 2
		
		jobs.each_with_index do |job, index|
			report = reports.find { |candidate| candidate[:name] == job[:name] }
			
			# The value the worker actually read, not merely what was configured:
			expect(report).to have_keys(
				name: be == job[:name],
				working_directory: be == directories[index],
				run_level: be == job[:run_level],
				# The environment was not repurposed to carry this worker's run level:
				env_run_level: be == "controller-baseline",
			)
		end
	end
	
	def assert_process_baseline_intact(baseline_directory, baseline_environment)
		expect(Dir.pwd).to be == baseline_directory
		expect(ENV.to_h).to be == baseline_environment
		# Fiber storage is per thread/fiber, so the controller never saw a worker's value:
		expect(Fiber[:worker_run_level]).to be == "controller-baseline"
		expect(container.statistics).to have_attributes(failures: be == 0)
	end
end

describe Async::Container::Threaded do
	include WorkerIsolationSupport
	
	let(:container) {Async::Container::Threaded.new}
	
	it "gives each thread worker its own directory and run level without global mutation" do
		ENV["ASYNC_CONTAINER_TEST_RUN_LEVEL"] = "controller-baseline"
		baseline_directory = Dir.pwd
		baseline_environment = ENV.to_h
		Fiber[:worker_run_level] = "controller-baseline"
		
		input, output = IO.pipe
		reports = nil
		directories = nil
		
		Dir.mktmpdir do |root|
			directories = approved_directories(root)
			
			spawn_workers(container, directories, output)
			
			# The controller must observe every child's readiness before work is accepted:
			container.wait_until_ready
			# The controller's readiness record carries the values each worker announced:
			ready_states = container.state.values
			expect(ready_states.size).to be == 2
			expect(ready_states.map { |state| state[:ready] }).to be == [true, true]
			expect(ready_states.map { |state| state[:name] }).to be == ["worker-a", "worker-b"]
			expect(ready_states.map { |state| state[:run_level] }).to be == ["batch", "interactive"]
			
			container.wait
			reports = collect_reports(input, output)
		ensure
			container&.stop(false)
			input&.close
		end
		
		assert_worker_reports(reports, directories)
		assert_process_baseline_intact(baseline_directory, baseline_environment)
	end
	
	it "rejects concurrent block-form chdir from two threads without serialization" do
		# This documents why the chdir mutex is part of the threaded baseline: CRuby
		# raises rather than letting two threads switch the process directory at once.
		first_started = Queue.new
		release_first = Queue.new
		
		thread = Thread.new do
			Dir.mktmpdir do |directory|
				Dir.chdir(directory) do
					first_started << true
					release_first.pop
				end
			end
		end
		
		first_started.pop
		
		expect do
			Dir.mktmpdir do |directory|
				Dir.chdir(directory) { }
			end
		end.to raise_exception(RuntimeError, message: be =~ /conflicting chdir/)
	ensure
		release_first << true
		thread&.join
	end
end

describe Async::Container::Forked do
	include WorkerIsolationSupport
	
	let(:container) {Async::Container::Forked.new}
	
	it "gives each forked worker its own directory and run level without global mutation" do
		ENV["ASYNC_CONTAINER_TEST_RUN_LEVEL"] = "controller-baseline"
		baseline_directory = Dir.pwd
		baseline_environment = ENV.to_h
		Fiber[:worker_run_level] = "controller-baseline"
		
		input, output = IO.pipe
		reports = nil
		directories = nil
		
		Dir.mktmpdir do |root|
			directories = approved_directories(root)
			
			spawn_workers(container, directories, output)
			
			container.wait_until_ready
			# The controller's readiness record carries the values each worker announced:
			ready_states = container.state.values
			expect(ready_states.size).to be == 2
			expect(ready_states.map { |state| state[:ready] }).to be == [true, true]
			expect(ready_states.map { |state| state[:name] }).to be == ["worker-a", "worker-b"]
			expect(ready_states.map { |state| state[:run_level] }).to be == ["batch", "interactive"]
			
			container.wait
			reports = collect_reports(input, output)
		ensure
			container&.stop(false)
			input&.close
		end
		
		assert_worker_reports(reports, directories)
		assert_process_baseline_intact(baseline_directory, baseline_environment)
		
		# Forked workers are independent processes, so the two reports carry distinct pids:
		pids = reports.map { |report| report[:pid] }
		expect(pids.uniq.size).to be == 2
	end
end if Async::Container.fork?
