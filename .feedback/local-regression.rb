# frozen_string_literal: true

# Local regression for the Async Container per-worker configuration baseline.
#
# Run with the locked toolchain (no test gems required):
#
#   sh .feedback/ruby-env.sh ruby .feedback/local-regression.rb
#
# Exit status is 0 only when every supported startup mode holds the baseline;
# any failed check prints a FAIL line and the process exits non-zero.
#
# Why these checks:
#   * Two short workers start together in one container, each approved for a
#     different working directory and run level.
#   * The run level must travel on fiber storage (per thread/fiber), never on
#     the process-global ENV, so a threaded release cannot give one worker a
#     qualifying value by mutating state the other tasks share.
#   * The working directory is process-global; block-form Dir.chdir restores it,
#     and threaded containers must serialize chdir because CRuby raises
#     "conflicting chdir during another chdir block" for concurrent blocks.
#   * Readiness alone is not proof: the controller also reads back the value the
#     worker actually observed and confirms the sibling/controller baseline.

require "tmpdir"
require "json"

# Keep the output to explicit PASS/FAIL lines rather than container logs:
ENV["CONSOLE_LEVEL"] ||= "fatal"

$LOAD_PATH.unshift File.expand_path("../lib", __dir__)
require "async/container"

RUN_LEVEL_ENV = "ASYNC_CONTAINER_TEST_RUN_LEVEL"
JOBS = [
	{name: "worker-a", run_level: "batch"},
	{name: "worker-b", run_level: "interactive"},
].freeze

# A minimal count-down barrier (Thread::Barrier is Ruby 3.4+, baseline is 3.3).
class Barrier
	def initialize(parties)
		@mutex = Mutex.new
		@condition = ConditionVariable.new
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

# Forked processes cannot share an in-memory barrier; isolation is per process.
class NullBarrier
	def wait
	end
end

class Regression
	attr_reader :failures

	def initialize
		@failures = []
	end

	def check(label, condition)
		if condition
			puts "  PASS #{label}"
		else
			puts "  FAIL #{label}"
			@failures << label
		end
	end

	def run_mode(container_class)
		puts "=== #{container_class.name} (multiprocess=#{container_class.multiprocess?}) ==="

		chdir_mutex = Mutex.new
		barrier = container_class.multiprocess? ? NullBarrier.new : Barrier.new(JOBS.size)

		ENV[RUN_LEVEL_ENV] = "controller-baseline"
		Fiber[:worker_run_level] = "controller-baseline"
		baseline_directory = Dir.pwd
		baseline_environment = ENV.to_h

		input, output = IO.pipe
		container = container_class.new
		reports = nil
		directories = nil

		Dir.mktmpdir do |root|
			directories = JOBS.map do |job|
				directory = File.join(root, job[:name])
				Dir.mkdir(directory)
				File.realdirpath(directory)
			end

			JOBS.each_with_index do |job, index|
				container.spawn(name: job[:name]) do |instance|
					# Per-worker run level on fiber storage; never touch the global ENV.
					Fiber[:worker_run_level] = job[:run_level]

					# Read concurrently after both workers published their own level.
					barrier.wait
					run_level = Fiber[:worker_run_level]

					chdir_mutex.synchronize do
						Dir.chdir(directories[index]) do
							report = {
								name: job[:name],
								pid: Process.pid,
								working_directory: Dir.pwd,
								run_level: run_level,
								env_run_level: ENV[RUN_LEVEL_ENV],
							}

							# Readiness announced only once the approved configuration is live:
							instance.ready!(
								name: report[:name],
								working_directory: report[:working_directory],
								run_level: report[:run_level],
							)

							output.puts(JSON.generate(report))
							output.flush
							sleep(0.05)
						end
					end
				end
			end

			container.wait_until_ready

			# 1. Notifications the controller actually received:
			ready_states = container.state.values
			check("controller recorded #{JOBS.size} ready children", ready_states.size == JOBS.size)
			check("every child reported ready", ready_states.all? { |state| state[:ready] == true })
			check(
				"ready notifications carry each worker's run level",
				ready_states.map { |state| state[:run_level] }.sort == JOBS.map { |job| job[:run_level] }.sort,
			)

			container.wait
			output.close
			reports = input.map { |line| JSON.parse(line, symbolize_names: true) }
		ensure
			container&.stop(false)
			input&.close
		end

		# 2. The values the workers actually read while running:
		check("collected one report per worker", reports&.size == JOBS.size)
		JOBS.each_with_index do |job, index|
			report = reports&.find { |candidate| candidate[:name] == job[:name] }
			check("#{job[:name]} read its approved working directory",
				report && report[:working_directory] == directories[index])
			check("#{job[:name]} read its approved run level",
				report && report[:run_level] == job[:run_level])
			check("#{job[:name]} did not repurpose ENV for the run level",
				report && report[:env_run_level] == "controller-baseline")
		end

		# 3. The other task in the same process / the controller keep the baseline:
		check("controller working directory was never changed", Dir.pwd == baseline_directory)
		check("controller environment was never changed", ENV.to_h == baseline_environment)
		check("controller fiber storage kept the baseline value",
			Fiber[:worker_run_level] == "controller-baseline")
		check("no worker exited as a failure", container.statistics.failures == 0)

		if container_class.multiprocess?
			pids = reports.map { |report| report[:pid] }
			check("forked workers ran in distinct processes", pids.uniq.size == JOBS.size)
		end
	end

	def run
		modes = [Async::Container::Threaded]
		modes << Async::Container::Forked if Async::Container.fork?

		modes.each { |container_class| run_mode(container_class) }

		puts
		if @failures.empty?
			puts "Local regression passed for: #{modes.map(&:name).join(", ")}"
			true
		else
			puts "Local regression FAILED with #{@failures.size} failed check(s):"
			@failures.each { |label| puts "  - #{label}" }
			false
		end
	end
end

exit(Regression.new.run ? 0 : 1)
