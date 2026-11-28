# frozen_string_literal: true

require_relative "shutdown_helper"

# Acceptance tests for the shutdown evidence chain, driven through the real
# Launcher/Manager/Processor code against an in-memory Redis double. The
# double records every command, so the tests can tell apart:
#
#   1. quiet: the process stops accepting new work;
#   2. job completion: the work is gone only after the job's block returned;
#   3. heartbeat stop: the process leaves `processes`, and a heartbeat which
#      was prepared before shutdown cannot re-add it afterwards.
class ShutdownSequenceTest < Minitest::Test
  include ShutdownAcceptance

  class BlockingJob
    include Sidekiq::Job
    class << self
      attr_accessor :started, :release, :finished
    end

    def perform
      self.class.started << true
      self.class.release.pop
      self.class.finished << true
    end
  end

  class TestLauncher < Sidekiq::Launcher
    private

    # Avoid depending on host tools (`ps` / `/proc`) in the heartbeat.
    def memory_usage(_pid)
      12_345
    end
  end

  def setup
    Sidekiq::Processor::WORK_STATE.clear
    Sidekiq::Processor::PROCESSED.reset
    Sidekiq::Processor::FAILURE.reset
    @redis = MemoryRedis.new
    @config = Sidekiq::Config.new
    @config.logger = ::Logger.new(IO::NULL)
    @config[:tag] = "shutdown-acceptance"
    @config.default_capsule.concurrency = 1
    @config.default_capsule.queues = ["default"]
    @config.redis = {url: "redis://memory.invalid:6379/0"}
    pool = Pool.new(@redis)
    @config.instance_variable_set(:@redis, pool)
    @config.default_capsule.instance_variable_set(:@redis, pool)
    Sidekiq.instance_variable_set(:@config, @config)
    @externals = []
    BlockingJob.started = Queue.new
    BlockingJob.release = Queue.new
    BlockingJob.finished = Queue.new
  end

  def teardown
    BlockingJob.release << true
    @externals.each(&:join)
    # All scenarios call stop; this only covers an early test failure.
    @launcher&.stop if @launcher && !@launcher.stopping?
    Sidekiq::Processor::WORK_STATE.clear
  end

  def test_quiet_stops_new_fetches_but_does_not_claim_job_completion
    events = []
    first_heartbeats = 0
    @config.on(:quiet) { events << :quiet }
    @config.on(:shutdown) { events << :shutdown }
    @config.on(:heartbeat) { first_heartbeats += 1 }
    @config[:timeout] = 2

    boot
    assert_equal 1, first_heartbeats, "the first heartbeat must fire exactly once"
    @launcher.heartbeat
    assert_equal 1, first_heartbeats, "subsequent heartbeats must not fire the first heartbeat event"

    @launcher.quiet
    @launcher.heartbeat

    assert_equal "true", @redis.hget(@launcher.identity, "quiet")
    assert_equal "1", @redis.hget(@launcher.identity, "busy")
    assert_equal 1, Sidekiq::Processor::WORK_STATE.size
    assert_equal [:quiet], events, "quiet must not be reported as a shutdown"
    # The audit log records HSET key field value ...; the busy field must be
    # present in one of those writes.
    assert @redis.commands("hset").any? { |c|
      pairs = c[:args].drop(1).each_slice(2).select { |pair| pair.size == 2 }.to_h
      pairs["busy"] == "1"
    }, "the recorded HSET must show the busy state"
    assert @launcher.poller.instance_variable_get(:@done), "quiet must stop the scheduler"

    # The single processor is busy in the blocked job. Any newly enqueued work
    # must stay on the queue until the job exits; quiet alone proves nothing
    # about completion.
    second_jid = enqueue_job
    fetch_count = @redis.commands("brpop").size
    refute waits_for?(0.2) { @redis.commands("brpop").size > fetch_count },
      "quiet must stop processors from fetching new work"

    # These commands must all belong to the single blocked job's execution.
    assert_equal ["queue:default"], @redis.commands("brpop").map { |c| c[:args].first }.uniq
    assert_equal second_jid, JSON.parse(@redis.list("queue:default").last)["jid"]

    BlockingJob.release << true
    wait_for("job to finish") { BlockingJob.finished.size == 1 }
    @launcher.stop

    assert_equal [:quiet, :shutdown], events
    assert_equal [], @redis.smembers("processes")
    assert_nil @redis.hget(@launcher.identity, "info")
    refute @redis.send(:exists?, "#{@launcher.identity}:work")
    assert_equal 1, BlockingJob.finished.size, "the job returned before shutdown completed"
  end

  def test_a_heartbeat_prepared_before_shutdown_does_not_resurrect_the_process
    boot
    registrations = @redis.commands("sadd").count { |c| c[:result].to_i > 0 && c[:args].first == "processes" }

    # Let a heartbeat read the work state and reach the point where it will
    # write the process hash, but hold that write. This is the "prepared
    # before shutdown, delivered after" heartbeat.
    @redis.gate { |entry| entry[:command] == "hset" && entry[:args].first == @launcher.identity }
    late_heartbeat = Thread.new { @launcher.heartbeat }
    @externals << late_heartbeat
    unless @redis.gate_entered.pop(timeout: 5)
      flunk "late heartbeat never reached Redis"
    end
    BlockingJob.release << true
    wait_for("job to finish") { BlockingJob.finished.size == 1 }
    @launcher.stop

    @redis.release_gate
    late_heartbeat.join

    refute @redis.send(:exists?, @launcher.identity), "a late heartbeat must not recreate the process hash"
    assert_equal 0, @redis.sismember("processes", @launcher.identity),
      "a heartbeat prepared before shutdown must not re-register the process"
    assert_nil Sidekiq::ProcessSet[@launcher.identity]

    # The audit log shows the late HSET reached Redis but its EXEC produced no
    # writes: the recorded result is nil, and the in-memory state stayed gone.
    late_hset = @redis.commands("hset").last
    assert_nil late_hset[:result], "a discarded EXEC must record a nil result"
    assert_equal registrations,
      @redis.commands("sadd").count { |c| c[:result].to_i > 0 && c[:args].first == "processes" },
      "the late heartbeat must not add a registration"
  end

  def test_a_heartbeat_delivered_after_shutdown_even_before_watch_does_not_register
    boot

    # Hold the heartbeat at its pre-flight process-key read. It has already
    # passed the in-memory "stopped" check, so shutdown can complete before
    # its WATCH is even issued. The heartbeat must still not register itself.
    @redis.gate { |entry| entry[:command] == "exists" && entry[:args] == [@launcher.identity] }
    late_heartbeat = Thread.new { @launcher.heartbeat }
    @externals << late_heartbeat
    unless @redis.gate_entered.pop(timeout: 5)
      flunk "late heartbeat never reached its pre-flight read"
    end
    BlockingJob.release << true
    wait_for("job to finish") { BlockingJob.finished.size == 1 }
    @launcher.stop

    @redis.release_gate
    late_heartbeat.join

    refute @redis.send(:exists?, @launcher.identity), "a heartbeat delivered after shutdown must not recreate the process hash"
    assert_equal 0, @redis.sismember("processes", @launcher.identity)
    assert_nil Sidekiq::ProcessSet[@launcher.identity]
  end

  def test_job_exit_is_the_evidence_for_completion_not_the_process_flag
    boot

    @launcher.quiet
    @launcher.heartbeat
    assert_equal "true", @redis.hget(@launcher.identity, "quiet")
    assert_equal "1", @redis.hget(@launcher.identity, "busy")
    assert_equal 1, Sidekiq::Processor::WORK_STATE.size,
      "quiet says the process is stopping; it does not say the job finished"

    # The work record still exists while the job is blocked. A regression
    # which equates "process is quiet/stopped" with "job finished" would
    # remove it before the job thread returns.
    assert @redis.exists?("#{@launcher.identity}:work")
    BlockingJob.release << true
    wait_for("job to finish") { BlockingJob.finished.size == 1 }
    wait_for("work state cleared") { Sidekiq::Processor::WORK_STATE.size == 0 }
    assert_equal 0, Sidekiq::Processor::WORK_STATE.size

    # clear_heartbeat runs at shutdown and removes the work record only now.
    @launcher.stop
    refute @redis.exists?("#{@launcher.identity}:work")
    assert_nil @redis.hget(@launcher.identity, "info")
  end

  private

  # Start the launcher and one blocked job, then take a heartbeat so `busy`
  # is visible before the test performs shutdown steps.
  def boot
    @launcher = TestLauncher.new(@config, embedded: true)
    @launcher.run(async_beat: false)
    enqueue_job
    @launcher.managers.each(&:start)
    wait_for("job to start") { BlockingJob.started.size == 1 }
    wait_for("job to be recorded") { Sidekiq::Processor::WORK_STATE.size == 1 }
    @launcher.heartbeat
    wait_for("busy state") { @redis.hget(@launcher.identity, "busy") == "1" }
    @launcher
  end

  def enqueue_job
    jid = SecureRandom.hex(12)
    Sidekiq::Client.new(config: @config).push("class" => BlockingJob.name, "args" => [], "queue" => "default", "jid" => jid)
    jid
  end

  def wait_for(what)
    deadline = Process.clock_gettime(Process::CLOCK_MONOTONIC) + 5
    until yield
      flunk "timed out waiting for #{what}" if Process.clock_gettime(Process::CLOCK_MONOTONIC) > deadline
      sleep 0.01
    end
  end

  def waits_for?(seconds)
    deadline = Process.clock_gettime(Process::CLOCK_MONOTONIC) + seconds
    while Process.clock_gettime(Process::CLOCK_MONOTONIC) < deadline
      return true if yield
      sleep 0.01
    end
    false
  end
end
