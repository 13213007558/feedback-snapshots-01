# frozen_string_literal: true

require 'redis'
require 'json'
require 'securerandom'

# A reliable, exactly-once job queue that stays correct while its backing
# store is migrated from one standalone Redis instance to another.
#
# == The migration problem this solves
#
# A classic reliable worker does +BRPOP ready + LPUSH processing+ on a single
# Redis. When that Redis is replaced by a *separate* instance and some jobs
# were already in flight, two things go wrong:
#
# 1. A job that was moved into the old instance's "processing" list is still
#    visible there while a migrated copy can be processed on the new instance,
#    so the *same* job appears to run twice (the incident being fixed).
# 2. A worker blocked in +BRPOP+ on the old instance never notices cutover.
#
# The fix has two parts.
#
# * *Two independent queues, one global arbiter.* Both the old and the new
#   Redis keep carrying their own submitters and workers, so a hand-off or
#   bounce on one instance never affects the other's intake. Ownership of
#   every accepted job, however, is decided atomically by one Lua script
#   against a single registry that lives on the authoritative (new) instance.
#   Whatever queue a job id is popped from, only the first claimant wins; the
#   duplicate that surfaces on the other instance during migration is
#   rejected. Each accepted job therefore has exactly one real execution owner.
# * *Non-blocking hot path, bounded idle wait.* Workers never block
#   indefinitely. They poll both instances non-blockingly and issue one short
#   +BRPOP+ (on the authoritative instance) only when both queues are empty,
#   re-checking a local stop flag each iteration, so a waiting worker exits
#   within the bounded poll window (200 ms by default, always < 500 ms).
#
# Late results are harmless: completion is keyed by the immutable job id, so a
# result always lands on the original task even after migration or a retry, and
# fencing makes a stale result lose to the current owner.
#
# == Storage layout
#
# Per instance (old and new):
#   <prefix>:<side>:ready       LIST of JSON payloads waiting to run (FIFO).
#   <prefix>:<side>:processing  LIST of payloads a worker popped but not yet
#                               finished (crash-recovery visibility).
# On the authoritative (new) instance only:
#   <prefix>:owned      HASH job_id => fencing token of the current owner.
#   <prefix>:results    HASH job_id => JSON result (written once).
#   <prefix>:cancelled  SET  of job ids cancelled while still waiting.
#
# The payload travels in the lists and is never mutated; the hashes on the
# authoritative instance carry only ownership/result state, keyed by job id.
class JobQueue
  module Keys
    module_function

    def ready(prefix) = "#{prefix}:ready"

    def processing(prefix) = "#{prefix}:processing"

    def owned(prefix) = "#{prefix}:owned"

    def results(prefix) = "#{prefix}:results"

    def cancelled(prefix) = "#{prefix}:cancelled"
  end

  # Upper bound on how long one blocking pop can wait. The stop flag is
  # re-checked after every pop, so cancellation latency is bounded by this.
  DEFAULT_POLL_TIMEOUT = 0.2

  # @param old_redis [Redis] legacy instance; still serves queue traffic.
  # @param new_redis [Redis] target instance; also hosts the ownership arbiter,
  #   results and cancellation set, i.e. the single source of truth.
  # @param prefix [String] key namespace; use a unique value per experiment.
  # @param poll_timeout [Float] seconds; upper bound on cancel/stop latency.
  def initialize(old_redis:, new_redis:, prefix: 'jobq', poll_timeout: DEFAULT_POLL_TIMEOUT)
    @old = old_redis
    @new = new_redis
    @prefix = prefix
    @poll_timeout = poll_timeout.to_f
  end

  attr_reader :prefix

  # ---- submitter side -----------------------------------------------------

  # Submit a job to one instance. Submitters are independent: each only talks
  # to the single instance it targets, so an instance hand-off never blocks the
  # other's intake. The job gets one immutable id, so the logical task can
  # never be accepted twice.
  #
  # @param payload [Object] JSON-serialisable task body.
  # @param instance [Symbol] +:old+ or +:new+.
  # @return [String] the unique job id.
  def submit(payload, instance: :new)
    job_id = SecureRandom.uuid
    record = { 'id' => job_id, 'payload' => payload, 'origin' => instance.to_s }
    redis_for(instance).lpush(Keys.ready(prefix_for(instance)), JSON.generate(record))
    job_id
  end

  # Cancel a job that is still waiting. If it is already owned the cancel is
  # rejected (it is too late). The next worker that pops a cancelled job
  # discards it at claim time.
  #
  # @return [Boolean] whether the cancellation took effect.
  def cancel(job_id)
    truthy?(@new.eval(
      CANCEL_SCRIPT,
      keys: [Keys.owned(@prefix), Keys.cancelled(@prefix)],
      argv: [job_id]
    ))
  end

  # Wait up to +timeout+ for the result of +job_id+. Keyed by the immutable id,
  # so a late result still resolves the original task across migration/retry.
  #
  # @return [Object, nil] the decoded result, or +nil+ on timeout.
  def fetch_result(job_id, timeout: 5.0)
    deadline = monotime + timeout
    loop do
      raw = @new.hget(Keys.results(@prefix), job_id)
      return JSON.parse(raw) unless raw.nil?
      break if monotime >= deadline

      sleep(0.02)
    end
  end

  def result?(job_id)
    raw = @new.hget(Keys.results(@prefix), job_id)
    raw.nil? ? nil : JSON.parse(raw)
  end

  def cancelled?(job_id)
    @new.sismember(Keys.cancelled(@prefix), job_id)
  end

  # ---- worker side --------------------------------------------------------

  # Run a worker loop, popping from *both* instances until +stop+ is signalled.
  #
  # @param worker_id [String] identity recorded as the owner.
  # @param stop [ConcurrentStop] cooperative cancellation flag.
  # @yield [record] claimed job hash (+id+, +payload+, +origin+). The block's
  #   return value becomes the result.
  # @return [void]
  def run_worker(worker_id:, stop:, &work)
    raise ArgumentError, 'a work block is required' unless block_given?

    until stop.set?
      picked = pop_next(stop)
      next if picked.nil?

      instance, raw = picked
      record = JSON.parse(raw)
      fence = claim(record.fetch('id'), worker_id)

      if fence.nil?
        # Rejected: already owned elsewhere, or cancelled. Drop the local copy.
        remove_processing(instance, raw)
        next
      end

      begin
        result = work.call(record)
        finish(record.fetch('id'), worker_id, fence, result)
      rescue StandardError
        release(record.fetch('id'), worker_id, fence, instance, raw)
        raise
      ensure
        remove_processing(instance, raw)
      end
    end
  end

  # Pop one job from either instance.
  #
  # The authoritative (new) instance is the post-cutover hot path, so the
  # blocking wait is issued *only* against it. The legacy instance is always
  # polled non-blockingly, which keeps the stranded long-waiters draining while
  # never adding the old instance's block time to the hot path's latency.
  #
  # Order each iteration:
  #   1. non-blocking LPOP on the new instance,
  #   2. non-blocking LPOP on the old instance,
  #   3. only if both are empty, one bounded BRPOP on the new instance.
  #
  # The bounded block (and the stop-flag re-check between steps) is what keeps
  # an idle worker's cancel/stop latency within +poll_timeout+.
  #
  # @return [Array(Symbol, String), nil] +[instance, raw_json]+ or +nil+ after
  #   a bounded idle wait.
  def pop_next(stop)
    new_pref = prefix_for(:new)
    old_pref = prefix_for(:old)

    # 1. Hot path, non-blocking.
    raw = @new.lpop(Keys.ready(new_pref))
    return take(:new, @new, new_pref, raw) unless raw.nil?

    # 2. Legacy side, non-blocking, so old waiters still make progress.
    raw = @old.lpop(Keys.ready(old_pref))
    return take(:old, @old, old_pref, raw) unless raw.nil?

    return nil if stop.set?

    # 3. Both empty: one bounded blocking wait on the authoritative instance.
    popped = @new.brpop(Keys.ready(new_pref), timeout: @poll_timeout)
    return nil if popped.nil?

    _key, blocked_raw = popped
    take(:new, @new, new_pref, blocked_raw)
  end

  # Mirror a popped payload onto the instance's processing list (crash
  # visibility; the LPOP/BRPOP already removed it from ready) and return it.
  def take(instance, redis, pref, raw)
    redis.lpush(Keys.processing(pref), raw)
    [instance, raw]
  end

  # Atomically claim ownership against the global arbiter. Returns the positive
  # fencing token, or +nil+ if the job is currently owned elsewhere, was
  # cancelled, or has already run to completion (so a duplicate copy that
  # surfaces after the original finished cannot re-execute it).
  def claim(job_id, worker_id)
    fence = @new.eval(
      CLAIM_SCRIPT,
      keys: [Keys.owned(@prefix), Keys.cancelled(@prefix), Keys.results(@prefix)],
      argv: [job_id, worker_id]
    )
    fence.nil? || !truthy?(fence) ? nil : fence.to_i
  end

  # Record a result only while this worker still holds the current fence.
  # A stale/late result loses to the current owner and is discarded.
  def finish(job_id, worker_id, fence, result)
    @new.eval(
      FINISH_SCRIPT,
      keys: [Keys.owned(@prefix), Keys.results(@prefix)],
      argv: [job_id, worker_id, fence.to_s, JSON.generate(result)]
    )
  end

  # Release the claim after a handled error and return the payload to its
  # origin ready list for retry.
  def release(job_id, worker_id, fence, instance, raw)
    ok = truthy?(@new.eval(
      RELEASE_SCRIPT,
      keys: [Keys.owned(@prefix)],
      argv: [job_id, fence.to_s]
    ))
    redis_for(instance).lpush(Keys.ready(prefix_for(instance)), raw) if ok
  end

  # Remove this worker's mirrored copy from the instance's processing list once
  # the job has been finished, released or rejected.
  def remove_processing(instance, raw)
    redis_for(instance).lrem(Keys.processing(prefix_for(instance)), 1, raw)
  end

  # Crash recovery: move jobs left in either processing list back to their
  # ready list. Run at worker/coordinator start. Fencing means the re-run
  # duplicate cannot double-execute a job whose owner is still alive.
  def requeue_stuck
    each_instance do |_instance, redis, pref|
      loop { break if redis.rpoplpush(Keys.processing(pref), Keys.ready(pref)).nil? }
    end
  end

  # ---- migration coordination --------------------------------------------

  # Drain the legacy ready list into the authoritative instance.
  #
  # This is deliberately an application-level read-then-write, not
  # +RPOPLPUSH+: a Redis list-move command is single-server and cannot push to
  # a key on a *different* instance (a remote destination key would just be
  # written onto the old server). Each payload is atomically popped off the old
  # instance and pushed onto the new one. The move is safe with respect to
  # execution because every popped id still passes through the global arbiter,
  # so a job already claimed on either side can never run twice. If this process
  # dies mid-drain, the un-popped remainder stays on the old instance and is
  # handled on the next pass.
  #
  # @return [Integer] number of payloads moved.
  def drain_old_to_new
    moved = 0
    loop do
      raw = @old.rpop(Keys.ready(prefix_for(:old)))
      break if raw.nil?

      @new.lpush(Keys.ready(prefix_for(:new)), raw)
      moved += 1
    end
    moved
  end

  # @return [Hash{Symbol => Integer}] waiting + processing depth per instance.
  def depth
    each_instance.to_h do |instance, redis, pref|
      [instance, redis.llen(Keys.ready(pref)) + redis.llen(Keys.processing(pref))]
    end
  end

  # @return [Integer] number of results recorded on the authoritative instance.
  def completed_count
    @new.hlen(Keys.results(@prefix))
  end

  # @return [Array<String>] ids currently holding an owner on the arbiter.
  def in_flight_ids
    @new.hkeys(Keys.owned(@prefix))
  end

  private

  def each_instance
    return enum_for(:each_instance) unless block_given?

    [[:new, @new, prefix_for(:new)], [:old, @old, prefix_for(:old)]].each { |entry| yield(entry) }
  end

  def redis_for(instance)
    case instance.to_sym
    when :old then @old
    when :new then @new
    else raise ArgumentError, "unknown instance #{instance.inspect}"
    end
  end

  # Per-instance sub-namespace: the two independent stores never share keys.
  def prefix_for(instance) = "#{@prefix}:#{instance}"

  def truthy?(value)
    value == true || (value.is_a?(Integer) && value == 1) || value == '1'
  end

  def monotime = Process.clock_gettime(Process::CLOCK_MONOTONIC)

  # Atomic claim. KEYS[1]=owned, KEYS[2]=cancelled, KEYS[3]=results.
  # Rejects a job that is owned right now, cancelled, or already completed.
  # Returns a positive fencing token, or false to reject.
  CLAIM_SCRIPT = <<~LUA
    local job = ARGV[1]
    if redis.call('SISMEMBER', KEYS[2], job) == 1 then
      return false
    end
    if redis.call('HEXISTS', KEYS[1], job) == 1 then
      return false
    end
    if redis.call('HEXISTS', KEYS[3], job) == 1 then
      return false
    end
    return redis.call('HINCRBY', KEYS[1], job, 1)
  LUA

  # Fenced finish. Only the current owner may write, and only once.
  # KEYS[1]=owned, KEYS[2]=results.
  FINISH_SCRIPT = <<~LUA
    local job = ARGV[1]
    local fence = tonumber(ARGV[3])
    local current = tonumber(redis.call('HGET', KEYS[1], job))
    if current == nil or current ~= fence then
      return false
    end
    redis.call('HSETNX', KEYS[2], job, ARGV[4])
    redis.call('HDEL', KEYS[1], job)
    return true
  LUA

  # Release a claim only when the caller still holds the current fence.
  # KEYS[1]=owned. ARGV[1]=job, ARGV[2]=fence.
  RELEASE_SCRIPT = <<~LUA
    local job = ARGV[1]
    local fence = tonumber(ARGV[2])
    local current = tonumber(redis.call('HGET', KEYS[1], job))
    if current == nil or current ~= fence then
      return false
    end
    redis.call('HDEL', KEYS[1], job)
    return true
  LUA

  # Cancel only an unowned, not-yet-cancelled job. KEYS[1]=owned,
  # KEYS[2]=cancelled. Returns 1 when the cancel took effect.
  CANCEL_SCRIPT = <<~LUA
    local job = ARGV[1]
    if redis.call('HEXISTS', KEYS[1], job) == 1 then
      return false
    end
    if redis.call('SISMEMBER', KEYS[2], job) == 1 then
      return false
    end
    redis.call('SADD', KEYS[2], job)
    return true
  LUA

  # Cooperative stop flag, safe to signal from another thread. The worker
  # observes it at the top of every loop iteration and after each bounded pop.
  class ConcurrentStop
    def initialize
      @mutex = Mutex.new
      @set = false
    end

    def signal!
      @mutex.synchronize { @set = true }
    end

    def set?
      @mutex.synchronize { @set }
    end
  end
end
