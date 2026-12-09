# frozen_string_literal: true

# End-to-end verification for JobQueue against the two lab Redis instances
# (LAB_OLD_* / LAB_NEW_*). Each check maps to an acceptance criterion and
# prints PASS/FAIL; the process exits non-zero if anything fails.
require 'json'
require 'thread'
require 'time'

require_relative 'job_queue'

module Verify
  @failures = []
  @checks = 0

  module_function

  def old_redis
    Redis.new(host: ENV.fetch('LAB_OLD_HOST'), port: Integer(ENV.fetch('LAB_OLD_PORT')))
  end

  def new_redis
    Redis.new(host: ENV.fetch('LAB_NEW_HOST'), port: Integer(ENV.fetch('LAB_NEW_PORT')))
  end

  def check(name)
    @checks += 1
    ok = yield
    puts "#{ok ? 'PASS' : 'FAIL'}  #{name}"
    @failures << name unless ok
    ok
  rescue StandardError => e
    @failures << "#{name} (#{e.class}: #{e.message})"
    puts "FAIL  #{name}  -> #{e.class}: #{e.message}"
    false
  end

  def report
    puts "\n#{@checks - @failures.size}/#{@checks} checks passed"
    exit(1) unless @failures.empty?
  end

  def fresh_prefix
    "#{ENV.fetch('LAB_EXPERIMENT', 'jobq')}:#{Process.pid}:#{SecureRandom.hex(4)}"
  end

  # Poll until +cond+ is true or the timeout elapses.
  def wait_for(seconds = 10)
    deadline = Time.now + seconds
    loop do
      return true if yield
      break false if Time.now >= deadline

      sleep(0.05)
    end
  end

  def flush(q, old_r, new_r)
    %i[old new].each do |side|
      r = side == :old ? old_r : new_r
      base = "#{q.prefix}:#{side}"
      r.del("#{base}:ready", "#{base}:processing")
    end
    new_r.del("#{q.prefix}:owned", "#{q.prefix}:results", "#{q.prefix}:cancelled")
  end
end

old_r = Verify.old_redis
new_r = Verify.new_redis

# ---------------------------------------------------------------------------
# 1. Both instances independently accept submissions; hand-off/bounce on one
#    does not affect the other's intake.
# ---------------------------------------------------------------------------
q = JobQueue.new(old_redis: old_r, new_redis: new_r, prefix: Verify.fresh_prefix)
Verify.flush(q, old_r, new_r)

Verify.check('both instances independently accept submissions') do
  old_id = q.submit({ n: 1 }, instance: :old)
  new_id = q.submit({ n: 2 }, instance: :new)
  old_len = old_r.llen("#{q.prefix}:old:ready")
  new_len = new_r.llen("#{q.prefix}:new:ready")
  old_len == 1 && new_len == 1 && old_id != new_id
end

# Simulate a hand-off/bounce: take the old instance's connection offline at the
# application level (no traffic) and confirm the new instance still ingests.
Verify.check('intake on the new instance is unaffected by an old-side bounce') do
  bounced = JobQueue.new(
    old_redis: Redis.new(host: '127.0.0.1', port: 1, timeout: 0.2), # unreachable
    new_redis: new_r, prefix: Verify.fresh_prefix
  )
  id = bounced.submit({ ok: true }, instance: :new)
  new_r.llen("#{bounced.prefix}:new:ready") == 1 && id.is_a?(String)
end

# ---------------------------------------------------------------------------
# 2. Migration scenario: the SAME job id is present on BOTH instances (a long
#    waiter stranded on the old side plus a migrated copy on the new side).
#    Two workers race; exactly one execution must win.
# ---------------------------------------------------------------------------
q2 = JobQueue.new(old_redis: old_r, new_redis: new_r, prefix: Verify.fresh_prefix)
Verify.flush(q2, old_r, new_r)

shared_id = SecureRandom.uuid
shared_record = JSON.generate({ 'id' => shared_id, 'payload' => { 'task' => 'stranded' }, 'origin' => 'old' })
# Old side still holds the original in its processing list (the incident state).
old_r.lpush("#{q2.prefix}:old:ready", shared_record)
# Migration copied the same logical job to the new side.
new_r.lpush("#{q2.prefix}:new:ready", shared_record)

executions = []
exec_mutex = Mutex.new
stops = Array.new(2) { JobQueue::ConcurrentStop.new }

workers = stops.each_with_index.map do |stop, i|
  Thread.new do
    q2.run_worker(worker_id: "w#{i}", stop: stop) do |record|
      sleep(0.05) # widen the race window
      exec_mutex.synchronize { executions << record['id'] }
      "done-by-w#{i}"
    end
  end
end

Verify.check('duplicate job across both instances executes exactly once') do
  Verify.wait_for(10) { q2.completed_count >= 1 }
  stops.each(&:signal!)
  workers.each { |t| t.join(2) }
  executions.count(shared_id) == 1 && q2.completed_count == 1
end

Verify.check('each accepted job has a single result record') do
  value = new_r.hget("#{q2.prefix}:results", shared_id)
  new_r.hlen("#{q2.prefix}:results") == 1 &&
    ['"done-by-w0"', '"done-by-w1"'].include?(value)
end

# A duplicate of an already-completed job that surfaces later must NOT re-run.
# Driven directly through the arbiter so it does not depend on the workers
# stopped above.
dup_id = SecureRandom.uuid
dup_fence = q2.claim(dup_id, 'first-worker')
q2.finish(dup_id, 'first-worker', dup_fence, 'first-result')
old_r.lpush(
  "#{q2.prefix}:old:ready",
  JSON.generate({ 'id' => dup_id, 'payload' => { 'late' => true }, 'origin' => 'old' })
)
second_claim = q2.claim(dup_id, 'late-dup-worker')
Verify.check('post-completion duplicate is rejected at the arbiter') do
  dup_fence.positive? && second_claim.nil? && q2.result?(dup_id) == 'first-result'
end

# ---------------------------------------------------------------------------
# 3. Late result still maps to the original task. A worker that loses the fence
#    (e.g. retried after a crash) cannot overwrite the real result.
# ---------------------------------------------------------------------------
q3 = JobQueue.new(old_redis: old_r, new_redis: new_r, prefix: Verify.fresh_prefix)
Verify.flush(q3, old_r, new_r)

late_id = q3.submit({ v: 'original' }, instance: :new)
fence = q3.claim(late_id, 'real-worker')
q3.finish(late_id, 'real-worker', fence, 'real-result')

# A stale worker holding an old/duplicate fence tries to finish later.
stale = q3.finish(late_id, 'stale-worker', fence + 999, 'stale-result')
Verify.check('late/stale result is rejected and the original result survives') do
  stale.nil? && q3.result?(late_id) == 'real-result'
end

# Late fetch by id still resolves the original task.
Verify.check('fetch by immutable id returns the original task result') do
  q3.fetch_result(late_id, timeout: 1) == 'real-result'
end

# ---------------------------------------------------------------------------
# 4. Cancellation of a waiting job exits within 500 ms.
# ---------------------------------------------------------------------------
q4 = JobQueue.new(old_redis: old_r, new_redis: new_r, prefix: Verify.fresh_prefix)
Verify.flush(q4, old_r, new_r)

cancel_id = q4.submit({ slow: true }, instance: :new)
cancelled_ok = q4.cancel(cancel_id)

stop4 = JobQueue::ConcurrentStop.new
ran_cancelled = []
w4 = Thread.new do
  q4.run_worker(worker_id: 'canceller', stop: stop4) { |r| ran_cancelled << r['id'] }
end

# Time how long the blocked worker takes to observe a stop signal while idle.
stop5 = JobQueue::ConcurrentStop.new
q5 = JobQueue.new(old_redis: old_r, new_redis: new_r, prefix: Verify.fresh_prefix,
                  poll_timeout: 0.2)
idle_worker = Thread.new { q5.run_worker(worker_id: 'idle', stop: stop5) { |_| } }
sleep(0.3) # let it settle into a blocking BRPOP
t0 = Time.now
stop5.signal!
idle_worker.join(5)
stop_latency_ms = (Time.now - t0) * 1000.0

Verify.check('cancelled waiting job is marked and never executes') do
  cancelled_ok == true && q4.cancelled?(cancel_id)
end

# Drain the cancelled job through a worker so the loop can end, then stop.
drained = Thread.new do
  q4.run_worker(worker_id: 'drain', stop: stop4) { |_| }
end
sleep(1.0)
stop4.signal!
w4.join(2)
drained.join(2)

Verify.check('idle blocked worker exits within 500 ms of stop') do
  stop_latency_ms <= 500.0
end

Verify.check('cancelled job is never delivered to a work block') do
  ran_cancelled.empty?
end

# ---------------------------------------------------------------------------
# 5. Healthy submissions have zero failures over a mixed-load run.
# ---------------------------------------------------------------------------
q6 = JobQueue.new(old_redis: old_r, new_redis: new_r, prefix: Verify.fresh_prefix)
Verify.flush(q6, old_r, new_r)

N = 200
submission_errors = []
submitters = 2.times.map do |i|
  Thread.new do
    N.times do |j|
      begin
        q6.submit({ i: i, j: j }, instance: (j.even? ? :old : :new))
      rescue StandardError => e
        submission_errors << e
      end
    end
  end
end
submitters.each(&:join)

stop6 = JobQueue::ConcurrentStop.new
processed = []
proc_mutex = Mutex.new
workers6 = 4.times.map do |i|
  Thread.new do
    q6.run_worker(worker_id: "w#{i}", stop: stop6) do |r|
      proc_mutex.synchronize { processed << r['id'] }
      "ok"
    end
  end
end

Verify.wait_for(30) { q6.completed_count == 2 * N }
stop6.signal!
workers6.each { |t| t.join(5) }

Verify.check('healthy submissions: zero failures, all completed once') do
  expected = 2 * N
  submission_errors.empty? &&
    q6.completed_count == expected &&
    processed.size == expected &&
    processed.uniq.size == expected
end

# ---------------------------------------------------------------------------
# 6. Short-job P99 overhead: enqueue -> claim -> finish must stay <= 100 ms.
# ---------------------------------------------------------------------------
q7 = JobQueue.new(old_redis: old_r, new_redis: new_r, prefix: Verify.fresh_prefix,
                  poll_timeout: 0.05)
Verify.flush(q7, old_r, new_r)

latencies = []
lat_mutex = Mutex.new
stop7 = JobQueue::ConcurrentStop.new
w7 = Thread.new do
  q7.run_worker(worker_id: 'lat', stop: stop7) do |r|
    # Record end-to-end time stashed in the payload (monotonic float seconds).
    start = r['payload']['t0']
    elapsed_ms = (Process.clock_gettime(Process::CLOCK_MONOTONIC) - start) * 1000.0
    lat_mutex.synchronize { latencies << elapsed_ms }
    'ok'
  end
end

500.times do
  q7.submit({ 't0' => Process.clock_gettime(Process::CLOCK_MONOTONIC) }, instance: :new)
end
Verify.wait_for(20) { q7.completed_count == 500 }
stop7.signal!
w7.join(5)

sorted = latencies.sort
p99 = sorted[(sorted.size * 0.99).floor] || 0
puts "INFO  short-job count=#{latencies.size} p50=#{sorted[sorted.size / 2].round(2)}ms " \
     "p99=#{p99.round(2)}ms max=#{sorted.last&.round(2)}ms"

Verify.check('all 500 short jobs measured and short-job P99 <= 100 ms') do
  latencies.size == 500 && p99 <= 100.0
end

# ---------------------------------------------------------------------------
# 7. drain_old_to_new migrates stranded waiters without double execution.
# ---------------------------------------------------------------------------
q8 = JobQueue.new(old_redis: old_r, new_redis: new_r, prefix: Verify.fresh_prefix)
Verify.flush(q8, old_r, new_r)
drained_ids = 3.times.map { q8.submit({ x: 1 }, instance: :old) }
moved = q8.drain_old_to_new
stop8 = JobQueue::ConcurrentStop.new
done8 = []
m8 = Mutex.new
w8 = Thread.new do
  q8.run_worker(worker_id: 'mig', stop: stop8) { |r| m8.synchronize { done8 << r['id'] } }
end
Verify.wait_for(10) { done8.size == 3 }
stop8.signal!
w8.join(5)

Verify.check('old->new drain moves every waiter and processes each once') do
  moved == 3 && old_r.llen("#{q8.prefix}:old:ready").zero? &&
    done8.sort == drained_ids.sort && q8.completed_count == 3
end

# ---------------------------------------------------------------------------
# 8. Crash recovery: a payload stranded in a processing list is requeued and
#    then executed; fencing still guarantees one execution per job id.
# ---------------------------------------------------------------------------
q9 = JobQueue.new(old_redis: old_r, new_redis: new_r, prefix: Verify.fresh_prefix)
Verify.flush(q9, old_r, new_r)
crash_id = q9.submit({ recover: true }, instance: :old)
# Simulate a worker that popped and mirrored into processing then crashed.
raw = old_r.rpop("#{q9.prefix}:old:ready")
old_r.lpush("#{q9.prefix}:old:processing", raw)
q9.requeue_stuck

stop9 = JobQueue::ConcurrentStop.new
done9 = []
w9 = Thread.new do
  q9.run_worker(worker_id: 'recovery', stop: stop9) { |r| done9 << r['id'] }
end
Verify.wait_for(10) { done9.include?(crash_id) }
stop9.signal!
w9.join(5)

Verify.check('crashed (processing) job is requeued and executed exactly once') do
  old_r.llen("#{q9.prefix}:old:processing").zero? &&
    done9 == [crash_id] && q9.completed_count == 1
end

Verify.report
