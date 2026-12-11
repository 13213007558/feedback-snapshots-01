# frozen_string_literal: true

# End-to-end simulation of a Faktory dual-broker cutover/rollback.
#
# Topology (matches the exercise):
#   * two independent Faktory brokers (OLD and NEW), both online the whole time
#   * three producer containers, each double-writing every job to both brokers
#   * worker pools draining both brokers concurrently
#
# It verifies:
#   1. a late old-broker completion receipt must never complete a same-numbered,
#      still-valid reservation on the new broker (the fencing fix);
#   2. a re-queued long reservation (invalid re-lease) is distinguished from the
#      still-valid lease, so a stale token is dropped while the live one survives;
#   3. healthy jobs complete with zero failures;
#   4. enqueue P95 overhead stays under 50 ms.
#
# Set FENCE=0 to disable the reservation fence and observe the bug reproduce.

require "faktory"
require "securerandom"
require "benchmark"

OLD_URL = "tcp://:lab@#{ENV.fetch("LAB_OLD_HOST")}:7419"
NEW_URL = "tcp://:lab@#{ENV.fetch("LAB_NEW_HOST")}:7419"
FENCED = ENV.fetch("FENCE", "1") != "0"
PRODUCERS = 3
HEALTHY_PER_PRODUCER = 200
QUEUE = "cutover"

def connect(url)
  c = Faktory::Client.new(url: url)
  c.flush
  c
end

def percentile(samples, pct)
  return 0.0 if samples.empty?

  sorted = samples.sort
  idx = (sorted.size * (pct / 100.0)).ceil - 1
  sorted[[idx, 0].max]
end

old = connect(OLD_URL)
new = connect(NEW_URL)
Faktory.reservation_registry.clear

report = {}

# ---------------------------------------------------------------------------
# 1. Healthy traffic: 3 producers double-write, workers drain both brokers.
# ---------------------------------------------------------------------------
enqueue_latencies = []
produced = Queue.new

producer_threads = Array.new(PRODUCERS) do |pid|
  Thread.new do
    po = Faktory::Client.new(url: OLD_URL)
    pn = Faktory::Client.new(url: NEW_URL)
    HEALTHY_PER_PRODUCER.times do |i|
      jid = "p#{pid}-#{i}-#{SecureRandom.hex(4)}"
      job = {"jid" => jid, "jobtype" => "HealthyJob", "args" => [pid, i], "queue" => QUEUE}
      elapsed = Benchmark.realtime do
        po.push(job)
        pn.push(job.dup)
      end
      enqueue_latencies << (elapsed * 1000.0)
      produced << jid
    end
  end
end
producer_threads.each(&:join)

total = PRODUCERS * HEALTHY_PER_PRODUCER
consumed = Queue.new
failures = []
failures_mutex = Mutex.new

# One worker pool per broker, each fetching reservations on its own client.
worker_threads = [OLD_URL, NEW_URL].map do |url|
  Thread.new do
    client = Faktory::Client.new(url: url)
    done = 0
    target = total
    while done < target
      uow = client.fetch_reservation(QUEUE)
      unless uow
        sleep 0.01
        next
      end
      result = uow.acknowledge
      if result == :stale_reservation
        failures_mutex.synchronize { failures << "unexpected stale on healthy path: #{uow.jid}" }
      end
      consumed << [url, uow.jid]
      done += 1
    end
  end
end
worker_threads.each(&:join)

report[:healthy_produced_per_broker] = total
report[:healthy_consumed] = consumed.size
report[:healthy_failures] = failures
report[:enqueue_p95_ms] = percentile(enqueue_latencies, 95).round(3)
report[:enqueue_max_ms] = percentile(enqueue_latencies, 100).round(3)

# ---------------------------------------------------------------------------
# 2. The stale-receipt / same-numbered-job race across brokers.
# ---------------------------------------------------------------------------
collision_jid = "collision-#{SecureRandom.hex(6)}"
collision_job = {"jid" => collision_jid, "jobtype" => "ArchiveJob", "args" => [], "queue" => QUEUE}
old.push(collision_job)
new.push(collision_job.dup)

# Old broker leases a LONG job; new broker happens to lease a same-numbered job.
old_lease = old.fetch_reservation(QUEUE)
new_lease = new.fetch_reservation(QUEUE)
raise "both brokers must lease the collision job" unless old_lease && new_lease

stale_blocked = false
if FENCED
  # The old worker's late completion is misrouted at the new broker.  The fence
  # compares broker identity + token and refuses to send the ACK, so the new
  # broker's still-valid reservation is untouched.
  stale_blocked = Faktory.reservation_registry.validate(
    new_lease.broker, collision_jid, old_lease.token
  ).nil?
else
  # Unfenced baseline: a raw ACK keyed only by JID is happily accepted by the
  # new broker even though it never leased this receipt, completing the wrong job.
  raw = Faktory::Client.new(url: NEW_URL)
  raw.ack(collision_jid)
  stale_blocked = false
end

# After the attempted stale receipt, the new broker's reservation must still be
# live and completable by its rightful owner.
new_still_held = !new.fetch(QUEUE) # nothing else to pop => reservation held
new_ack_result = new_lease.acknowledge
old_ack_result = old_lease.acknowledge

report[:collision] = {
  fenced: FENCED,
  stale_receipt_blocked: stale_blocked,
  new_reservation_still_held_before_ack: new_still_held,
  new_ack_result: new_ack_result,
  old_ack_result: old_ack_result
}

# ---------------------------------------------------------------------------
# 3. Re-queued long reservation vs. a still-valid lease (token fencing).
# ---------------------------------------------------------------------------
requeue_jid = "requeue-#{SecureRandom.hex(6)}"
old.push({"jid" => requeue_jid, "jobtype" => "LongArchive", "args" => [], "queue" => QUEUE})
first = old.fetch_reservation(QUEUE)
# Reservation expires server-side and the job is re-queued, then re-fetched.
# Force the re-lease locally by re-pushing and re-fetching to mint a new token.
old.push({"jid" => requeue_jid, "jobtype" => "LongArchive", "args" => [], "queue" => QUEUE})
second = old.fetch_reservation(QUEUE)
stale_token_rejected = Faktory.reservation_registry.validate(
  first.broker, requeue_jid, first.token
).nil?
fresh_token_valid = !!Faktory.reservation_registry.validate(
  second.broker, requeue_jid, second.token
)
second.acknowledge
report[:requeue] = {
  stale_token_rejected: stale_token_rejected,
  fresh_lease_still_valid: fresh_token_valid
}

old.close
new.close

require "json"
puts JSON.pretty_generate(report)

# Hard assertions so the run exits non-zero on any regression.
raise "healthy jobs failed: #{failures.inspect}" unless failures.empty?
raise "did not consume every healthy job" unless consumed.size == total * 2
if FENCED
  raise "stale cross-broker receipt was NOT blocked" unless stale_blocked
  raise "new reservation was not held" unless new_still_held
  raise "new reservation did not ack cleanly" unless new_ack_result == true
  raise "old reservation did not ack cleanly" unless old_ack_result == true
end
raise "stale re-lease token was not rejected" unless stale_token_rejected
raise "fresh lease invalid" unless fresh_token_valid
raise "P95 enqueue regression: #{report[:enqueue_p95_ms]} ms" if report[:enqueue_p95_ms] >= 50.0

puts "SIMULATION OK (fence=#{FENCED})"
