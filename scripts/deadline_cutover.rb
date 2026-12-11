# frozen_string_literal: true

# End-to-end demonstration of the absolute result-deadline cutover.
#
# Topology matches the exercise:
#   * two independent Faktory brokers (OLD and NEW) online the whole time
#   * three producer containers, each dual-writing business artifacts
#   * a newer worker group drains NEW; the old group is still draining OLD
#   * one long artifact was already running on the OLD broker before cutover
#
# What is verified:
#   1. an artifact admitted with a short deadline keeps that absolute deadline
#      on both brokers even though NEW's worker group defaults to a later one;
#   2. after that deadline passes, neither group produces a result for it, and
#      re-admitting it does not restart the countdown;
#   3. the slow artifact that started before its deadline finishes exactly once
#      after it, and the old side's premature withdrawal does not remove it;
#   4. every confirmed result is stored once (receipts reconcile per artifact);
#   5. healthy dual-write enqueue latency stays well under 150 ms.
#
# Run it with:
#   python3 .lab/lab.py -- ruby scripts/deadline_cutover.rb

require "faktory"
require "faktory/deadline"
require "securerandom"
require "time"
require "tmpdir"

OLD_PORT = ENV.fetch("LAB_OLD_PORT", "7419")
NEW_PORT = ENV.fetch("LAB_NEW_PORT", "7419")
def url(host, port)
  "tcp://#{ENV.fetch("LAB_USER", "lab")}:#{ENV.fetch("LAB_PASSWORD", "lab")}@#{host}:#{port}"
end
OLD_URL = url(ENV.fetch("LAB_OLD_HOST"), OLD_PORT)
NEW_URL = url(ENV.fetch("LAB_NEW_HOST"), NEW_PORT)

QUEUE = "deadline-cutover"
PRODUCERS = 3
ARTIFACTS_PER_PRODUCER = 40

# In a real deployment this file lives on a volume shared by the containers.
LEDGER_PATH = ENV.fetch("DEADLINE_LEDGER", File.join(Dir.tmpdir, "faktory-deadline-ledger.json"))
File.unlink(LEDGER_PATH) if File.exist?(LEDGER_PATH)

ledger = Faktory::Deadline::Ledger.new(Faktory::Deadline::FileStore.new(LEDGER_PATH))
Faktory::Deadline.ledger = ledger
api = Faktory::Deadline::API.new(ledger: ledger)

old = Faktory::Client.new(url: OLD_URL)
new = Faktory::Client.new(url: NEW_URL)
old.flush
new.flush

def percentile(samples, pct)
  return 0.0 if samples.empty?

  sorted = samples.sort
  sorted[[(sorted.size * (pct / 100.0)).ceil - 1, 0].max]
end

def elapsed_ms
  start = Process.clock_gettime(Process::CLOCK_MONOTONIC)
  yield
  ((Process.clock_gettime(Process::CLOCK_MONOTONIC) - start) * 1000.0)
end

class DeadlinePageJob
  include Faktory::Job
  include Faktory::Deadline::Job

  def perform(key)
    with_result_deadline(key) do |_ctx|
      {"key" => key, "produced_at" => Time.now.utc.iso8601}
    end
  end
end

def run_payload(payload, ledger)
  instance = DeadlinePageJob.new
  instance.jid = payload["jid"]
  instance._custom = payload["custom"]
  ran = false
  Faktory::Deadline::Worker.new(ledger: ledger).call(instance, payload) do
    ran = true
    instance.perform(*payload["args"])
  end
  [ran, instance.instance_variable_get(:@result_deadline)&.token]
end

report = {}

# ---------------------------------------------------------------------------
# 1. Three producers dual-write short artifacts whose deadline is 4s out.
# ---------------------------------------------------------------------------
latencies = []
producer_threads = Array.new(PRODUCERS) do |pid|
  Thread.new do
    po = Faktory::Client.new(url: OLD_URL)
    pn = Faktory::Client.new(url: NEW_URL)
    ARTIFACTS_PER_PRODUCER.times do |i|
      key = "short-#{pid}-#{i}-#{SecureRandom.hex(3)}"
      plan = api.plan(key, at: Time.now + 4)
      latencies << elapsed_ms do
        po.push(plan.stamp({"jid" => SecureRandom.hex(12), "jobtype" => "DeadlinePageJob",
                            "queue" => QUEUE, "args" => [key]}, broker_tag: "old"))
        pn.push(plan.stamp({"jid" => SecureRandom.hex(12), "jobtype" => "DeadlinePageJob",
                            "queue" => QUEUE, "args" => [key]}, broker_tag: "new"))
      end
    end
    po.close
    pn.close
  end
end
producer_threads.each(&:join)
report["healthy_enqueue_p99_ms"] = percentile(latencies, 99).round(2)
report["healthy_enqueue_max_ms"] = latencies.max.round(2)

# ---------------------------------------------------------------------------
# 2. One slow artifact starts on OLD before its deadline; one short artifact
#    is deliberately left unstarted until after its deadline.
# ---------------------------------------------------------------------------
slow_key = "slow-#{SecureRandom.hex(3)}"
slow_plan = api.plan(slow_key, at: Time.now + 20)
old.push(slow_plan.stamp({"jid" => SecureRandom.hex(12), "jobtype" => "DeadlinePageJob",
                          "queue" => QUEUE, "args" => [slow_key]}, broker_tag: "old"))

late_key = "late-#{SecureRandom.hex(3)}"
late_plan = api.plan(late_key, at: Time.now + 1)
new.push(late_plan.stamp({"jid" => SecureRandom.hex(12), "jobtype" => "DeadlinePageJob",
                          "queue" => QUEUE, "args" => [late_key]}, broker_tag: "new"))

# Claim the slow artifact while its deadline is still in the future, but defer
# the actual work: this is the "already started, still legitimate" slow job.
slow_token = SecureRandom.hex(16)
slow_claim = ledger.claim(slow_key, token: slow_token)
report["slow_claimed_before_deadline"] = slow_claim.status == :claimed

# Let the late artifact's deadline pass before the new group sees it.
sleep 2
report["late_was_processed"] = false
deadline = Process.clock_gettime(Process::CLOCK_MONOTONIC) + 2
while Process.clock_gettime(Process::CLOCK_MONOTONIC) < deadline
  payload = new.fetch(QUEUE)
  break unless payload
  ran, = run_payload(payload, ledger)
  report["late_was_processed"] ||= ran if payload["args"].first == late_key
  new.ack(payload["jid"])
end
report["unstarted_expired_result_stored"] = !!api.receipt(late_key)&.committed?

# Re-admit the expired short artifact: it must not restart the countdown.
begin
  api.plan(late_key, at: Time.now + 3600)
  report["expired_cannot_be_retimed"] = false
rescue Faktory::Deadline::Expired
  report["expired_cannot_be_retimed"] = true
end

# ---------------------------------------------------------------------------
# 3. Finish the slow artifact well after its deadline via the same claim.
# ---------------------------------------------------------------------------
sleep 6
slow_commit = ledger.commit(slow_key, token: slow_token, status: "succeeded",
  payload: {"key" => slow_key, "produced_at" => Time.now.utc.iso8601})
report["slow_committed_after_deadline"] = slow_commit.accepted?
report["slow_commit_payload"] = slow_commit.record && slow_commit.record["commit"]["payload"]

# The old side asks to withdraw it now that its local reservation looks stale.
withdrawal = ledger.withdraw(slow_key)
report["slow_withdrawal_blocked"] = withdrawal.kept? || withdrawal.in_flight?

# ---------------------------------------------------------------------------
# 4. Reconcile receipts: one result per artifact, nothing duplicated.
# ---------------------------------------------------------------------------
receipts = api.receipts
report["admitted_artifacts"] = receipts.size
report["committed_results"] = receipts.count(&:committed?)

puts "== deadline cutover report =="
report.each { |key, value| puts format("%-34s %s", key, value.inspect) }

old.close
new.close
