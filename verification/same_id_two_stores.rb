# frozen_string_literal: true

# Explicit replication check: the very same failed execution (same local id,
# same failure_uid) exists in both stores—one row in each—and the same user
# retry intent is submitted through each store, including twice through one.
# The work must start once, and both stores' ledgers agree on the intent key.
require_relative "lib/boot"

def use(side, fresh: false)
  Verify::DB.connect!(side)
  if fresh
    Verify::DB.load_schema!
    Verify::DB.wipe!
  end
end

# Build the row once to get a stable uid, then write copies with the same id
# and uid in each store.
uid = SecureRandom.uuid
def copy_failure!(uid)
  Verify::Fixture.failed_job!(
    active_job_id: "job-shared", failed_execution_id: 1,
    exception: RuntimeError.new("shared failure"), failure_uid: uid
  )
end

use("old", fresh: true)
old_execution = copy_failure!(uid)
use("new", fresh: true)
new_execution = copy_failure!(uid)
unrelated = Verify::Fixture.failed_job!(
  active_job_id: "job-unrelated", failed_execution_id: 2,
  exception: RuntimeError.new("unrelated")
)

process = Verify::Runner.register_worker!("shared")
# Same intent key derived independently in each store, plus a replay.
first = SolidQueue::FailedExecution.retry_by_reference("job-shared")
replay = SolidQueue::FailedExecution.retry_by_reference("job-shared")
Verify::Runner.drain!(process)

use("old")
old_first = SolidQueue::FailedExecution.retry_by_reference("job-shared")
old_replay = SolidQueue::FailedExecution.retry_by_reference("job-shared")
Verify::Runner.drain!(process)

# Both stores record the same intent key for the same user action, and each
# store's own copy resolves to its own job row (local ids legitimately differ).
old_summary = SolidQueue::FailureDisposition.summary_for("job-shared")
old_attempts = SolidQueue::FailureDispositionAttempt.where(failure_key: "job-shared").pluck(:job_id)
use("new")
new_summary = SolidQueue::FailureDisposition.summary_for("job-shared")
new_attempts = SolidQueue::FailureDispositionAttempt.where(failure_key: "job-shared").pluck(:job_id)

puts "old_intents=#{old_summary[:accepted]} new_intents=#{new_summary[:accepted]} " \
     "old_status=#{old_summary[:intents].map { |i| i[:status] }.inspect} " \
     "new_status=#{new_summary[:intents].map { |i| i[:status] }.inspect}"

# A duplicate page submit in the new store is deduplicated locally, and the
# old store still keeps its own copy of the intent. Both sides derive the same
# intent key from the same failed attempt, and each records its own local
# attempt row without sharing local ids.
old_keys = old_summary[:intents].map { |i| i[:intent_key] }
new_keys = new_summary[:intents].map { |i| i[:intent_key] }
same_key = old_keys == new_keys && old_keys.size == 1
all_terminal = (old_summary[:intents] + new_summary[:intents]).all? { |i| i[:status] == "succeeded" }
# One execution per store that held a copy; the new store's replay did not run
# a second time.
use("new")
artifacts_new = Verify::Runner.artifact_count("job-shared")
use("old")
artifacts_old = Verify::Runner.artifact_count("job-shared")
puts "artifacts old=#{artifacts_old} new=#{artifacts_new}"
puts "attempts old=#{old_attempts.inspect} new=#{new_attempts.inspect}"
ok = same_key && all_terminal && artifacts_old == 1 && artifacts_new == 1
puts(ok ? "SAME_INTENT_KEY_ACROSS_STORES" : "INTENT_KEYS_DISAGREE")
