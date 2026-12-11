# frozen_string_literal: true

# Acceptance across both independent PostgreSQL stores:
#   - the archived old failure is retried by reference in the new store
#   - independent local id collisions don't redirect the retry
#   - the same retry intent replayed during a reload starts the work once
#   - every accepted intent ends with one final result
#   - the business summary is traceable from the original work item
require_relative "lib/boot"

RESULTS = {}

def use(side)
  Verify::DB.connect!(side)
  Verify::DB.load_schema!
  Verify::DB.wipe!
end

# ---- Old store: archived failures -----------------------------------------
use("old")
old_archived = Verify::Fixture.failed_job!(
  active_job_id: "case-ORIGINAL", failed_execution_id: 1,
  exception: RuntimeError.new("archived failure")
)
old_reference = old_archived.failure_key
old_uid = old_archived.failure_uid
old_local_id = old_archived.id

# An unrelated old item too, so the old store has its own local ids.
Verify::Fixture.failed_job!(active_job_id: "case-OLD-OTHER", failed_execution_id: 2, exception: RuntimeError.new("old other"))

# ---- New store: the cutover copied the archived failure in, and the store
# ---- independently generated its own failure that landed on the same local id.
use("new")
new_other = Verify::Fixture.failed_job!(
  active_job_id: "case-NEW-OTHER", failed_execution_id: 1,
  exception: RuntimeError.new("new other")
)
archived_copy = Verify::Fixture.failed_job!(
  active_job_id: "case-ORIGINAL", failed_execution_id: 2,
  exception: RuntimeError.new("archived failure")
)
# The retry page still shows the archived old local id 1. Resolving it locally
# would start case-NEW-OTHER; resolving by reference must hit the copy.
wrong = SolidQueue::FailedExecution.find_by(id: old_local_id)
RESULTS[:local_id_collision] = {
  local_id: old_local_id,
  would_resolve_to: wrong&.failure_key,
  archived_reference: old_reference,
  copy_at: archived_copy.id
}

process = Verify::Runner.register_worker!("new-acceptance")
dispatched = SolidQueue::FailedExecution.retry_by_reference(old_reference, intent_key: "intent-archive-1")

# Replay the same intent twice more (reload / duplicate page submit).
replay_1 = SolidQueue::FailedExecution.retry_by_reference(old_reference, intent_key: "intent-archive-1")
replay_2 = SolidQueue::FailedExecution.retry_by_reference(old_reference, intent_key: "intent-archive-1")
RESULTS[:replay] = { first: !dispatched.nil?, replays: [ !replay_1.nil?, !replay_2.nil? ] }

Verify::Runner.drain!(process)
RESULTS[:artifacts_after_first] = {
  original: Verify::Runner.artifact_count("case-ORIGINAL"),
  other: Verify::Runner.artifact_count("case-NEW-OTHER")
}

# A genuinely new failure for the original item gets a new intent.
SolidQueue::Job.where(active_job_id: "case-ORIGINAL").delete_all
Verify::Fixture.failed_job!(
  active_job_id: "case-ORIGINAL", failed_execution_id: 5,
  exception: RuntimeError.new("failed again")
)
second = SolidQueue::FailedExecution.retry_by_reference(old_reference, intent_key: "intent-archive-2")
Verify::Runner.drain!(process)
RESULTS[:second_intent] = {
  accepted: !second.nil?,
  artifacts: Verify::Runner.artifact_count("case-ORIGINAL")
}

summary = SolidQueue::FailureDisposition.summary_for(old_reference)
RESULTS[:summary] = summary

# Console visibility: replaying the very first intent now is a no-op.
duplicate = SolidQueue::FailedExecution.retry_by_reference(old_reference, intent_key: "intent-archive-1")
RESULTS[:duplicate_after_finish] = duplicate.nil?

# ---- Assertions -----------------------------------------------------------
checks = {
  "local id collision is real" => RESULTS[:local_id_collision][:would_resolve_to] == "case-NEW-OTHER",
  "retry by reference dispatched the original" => RESULTS[:replay][:first],
  "replayed intents did not dispatch again" => RESULTS[:replay][:replays] == [ false, false ],
  "original ran exactly once, other ran zero times" => RESULTS[:artifacts_after_first] == { original: 1, other: 0 },
  "a new failure can be retried again" => RESULTS[:second_intent][:accepted] && RESULTS[:second_intent][:artifacts] == 2,
  "summary counts match accepted intents" => summary[:accepted] == 2 && summary[:unfinished] == 0 && summary[:succeeded] == 2,
  "summary is traceable by original work item" => summary[:intents].all? { |intent| intent[:failure_key] == old_reference },
  "duplicate of a finished intent is a no-op" => RESULTS[:duplicate_after_finish]
}

Verify::Runner.emit("VERIFY_DUAL_ACCEPTANCE", RESULTS)
checks.each do |name, ok|
  puts "#{ok ? 'PASS' : 'FAIL'} #{name}"
end
exit(checks.values.all? ? 0 : 2)
