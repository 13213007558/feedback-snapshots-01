# frozen_string_literal: true

# Full cutover shape: two independent queue databases each hold a copy of the
# same failed work item, and both are configured with one shared disposition
# ledger. The same retry intent submitted through either store is claimed once,
# so the work starts exactly once and its one final result closes the intent.
require_relative "lib/boot"

def use(side, fresh: false)
  Verify::DB.connect!(side)
  if fresh
    Verify::DB.load_schema!
    Verify::DB.wipe!
  end
end

uid = SecureRandom.uuid

def copy_failure!(uid)
  Verify::Fixture.failed_job!(
    active_job_id: "job-shared", failed_execution_id: 1,
    exception: RuntimeError.new("shared failure"), failure_uid: uid
  )
end

# Ledger lives in the old store; both queue databases point their dispositions
# there, like a shared coordination database reachable from both.
use("old", fresh: true)
copy_failure!(uid)
use("new", fresh: true)
copy_failure!(uid)

SolidQueue.failure_disposition_connects_to = { database: { writing: :failure_ledger } }
SolidQueue::FailureDisposition.establish_connection(Verify::DB.config("old"))
SolidQueue::FailureDispositionAttempt.establish_connection(Verify::DB.config("old"))

process = Verify::Runner.register_worker!("shared-ledger")

# New store sees the page first.
use("new")
new_first = SolidQueue::FailedExecution.retry_by_reference("job-shared")

# The same user action reaches the old store while the new one is still
# reloading. It must not start the work again.
use("old")
old_first = SolidQueue::FailedExecution.retry_by_reference("job-shared")

use("new")
Verify::Runner.drain!(process)
use("old")
Verify::Runner.drain!(process)

new_artifacts = nil
old_artifacts = nil
use("new")
new_artifacts = Verify::Runner.artifact_count("job-shared")
use("old")
old_artifacts = Verify::Runner.artifact_count("job-shared")
ledger = SolidQueue::FailureDisposition.summary_for("job-shared")

use("old")
ledger_rows = SolidQueue::FailureDisposition.order(:id).map { |d| [ d.id, d.failure_key, d.intent_key, d.job_id, d.status, d.finished_at ] }
puts "ledger_rows=#{ledger_rows.inspect}"
puts "new_first=#{!new_first.nil?} old_first=#{!old_first.nil?} " \
     "artifacts new=#{new_artifacts} old=#{old_artifacts} " \
     "ledger_accepted=#{ledger[:accepted]} unfinished=#{ledger[:unfinished]} " \
     "statuses=#{ledger[:intents].map { |i| i[:status] }.inspect}"

ok = !new_first.nil? && old_first.nil? &&
     (new_artifacts + old_artifacts) == 1 &&
     ledger[:accepted] == 1 && ledger[:unfinished] == 0 &&
     ledger[:intents].map { |i| i[:status] } == [ "succeeded" ]
puts(ok ? "SHARED_LEDGER_OK" : "SHARED_LEDGER_FAILED")
exit(ok ? 0 : 2)
