# frozen_string_literal: true

# The incident across both physical databases. Each store is prepared in turn
# (they're independent sequences, so both produce failed execution id 1):
#   old DB: id 1 -> business-REF (the archived failure the admin retried)
#   new DB: id 1 -> business-OTHER (independently generated)
# The retry page carries the archived failure's local id. Resolving that id in
# the new DB starts the wrong job.
require_relative "lib/boot"

def use(side)
  Verify::DB.connect!(side)
  Verify::DB.load_schema!
  Verify::DB.wipe!
end

use("old")
old_failed = Verify::Fixture.failed_job!(
  active_job_id: "business-REF", failed_execution_id: 1,
  exception: RuntimeError.new("old failure")
)
old_id = old_failed.id
old_key = old_failed.failure_key
old_uid = old_failed.failure_uid

use("new")
other_failed = Verify::Fixture.failed_job!(
  active_job_id: "business-OTHER", failed_execution_id: 1,
  exception: RuntimeError.new("other failure")
)

# What the retry page does with the archived (old) local id in the new store.
colliding = SolidQueue::FailedExecution.find_by(id: old_id)
started = colliding&.retry

process = Verify::Runner.register_worker!("repro")
Verify::Runner.drain!(process)

counts = {
  old_failed_id: old_id, old_key: old_key, old_uid: old_uid,
  new_failed_id: other_failed.id, new_key: other_failed.failure_key,
  resolved_key: colliding&.failure_key,
  started_key: started && SolidQueue::Job.find_by(id: started.job_id)&.failure_key,
  artifacts: {
    "business-REF" => Verify::Runner.artifact_count("business-REF"),
    "business-OTHER" => Verify::Runner.artifact_count("business-OTHER")
  }
}
Verify::Runner.emit("VERIFY_DUAL_BASELINE", counts)
puts "VERIFY_DUAL_WRONG_JOB_STARTED" if counts[:started_key] == "business-OTHER"

# Now resolve the same archived retry by its durable reference instead.
use("new")
Verify::Fixture.failed_job!(
  active_job_id: "business-OTHER", failed_execution_id: 1,
  exception: RuntimeError.new("other failure")
)
by_reference = SolidQueue::FailedExecution.retry_by_reference(old_key)
after = {
  retried_key: by_reference && SolidQueue::Job.find_by(id: by_reference.job_id)&.failure_key,
  artifacts: {
    "business-REF" => 0,
    "business-OTHER" => Verify::Runner.artifact_count("business-OTHER")
  }
}
puts "VERIFY_REFERENCE_MISSING" unless by_reference.nil?
Verify::Runner.emit("VERIFY_DUAL_REFERENCE", after)
