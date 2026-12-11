# frozen_string_literal: true

require "test_helper"

class FailureDispositionTest < ActiveSupport::TestCase
  self.use_transactional_tests = false

  test "the same retry intent is accepted once and finishes once" do
    active_job = AddToBufferJob.perform_later("retried")
    job = SolidQueue::Job.find_by!(active_job_id: active_job.job_id)
    job.failed_with(ExpectedTestError.new("boom"))

    accepted = SolidQueue::FailedExecution.retry_by_reference(active_job.job_id, intent_key: "ticket-1")
    replay = SolidQueue::FailedExecution.retry_by_reference(active_job.job_id, intent_key: "ticket-1")

    assert accepted
    assert_nil replay

    worker = SolidQueue::Worker.new(queues: "background").tap(&:start)
    wait_for_jobs_to_finish_for(3.seconds)
    worker.stop

    summary = SolidQueue::FailureDisposition.summary_for(active_job.job_id)
    assert_equal 1, summary[:accepted]
    assert_equal 0, summary[:unfinished]
    assert_equal 1, summary[:succeeded]
  end

  test "a failing retry closes its intent as failed" do
    active_job = RaisingJob.perform_later(ExpectedTestError, "A")
    worker = SolidQueue::Worker.new(queues: "background").tap(&:start)
    wait_while_with_timeout(3.seconds) { SolidQueue::FailedExecution.count.zero? }
    worker.stop

    SolidQueue::FailedExecution.retry_by_reference(active_job.job_id)
    worker = SolidQueue::Worker.new(queues: "background").tap(&:start)
    wait_while_with_timeout(3.seconds) { SolidQueue::FailedExecution.count.zero? }
    worker.stop

    summary = SolidQueue::FailureDisposition.summary_for(active_job.job_id)
    assert_equal [ "failed" ], summary[:intents].map { |intent| intent[:status] }
    assert_equal 0, summary[:unfinished]
  end

  test "discarding a retried job closes its intent as discarded" do
    active_job = AddToBufferJob.perform_later("discard me")
    job = SolidQueue::Job.find_by!(active_job_id: active_job.job_id)
    job.failed_with(ExpectedTestError.new("boom"))

    SolidQueue::FailedExecution.retry_by_reference(active_job.job_id)
    job.reload.discard

    summary = SolidQueue::FailureDisposition.summary_for(active_job.job_id)
    assert_equal [ "discarded" ], summary[:intents].map { |intent| intent[:status] }
  end

  test "bulk retries deduplicate copies of the same work item" do
    active_job = RaisingJob.perform_later(ExpectedTestError, "A")
    worker = SolidQueue::Worker.new(queues: "background").tap(&:start)
    wait_while_with_timeout(3.seconds) { SolidQueue::FailedExecution.count.zero? }
    worker.stop

    duplicate = SolidQueue::Job.find_by!(active_job_id: active_job.job_id)
    SolidQueue::FailedExecution.retry_all([ duplicate, duplicate ])

    assert_equal 1, SolidQueue::FailureDisposition.where(failure_key: active_job.job_id).count
  end
end
