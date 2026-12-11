# frozen_string_literal: true

# Final-state coverage: every accepted retry intent gets exactly one terminal
# status across success, failure, manual discard, and bulk discard, and the
# summary is traceable by the original work item.
require_relative "lib/boot"
require "minitest/autorun"

class FinalStateTest < Minitest::Test
  def setup
    Verify::DB.connect!("old")
    Verify::DB.load_schema!
    Verify::DB.wipe!
    @worker = Verify::Runner.register_worker!("final")
  end

  def failed(reference, id: 1, job_class: Verify::ArtifactJob)
    Verify::Fixture.failed_job!(
      active_job_id: reference, failed_execution_id: id,
      exception: RuntimeError.new("boom #{reference}"), job_class: job_class
    )
  end

  def test_successful_retry_closes_succeeded
    failed("A")
    SolidQueue::FailedExecution.retry_by_reference("A")
    Verify::Runner.drain!(@worker)
    assert_equal [ "succeeded" ], statuses("A")
  end

  def test_failing_retry_closes_failed
    failed("A", job_class: Verify::AlwaysFailJob)
    SolidQueue::FailedExecution.retry_by_reference("A")
    Verify::Runner.drain!(@worker)
    assert_equal [ "failed" ], statuses("A")
    assert_equal 0, SolidQueue::FailureDisposition.summary_for("A")[:unfinished]
  end

  def test_manual_discard_closes_discarded
    failed("A")
    SolidQueue::FailedExecution.retry_by_reference("A")
    SolidQueue::Job.find_by!(active_job_id: "A").discard
    assert_equal [ "discarded" ], statuses("A")
  end

  def test_bulk_discard_closes_discarded
    failed("A")
    SolidQueue::FailedExecution.retry_by_reference("A")
    SolidQueue::ReadyExecution.discard_all_from_jobs(SolidQueue::Job.all)
    assert_equal [ "discarded" ], statuses("A")
  end

  def test_summary_is_keyed_by_business_reference
    failed("A")
    failed("B", id: 2)
    SolidQueue::FailedExecution.retry_by_reference("A")
    summary = SolidQueue::FailureDisposition.summary_for("A")
    assert_equal 1, summary[:accepted]
    assert summary[:intents].all? { |intent| intent[:business_key] == "A" && intent[:failure_key] == "A" }
    assert_nil SolidQueue::FailureDisposition.summary_for("B")[:intents].first
  end

  private
    def statuses(reference)
      SolidQueue::FailureDisposition.for_reference(reference).order(:id).pluck(:status)
    end
end
