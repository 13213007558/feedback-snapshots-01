# frozen_string_literal: true

# Unit-level coverage for failure identity, intent replay, and disposition
# finalization. Runs against the lab's old Postgres.
require_relative "lib/boot"
require "minitest/autorun"

Minitest::Test.i_suck_and_my_tests_are_order_dependent! if ENV["VERIFY_ORDERED"]

class RetryIdentityTest < Minitest::Test
  def setup
    Verify::DB.connect!("old")
    Verify::DB.load_schema!
    Verify::DB.wipe!
    @worker = Verify::Runner.register_worker!("unit")
  end

  def failed(reference, id: nil, job_class: Verify::ArtifactJob)
    Verify::Fixture.failed_job!(
      active_job_id: reference, failed_execution_id: id || next_id,
      exception: RuntimeError.new("boom #{reference}"), job_class: job_class
    )
  end

  def next_id
    (@next_id ||= 1000) + 1
  end

  def test_failure_key_is_the_active_job_id_not_the_local_id
    execution = failed("business-A", id: 7)
    assert_equal "business-A", execution.failure_key
    assert_equal "business-A", execution.job.failure_key
  end

  def test_retry_by_reference_hits_its_own_row_when_local_ids_collide
    ours = failed("business-A", id: 1)
    failed("business-B", id: 2)

    disposition = SolidQueue::FailedExecution.retry_by_reference("business-A")
    assert_equal "business-A", disposition.failure_key

    Verify::Runner.drain!(@worker)
    assert_equal 1, Verify::Runner.artifact_count("business-A")
    assert_equal 0, Verify::Runner.artifact_count("business-B")
  end

  def test_retry_refuses_a_reference_that_belongs_to_another_failure
    execution = failed("business-A", id: 1)
    assert_raises(SolidQueue::FailedExecution::ReferenceMismatch) do
      execution.retry(reference: "business-B")
    end
    assert SolidQueue::FailedExecution.exists?(execution.id)
  end

  def test_replaying_the_same_intent_dispatches_only_once
    failed("business-A", id: 1)

    first = SolidQueue::FailedExecution.retry_by_reference("business-A")
    second = SolidQueue::FailedExecution.retry_by_reference("business-A")

    refute_nil first
    assert_nil second
    assert_equal 1, SolidQueue::FailureDisposition.where(failure_key: "business-A").count

    Verify::Runner.drain!(@worker)
    assert_equal 1, Verify::Runner.artifact_count("business-A")
  end

  def test_a_new_failure_after_a_successful_retry_can_be_retried_again
    failed("business-A", id: 1)
    SolidQueue::FailedExecution.retry_by_reference("business-A")
    Verify::Runner.drain!(@worker)

    job = SolidQueue::Job.find_by!(active_job_id: "business-A")
    job.failed_with(RuntimeError.new("failed again"))
    SolidQueue::FailedExecution.retry_by_reference("business-A")
    Verify::Runner.drain!(@worker)

    assert_equal 2, Verify::Runner.artifact_count("business-A")
    assert_equal 2, SolidQueue::FailureDisposition.where(failure_key: "business-A").count
  end

  def test_every_accepted_intent_reaches_one_final_result
    failed("business-A", id: 1)
    SolidQueue::FailedExecution.retry_by_reference("business-A")
    Verify::Runner.drain!(@worker)

    # The retried work fails for real the next time, creating a new failed
    # execution for the same business item.
    SolidQueue::Job.where(active_job_id: "business-A").delete_all
    failed("business-A", id: 2, job_class: Verify::AlwaysFailJob)
    SolidQueue::FailedExecution.retry_by_reference("business-A")

    # A final failure closes the intent as failed instead of leaving it open.
    Verify::Runner.drain!(@worker)

    outcomes = SolidQueue::FailureDisposition.for_reference("business-A").order(:id).pluck(:status)
    assert_equal %w[succeeded failed], outcomes

    summary = SolidQueue::FailureDisposition.summary_for("business-A")
    assert_equal 2, summary[:accepted]
    assert_equal 0, summary[:unfinished]
    assert_equal 1, summary[:succeeded]
    assert_equal 1, summary[:failed]
  end

  def test_discarding_a_retried_job_closes_the_intent_as_discarded
    failed("business-A", id: 1)
    SolidQueue::FailedExecution.retry_by_reference("business-A")
    SolidQueue::Job.find_by!(active_job_id: "business-A").discard

    summary = SolidQueue::FailureDisposition.summary_for("business-A")
    assert_equal 1, summary[:accepted]
    assert_equal 0, summary[:unfinished]
    assert_equal 1, summary[:discarded]
  end

  def test_bulk_retry_resolves_copies_by_reference
    failed("business-A", id: 1)
    failed("business-B", id: 2)

    copies = SolidQueue::Job.where(active_job_id: %w[business-A business-B]).to_a
    SolidQueue::FailedExecution.retry_all(copies)
    SolidQueue::FailedExecution.retry_all(copies)

    assert_equal 2, SolidQueue::FailureDisposition.where(failure_key: %w[business-A business-B]).count
    Verify::Runner.drain!(@worker)
    assert_equal 1, Verify::Runner.artifact_count("business-A")
    assert_equal 1, Verify::Runner.artifact_count("business-B")
  end

  def test_legacy_rows_without_identity_are_backfilled_when_retried
    execution = failed("business-A", id: 1)
    SolidQueue::FailedExecution.where(id: execution.id).update_all(failure_key: nil, failure_uid: nil)

    reloaded = SolidQueue::FailedExecution.find(execution.id)
    assert_equal "business-A", reloaded.failure_key
    assert reloaded.failure_uid.present?

    SolidQueue::FailedExecution.retry_by_reference("business-A")
    Verify::Runner.drain!(@worker)
    assert_equal 1, Verify::Runner.artifact_count("business-A")
  end
end
