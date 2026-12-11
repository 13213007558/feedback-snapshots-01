require "test_helper"

class SolidQueue::ClaimedExecutionTest < ActiveSupport::TestCase
  setup do
    @process = SolidQueue::Process.register(kind: "Worker", pid: 42, name: "worker-123", metadata: { queue: "background" })
  end

  test "perform job successfully" do
    claimed_execution = prepare_and_claim_job AddToBufferJob.perform_later(42)
    job = claimed_execution.job
    assert_not job.finished?

    assert_difference -> { SolidQueue::ClaimedExecution.count }, -1 do
      claimed_execution.perform
    end

    assert job.reload.finished?
  end

  test "raises FinalizationError when finishing fails while the claim remains" do
    claimed_execution = prepare_and_claim_job AddToBufferJob.perform_later(42)

    SolidQueue::ClaimedExecution.any_instance.stubs(:finished).raises(ActiveRecord::StatementInvalid.new("transient DB glitch"))

    error = assert_raises SolidQueue::ClaimedExecution::FinalizationError do
      claimed_execution.perform
    end

    assert_match(/transient DB glitch/, error.message)
    assert_equal ActiveRecord::StatementInvalid, error.cause.class
    assert SolidQueue::ClaimedExecution.exists?(claimed_execution.id)
    assert_not claimed_execution.job.reload.finished?
  end

  test "raises FinalizationError when failing the job fails while the claim remains" do
    claimed_execution = prepare_and_claim_job RaisingJob.perform_later(RuntimeError, "A")

    SolidQueue::ClaimedExecution.any_instance.stubs(:failed_with).raises(ActiveRecord::StatementInvalid.new("transient DB glitch"))

    error = assert_raises SolidQueue::ClaimedExecution::FinalizationError do
      claimed_execution.perform
    end

    assert_match(/transient DB glitch/, error.message)
    assert SolidQueue::ClaimedExecution.exists?(claimed_execution.id)
    assert_not claimed_execution.job.reload.failed?
  end

  test "stale performer cannot release a concurrency lock after its claim is pruned" do
    job_result = JobResult.create!(queue_name: "default", status: "")
    first_active_job = NonOverlappingUpdateResultJob.perform_later(job_result, name: "A")
    NonOverlappingUpdateResultJob.perform_later(job_result, name: "B")
    NonOverlappingUpdateResultJob.perform_later(job_result, name: "C")

    first_job = SolidQueue::Job.find_by!(active_job_id: first_active_job.job_id)
    claimed_execution = claim_job(first_job)
    @process.prune

    assert first_job.reload.failed?
    assert_equal 1, SolidQueue::ReadyExecution.count
    assert_equal 1, SolidQueue::BlockedExecution.count

    claimed_execution.perform

    assert_not first_job.reload.finished?
    assert first_job.failed?
    assert_equal 1, SolidQueue::ReadyExecution.count
    assert_equal 1, SolidQueue::BlockedExecution.count
    assert_equal 0, SolidQueue::Semaphore.find_by!(key: first_job.concurrency_key).value
  end

  test "perform job that fails" do
    claimed_execution = prepare_and_claim_job RaisingJob.perform_later(RuntimeError, "A")
    job = claimed_execution.job

    assert_difference -> { SolidQueue::ClaimedExecution.count } => -1, -> { SolidQueue::FailedExecution.count } => 1 do
      assert_raises RuntimeError do
        claimed_execution.perform
      end
    end

    assert_not job.reload.finished?
    assert job.failed?
    assert_equal "RuntimeError", job.failed_execution.exception_class
    assert_equal "This is a RuntimeError exception", job.failed_execution.message
    assert_match /\/app\/jobs\/raising_job\.rb:\d+:in [`'](RaisingJob#)?perform'/, job.failed_execution.backtrace.first

    assert_equal @process, claimed_execution.process
  end

  test "job failures are reported via Rails error subscriber" do
    subscriber = ErrorBuffer.new

    assert_raises RuntimeError do
      with_error_subscriber(subscriber) do
        claimed_execution = prepare_and_claim_job RaisingJob.perform_later(RuntimeError, "B")

        claimed_execution.perform
      end
    end

    assert_equal 1, subscriber.errors.count
    assert_equal "This is a RuntimeError exception", subscriber.messages.first
  end

  test "release" do
    claimed_execution = prepare_and_claim_job AddToBufferJob.perform_later(42)
    job = claimed_execution.job

    assert_difference -> { SolidQueue::ClaimedExecution.count } => -1, -> { SolidQueue::ReadyExecution.count } => 1 do
      claimed_execution.release
    end

    assert job.reload.ready?
  end

  test "fail with error" do
    claimed_execution = prepare_and_claim_job AddToBufferJob.perform_later(42)
    job = claimed_execution.job

    assert_difference -> { SolidQueue::ClaimedExecution.count } => -1, -> { SolidQueue::FailedExecution.count } => 1 do
      claimed_execution.failed_with(RuntimeError.new)
    end

    assert job.reload.failed?
  end

  test "fail with error when a failed execution already exists updates the existing one" do
    claimed_execution = prepare_and_claim_job AddToBufferJob.perform_later(42)
    job = claimed_execution.job

    # Simulate corrupted state: a failed execution already exists for this job
    SolidQueue::FailedExecution.create!(job_id: job.id, exception: RuntimeError.new("old error"))

    assert_no_difference -> { SolidQueue::FailedExecution.count } do
      assert_difference -> { SolidQueue::ClaimedExecution.count }, -1 do
        claimed_execution.failed_with(RuntimeError.new("new error"))
      end
    end

    assert_equal "new error", job.failed_execution.message
  end

  test "perform job with missing class fails gracefully" do
    job = create_job_with_missing_class
    claimed_execution = claim_job(job)

    assert_difference -> { SolidQueue::ClaimedExecution.count } => -1, -> { SolidQueue::FailedExecution.count } => 1 do
      assert_raises SolidQueue::Job::ClassMissingError do
        claimed_execution.perform
      end
    end

    assert job.reload.failed?
  end

  test "perform concurrency-controlled job with missing class fails gracefully" do
    job = create_job_with_missing_class(concurrency_key: "test_key")
    claimed_execution = claim_job(job)

    assert_difference -> { SolidQueue::ClaimedExecution.count } => -1, -> { SolidQueue::FailedExecution.count } => 1 do
      assert_raises SolidQueue::Job::ClassMissingError do
        claimed_execution.perform
      end
    end

    assert job.reload.failed?
  end

  test "dispatch job with missing class and concurrency key skips concurrency controls" do
    job = create_job_with_missing_class(concurrency_key: "test_key")

    assert_nil job.job_class

    job.prepare_for_execution

    assert job.reload.ready?
    assert_equal 0, SolidQueue::BlockedExecution.where(job_id: job.id).count
    assert_equal 0, SolidQueue::Semaphore.where(key: "test_key").count
  end

  test "provider_job_id is available within job execution" do
    job = ProviderJobIdJob.perform_later
    claimed_execution = prepare_and_claim_job job
    claimed_execution.perform

    assert_equal "provider_job_id: #{job.provider_job_id}", JobBuffer.last_value
  end

  test "discard claimed executions in bulk raises UndiscardableError" do
    assert_raises SolidQueue::Execution::UndiscardableError do
      SolidQueue::ClaimedExecution.discard_all_in_batches
    end

    assert_raises SolidQueue::Execution::UndiscardableError do
      SolidQueue::ClaimedExecution.discard_all_from_jobs([])
    end
  end

  test "a claim records the process incarnation that took it" do
    claimed_execution = prepare_and_claim_job AddToBufferJob.perform_later(42)

    assert_equal @process.id, claimed_execution.process_id
    assert_equal @process.token, claimed_execution.process_token
    assert claimed_execution.process_token.present?
  end

  test "a process only fails the claims of its own incarnation" do
    # Another incarnation of the same process id, as a copied process row would be
    other_token_execution = prepare_and_claim_job AddToBufferJob.perform_later(42)
    other_token_execution.update_column(:process_token, "another-incarnation")

    own_execution = prepare_and_claim_job AddToBufferJob.perform_later(43)
    @process.fail_all_claimed_executions_with(RuntimeError.new)

    assert own_execution.job.reload.failed?
    assert other_token_execution.job.reload.failed_execution.nil?
  end

  test "a claim is orphaned when its process id belongs to another incarnation" do
    claimed_execution = prepare_and_claim_job AddToBufferJob.perform_later(42)
    assert_not_includes SolidQueue::ClaimedExecution.orphaned, claimed_execution

    claimed_execution.update_column(:process_token, "another-incarnation")

    assert_includes SolidQueue::ClaimedExecution.orphaned, claimed_execution
  end

  test "orphan recovery fails a lost process's job but only clears a foreign claim" do
    lost_process = SolidQueue::Process.register(kind: "Worker", pid: 43, name: "worker-404")
    lost_execution = prepare_and_claim_job AddToBufferJob.perform_later(42), process: lost_process
    lost_process.delete

    # A claim copied over from another incarnation whose process id is now a
    # healthy, registered process: its job is not this queue's to fail
    foreign_execution = prepare_and_claim_job AddToBufferJob.perform_later(43)
    foreign_execution.update_column(:process_token, "another-incarnation")

    SolidQueue::ClaimedExecution.recover_orphaned

    assert lost_execution.job.reload.failed?
    assert_not foreign_execution.job.reload.failed?
    assert_empty SolidQueue::ClaimedExecution.where(id: [ lost_execution.id, foreign_execution.id ])
  end

  test "a stale executor doesn't run a job a newer claim already took" do
    job = SolidQueue::Job.find_by(active_job_id: AddToBufferJob.perform_later(42).job_id)
    job.prepare_for_execution

    SolidQueue::ReadyExecution.claim(job.queue_name, 1, @process.id)
    stale_execution = SolidQueue::ClaimedExecution.find_by!(job_id: job.id)
    stale_execution.delete

    # Another incarnation of the worker takes the same job, then the stale
    # copy tries to run it
    SolidQueue::ReadyExecution.claim(job.queue_name, 1, @process.id)
    stale_execution.perform

    assert_empty JobBuffer.values
    assert_not job.reload.finished?
  end

  test "releasing the claim of a finished job doesn't queue it again" do
    claimed_execution = prepare_and_claim_job AddToBufferJob.perform_later(42)
    claimed_execution.job.finished!

    assert_no_difference -> { SolidQueue::ReadyExecution.count } do
      claimed_execution.release
    end

    assert claimed_execution.job.reload.finished?
    assert_not SolidQueue::ClaimedExecution.exists?(claimed_execution.id)
  end

  test "failing the claim of a finished job doesn't record a failure" do
    claimed_execution = prepare_and_claim_job AddToBufferJob.perform_later(42)
    claimed_execution.job.finished!

    assert_no_difference -> { SolidQueue::FailedExecution.count } do
      claimed_execution.failed_with(RuntimeError.new("too late"))
    end

    assert_not claimed_execution.job.reload.failed?
    assert_not SolidQueue::ClaimedExecution.exists?(claimed_execution.id)
  end

  private
    def prepare_and_claim_job(active_job, process: @process)
      job = SolidQueue::Job.find_by(active_job_id: active_job.job_id)
      job.prepare_for_execution
      claim_job(job, process: process)
    end

    def create_job_with_missing_class(concurrency_key: nil)
      SolidQueue::Job.create!(
        queue_name: "background",
        class_name: "RemovedJobClass",
        active_job_id: SecureRandom.uuid,
        arguments: { "job_class" => "RemovedJobClass", "arguments" => [] },
        concurrency_key: concurrency_key,
        scheduled_at: Time.current
      )
    end

    def claim_job(job, process: @process)
      assert_difference -> { SolidQueue::ClaimedExecution.count } => +1 do
        SolidQueue::ReadyExecution.claim(job.queue_name, 1, process.id)
      end

      SolidQueue::ClaimedExecution.last
    end

    def with_error_subscriber(subscriber)
      Rails.error.subscribe(subscriber)
      yield
    ensure
      Rails.error.unsubscribe(subscriber) if Rails.error.respond_to?(:unsubscribe)
    end
end
