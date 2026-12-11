# frozen_string_literal: true

# A retried job that was released (for example by a graceful shutdown) is
# dispatched again with the same intent. The interrupt must not lose the final
# result, and a completed intent must still not be retried again.
require_relative "lib/boot"
require "minitest/autorun"

class InterruptedRetryTest < Minitest::Test
  def setup
    Verify::DB.connect!("old")
    Verify::DB.load_schema!
    Verify::DB.wipe!
    @worker = Verify::Runner.register_worker!("interrupted")
  end

  def test_release_then_redispatch_still_records_one_final_result
    Verify::Fixture.failed_job!(
      active_job_id: "A", failed_execution_id: 1, exception: RuntimeError.new("boom")
    )
    SolidQueue::FailedExecution.retry_by_reference("A")

    # Simulate a graceful shutdown after dispatch: the claim is released back
    # to ready without the job having run.
    process = SolidQueue::Process.register(kind: "Worker", pid: Process.pid, name: "release-#{SecureRandom.hex(4)}")
    claimed = SolidQueue::ReadyExecution.claim("business", 1, process.id)
    claimed.each(&:release)

    # The retry page is submitted again for the same failure intent.
    again = SolidQueue::FailedExecution.retry_by_reference("A")
    assert_nil again, "an already-accepted intent must not dispatch twice"

    # But the released job is already ready from the release, so executing it
    # closes the disposition normally.
    Verify::Runner.drain!(@worker)
    summary = SolidQueue::FailureDisposition.summary_for("A")
    assert_equal 1, summary[:accepted]
    assert_equal 0, summary[:unfinished]
    assert_equal [ "succeeded" ], summary[:intents].map { |i| i[:status] }
  end
end
