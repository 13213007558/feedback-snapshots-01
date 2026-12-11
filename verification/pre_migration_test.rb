# frozen_string_literal: true

# An installation that hasn't run the new migration must keep working: retries
# go by local id, no ledger is consulted, and nothing crashes on missing
# columns or tables.
require_relative "lib/boot"
require "minitest/autorun"

class PreMigrationTest < Minitest::Test
  def setup
    Verify::DB.connect!("old")
    Verify::DB.load_schema!
    Verify::DB.wipe!
    # Load the pre-change shape: drop the new table and columns.
    ActiveRecord::Base.connection.execute("DROP TABLE IF EXISTS solid_queue_failure_disposition_attempts")
    ActiveRecord::Base.connection.execute("DROP TABLE IF EXISTS solid_queue_failure_dispositions")
    ActiveRecord::Base.connection.execute("ALTER TABLE solid_queue_failed_executions DROP COLUMN IF EXISTS failure_key")
    ActiveRecord::Base.connection.execute("ALTER TABLE solid_queue_failed_executions DROP COLUMN IF EXISTS failure_uid")
    ActiveRecord::Base.connection.execute("ALTER TABLE solid_queue_failed_executions DROP COLUMN IF EXISTS updated_at")
    SolidQueue::FailedExecution.reset_column_information
    @worker = Verify::Runner.register_worker!("pre-migration")
  end

  def teardown
    Verify::DB.connect!("old")
    Verify::DB.load_schema!
    SolidQueue::FailedExecution.reset_column_information
  end

  def test_retry_still_dispatches_before_the_migration
    execution = Verify::Fixture.failed_job!(
      active_job_id: "A", failed_execution_id: 1, exception: RuntimeError.new("boom")
    )

    # Forced local-id path, as the old code did.
    assert execution.retry
    Verify::Runner.drain!(@worker)
    assert_equal 1, Verify::Runner.artifact_count("A")
    assert_equal 0, SolidQueue::FailureDisposition.summary_for("A")[:accepted]
  end
end
