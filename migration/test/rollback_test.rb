# frozen_string_literal: true

require_relative 'test_helper'

# Acceptance: cutover and rollback are both supported. Rolling the schema back
# to v7 restores the pre-migration shape without losing que_jobs, and
# re-applying v8 brings the dual-package machinery back.
class RollbackTest < Migration::TestCase
  def teardown
    super
    # These tests deliberately downgrade the schema; restore v8 so subsequent
    # test files can rely on the v8-only tables.
    stores.each do |store|
      Migration::Schema.provision!(store, target_version: 8) if store.schema_version != 8
    end
  end

  def test_v8_columns_and_ledger_tables_exist
    stores.each do |store|
      cols = store.exec("SELECT column_name FROM information_schema.columns WHERE table_name='que_jobs'").map { |r| r['column_name'] }
      %w[idempotency_key packaging args_digest fence_epoch].each do |c|
        assert_includes cols, c, "#{store.name} que_jobs should have #{c}"
      end
      assert_equal 8, store.schema_version
    end
  end

  def test_rollback_to_v7_restores_pre_migration_shape
    stores.each do |store|
      Migration::Schema.rollback_v8!(store)
      assert_equal 7, store.schema_version

      cols = store.exec("SELECT column_name FROM information_schema.columns WHERE table_name='que_jobs'").map { |r| r['column_name'] }
      refute_includes cols, 'idempotency_key'
      refute_includes cols, 'packaging'

      tables = store.exec("SELECT relname FROM pg_class WHERE relnamespace='public'::regnamespace AND relkind IN ('r','p')").map { |r| r['relname'] }
      refute_includes tables, 'que_job_ledger'
      assert_includes tables, 'que_jobs'
    end
  end

  def test_reapply_v8_after_rollback
    stores.each do |store|
      Migration::Schema.rollback_v8!(store)
      Migration::Schema.provision!(store, target_version: 8)
      assert_equal 8, store.schema_version
    end

    # The system still enforces exactly-once after the round trip.
    p = payload('BillingJob', [1])
    gateway.enqueue(p, mode: :dual)
    worker.drain_all
    assert_equal 1, worker.stats.executions
    assert_equal 1, total_runs
  end

  def test_old_and_new_only_modes_cover_cutover_and_rollback
    old_receipt = gateway.enqueue(payload('PreCutJob', [1]), mode: :old)
    new_receipt = gateway.enqueue(payload('PostCutJob', [2]), mode: :new)

    assert old_receipt.accepted? && new_receipt.accepted?
    assert_equal 1, old_receipt.writes.size
    assert_equal 1, new_receipt.writes.size
  end
end
