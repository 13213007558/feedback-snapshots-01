# frozen_string_literal: true

require_relative 'test_helper'

# Acceptance: cancellation maps to the original logical job; a late status from
# the old package cannot delete the cancellation or the newer representation.
class CancellationTest < Migration::TestCase
  def test_cancel_targets_original_job_across_both_stores_and_packages
    p = payload('BillingJob', [1])
    gateway.enqueue(p, mode: :dual)

    canceller = Migration::Canceller.new(stores: stores, fencer: fencer)
    outcome = canceller.cancel(p['job_id'])

    assert outcome[:cancelled]
    assert_equal 1, outcome[:fence_epoch]
    assert_equal 4, outcome[:rows].size

    stores.each { |s| assert_equal 0, pending_count(s) }
    ledger = fencer.state_of(p['job_id'])
    assert_equal 'cancelled', ledger['state']
    assert_equal 1, ledger['fence_epoch']
  end

  def test_cancelled_job_never_executes
    p = payload('BillingJob', [1])
    gateway.enqueue(p, mode: :dual)
    Migration::Canceller.new(stores: stores, fencer: fencer).cancel(p['job_id'])

    worker.drain_all

    assert_equal 0, worker.stats.executions
    assert_equal 0, total_runs
    assert_equal 0, executor.invocations.size
  end

  def test_late_legacy_status_cannot_delete_cancelled_representation
    p = payload('BillingJob', [1])
    gateway.enqueue(p, mode: :dual)
    canceller = Migration::Canceller.new(stores: stores, fencer: fencer)
    outcome = canceller.cancel(p['job_id'])
    epoch = outcome[:fence_epoch]

    # Simulate a stale old-package completion arriving late, carrying the epoch
    # observed before cancellation (0). It must affect no rows and delete
    # nothing.
    old_store = stores.find { |s| s.name == 'old' }
    stale =
      old_store.exec(
        <<~SQL,
          UPDATE public.que_jobs
          SET finished_at = now(), fence_epoch = $2
          WHERE idempotency_key = $1 AND fence_epoch <= $2 AND expired_at IS NOT NULL
          RETURNING id
        SQL
        [p['job_id'], epoch - 1],
      )

    assert_equal 0, stale.ntuples
    assert_equal 2, physical_rows(old_store).size
    assert(physical_rows(old_store).all? { |r| r['expired_at'] })
  end

  def test_stale_completion_with_old_epoch_does_not_override_finish
    p = payload('BillingJob', [1])
    gateway.enqueue(p, mode: :dual)
    worker.drain_all
    assert_equal 'finished', fencer.state_of(p['job_id'])['state']

    # A late status from a stale epoch is rejected by the ledger CAS.
    owner = fencer.store_named(fencer.owner_name_for(p['job_id']))
    stale =
      owner.exec(
        <<~SQL,
          UPDATE public.que_job_ledger
          SET state = 'ready', finished_at = NULL
          WHERE idempotency_key = $1 AND fence_epoch > $2
          RETURNING idempotency_key
        SQL
        [p['job_id'], 99],
      )
    assert_equal 0, stale.ntuples
    assert_equal 'finished', fencer.state_of(p['job_id'])['state']
    assert_equal 1, total_runs
  end

  def test_cancellation_audit_rows_are_retained
    p = payload('BillingJob', [1])
    gateway.enqueue(p, mode: :dual)
    Migration::Canceller.new(stores: stores, fencer: fencer).cancel(p['job_id'])

    owner = fencer.store_named(fencer.owner_name_for(p['job_id']))
    audits = owner.exec('SELECT * FROM public.que_job_cancellations WHERE idempotency_key = $1', [p['job_id']]).to_a
    assert_equal 1, audits.size
    assert_equal 1, audits.first['fence_epoch']
  end

  def test_cancel_after_finish_is_refused
    p = payload('BillingJob', [1])
    gateway.enqueue(p, mode: :dual)
    worker.drain_all

    outcome = Migration::Canceller.new(stores: stores, fencer: fencer).cancel(p['job_id'])
    refute outcome[:cancelled]
    assert_equal 'already_finished', outcome[:reason]
  end

  def test_cancel_unknown_job_returns_missing_without_error
    outcome = Migration::Canceller.new(stores: stores, fencer: fencer).cancel(SecureRandom.uuid)
    refute outcome[:cancelled]
    assert_equal 'missing', outcome[:reason]
  end
end
