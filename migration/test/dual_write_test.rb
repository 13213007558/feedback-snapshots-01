# frozen_string_literal: true

require_relative 'test_helper'

# Acceptance: both stores receive every legitimate request (dual-write), each
# request gets an explicit receipt, cutover/rollback single-store modes still
# produce receipts, and retried enqueues stay idempotent.
class DualWriteTest < Migration::TestCase
  def test_dual_write_puts_both_packagings_on_both_stores
    p = payload('BillingJob', [{ amount: 10 }])
    receipt = gateway.enqueue(p, mode: :dual)

    assert receipt.accepted?
    assert_equal 4, receipt.writes.size
    assert_equal [2, 2], stores.map { |s| physical_rows(s).size }

    stores.each do |store|
      rows = physical_rows(store)
      assert_equal %w[legacy new], rows.map { |r| r['packaging'] }.sort
      rows.each do |row|
        assert_equal p['job_id'], row['idempotency_key']
      end
    end
  end

  def test_legacy_and_new_rows_have_distinct_shapes_for_same_job
    p = payload('BillingJob', [{ amount: 10 }])
    gateway.enqueue(p, mode: :dual)

    store = stores.first
    legacy = physical_rows(store).find { |r| r['packaging'] == 'legacy' }
    new_row = physical_rows(store).find { |r| r['packaging'] == 'new' }

    assert_equal Migration::Packaging::WRAPPER_CLASS, legacy['job_class']
    assert_equal 'BillingJob', legacy['args'].first['job_class']

    assert_equal 'BillingJob', new_row['job_class']
    assert_equal [{ 'amount' => 10 }], new_row['args']
    assert_equal p['job_id'], new_row['data']['active_job']['job_id']

    assert_equal legacy['args_digest'], new_row['args_digest']
  end

  def test_receipt_is_explicit_and_carries_store_job_ids
    p = payload('BillingJob', [1])
    receipt = gateway.enqueue(p, mode: :dual)
    hash = receipt.to_h

    assert hash[:accepted]
    assert_equal p['job_id'], hash[:idempotency_key]
    assert_equal :dual, hash[:mode]
    assert_includes %w[old new], hash[:ledger_owner]
    assert_equal %w[old old new new].sort, hash[:writes].map { |w| w[:store] }.sort
    assert(hash[:writes].all? { |w| w[:que_job_id].positive? })
    assert(hash[:elapsed_ms].positive?)
  end

  def test_retry_same_payload_is_idempotent_per_store_and_package
    p = payload('BillingJob', [1])
    first = gateway.enqueue(p, mode: :dual)
    second = gateway.enqueue(p, mode: :dual)

    assert second.accepted?
    stores.each do |store|
      assert_equal 2, physical_rows(store).size
    end
    assert_equal first.writes.map { |w| w[:que_job_id] }.sort,
                 second.writes.map { |w| w[:que_job_id] }.sort
    assert(second.writes.none? { |w| w[:inserted] })
  end

  def test_cutover_modes_still_ack_with_receipt
    old_only = gateway.enqueue(payload('LegacyEraJob', [1]), mode: :old)
    new_only = gateway.enqueue(payload('NewEraJob', [2]), mode: :new)

    assert old_only.accepted?
    assert new_only.accepted?
    assert_equal 1, physical_rows(stores.find { |s| s.name == 'old' }).size
    assert_equal 1, physical_rows(stores.find { |s| s.name == 'new' }).size
    assert_equal 0, physical_rows(stores.find { |s| s.name == 'new' }).count { |r| r['packaging'] == 'legacy' }
  end

  def test_ledger_row_registered_on_deterministic_owner
    p = payload('BillingJob', [1])
    receipt = gateway.enqueue(p, mode: :dual)
    owner = fencer.store_named(receipt.ledger_owner)
    ledger = owner.exec('SELECT * FROM public.que_job_ledger WHERE idempotency_key = $1', [p['job_id']]).first

    assert_equal 'ready', ledger['state']
    assert_equal receipt.ledger_owner, ledger['owner_store']
    assert_equal receipt.args_digest, ledger['args_digest']
  end

  def test_same_key_with_different_arguments_is_rejected_not_deduped
    key = SecureRandom.uuid
    gateway.enqueue(payload('BillingJob', [{ amount: 10 }], key), mode: :dual)

    assert_raises(Migration::Fencer::MismatchedArguments) do
      gateway.enqueue(payload('BillingJob', [{ amount: 999 }], key), mode: :dual)
    end
  end
end
