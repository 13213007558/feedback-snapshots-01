# frozen_string_literal: true

require_relative 'test_helper'

class LifecycleTest < Minitest::Test
  include RegistryTestCase

  def test_registration_creates_single_active_row_and_receipt
    store = new_store
    receipt = store.register(device_id: 'dev-1', request_id: 'r-1')

    assert_equal 'REGISTERED', receipt[:outcome]
    assert_equal 1, receipt[:device_record_id]
    assert_equal 'ACTIVE', receipt[:status]

    active = store.active_record('dev-1')
    assert_equal receipt[:device_record_id], active[:id]
    assert_equal 'ACTIVE', active[:status]
  end

  def test_duplicate_registration_is_rejected_without_new_row
    store = new_store
    first = store.register(device_id: 'dev-1', request_id: 'r-1')
    dup = store.register(device_id: 'dev-1', request_id: 'r-2')

    assert_equal 'DUPLICATE_REJECTED', dup[:outcome]
    assert_equal first[:device_record_id], dup[:device_record_id]
    assert_equal 1, store.db[:device_records].where(device_id: 'dev-1').count
    assert_equal 1, store.db[:device_records].where(status: 'ACTIVE').count
  end

  def test_retire_then_reregister_keeps_full_history
    store = new_store
    store.register(device_id: 'dev-1', request_id: 'r-1')
    retired = store.retire(device_id: 'dev-1', request_id: 'r-2')
    reregistered = store.register(device_id: 'dev-1', request_id: 'r-3')

    assert_equal 'RETIRED', retired[:outcome]
    assert_equal 'REGISTERED', reregistered[:outcome]
    refute_equal retired[:device_record_id], reregistered[:device_record_id]

    history = store.history('dev-1')
    assert_equal [1, 2], history.map { |row| row[:id] }
    assert_equal %w[RETIRED ACTIVE], history.map { |row| row[:status] }
    assert_nil store.active_record('dev-1')[:retired_at]
    assert_equal 2, store.db[:device_records].count
  end

  def test_retire_without_active_row_is_recorded_not_active
    store = new_store
    receipt = store.retire(device_id: 'ghost', request_id: 'r-x')

    assert_equal 'NOT_ACTIVE', receipt[:outcome]
    assert_nil receipt[:device_record_id]
    assert_nil store.active_record('ghost')
    assert_empty store.history('ghost')
  end

  def test_repeated_retire_after_reregister_only_touches_new_row
    store = new_store
    store.register(device_id: 'dev-1', request_id: 'r-1')
    store.retire(device_id: 'dev-1', request_id: 'r-2')
    store.register(device_id: 'dev-1', request_id: 'r-3')
    second_retire = store.retire(device_id: 'dev-1', request_id: 'r-4')

    assert_equal 2, second_retire[:device_record_id]
    history = store.history('dev-1')
    assert_equal [1, 2], history.map { |row| row[:id] }
    assert_equal %w[RETIRED RETIRED], history.map { |row| row[:status] }
  end

  def test_idempotent_retry_returns_original_receipt
    store = new_store
    original = store.register(device_id: 'dev-1', request_id: 'r-1')
    retry_receipt = store.register(device_id: 'dev-1', request_id: 'r-1')

    assert_equal original, retry_receipt
    assert_equal 1, store.db[:device_records].count
    assert_equal 1, store.db[:request_ledger].count
  end

  def test_unknown_receipt_lookup_raises
    store = new_store
    err = assert_raises(DeviceRegistry::Error) { store.receipt_for('nope') }
    assert_match(/unknown request id/, err.message)
  end

  def test_reusing_request_id_for_a_different_operation_is_rejected
    store = new_store
    store.register(device_id: 'dev-1', request_id: 'shared')

    err = assert_raises(DeviceRegistry::Conflict) do
      store.retire(device_id: 'dev-1', request_id: 'shared')
    end
    assert_match(/already used for REGISTER/, err.message)

    # The rejected reuse changed nothing: the device is still active and the
    # original register receipt is unchanged.
    assert_equal 'ACTIVE', store.active_record('dev-1')[:status]
    assert_equal 'REGISTERED', store.receipt_for('shared')[:outcome]
    assert_equal 1, store.db[:request_ledger].count
  end

  def test_retired_rows_are_immutable_at_database_level
    store = new_store
    store.register(device_id: 'dev-1', request_id: 'r-1')
    store.retire(device_id: 'dev-1', request_id: 'r-2')

    assert_raises(Sequel::DatabaseError) do
      store.db[:device_records].where(id: 1).update(status: 'ACTIVE')
    end
    assert_raises(Sequel::DatabaseError) do
      store.db[:device_records].where(id: 1).delete
    end
    assert_equal 'RETIRED', store.history('dev-1').first[:status]
  end

  def test_reopen_recovers_and_receipts_still_resolve
    store = new_store
    store.register(device_id: 'dev-1', request_id: 'r-1')
    store.retire(device_id: 'dev-1', request_id: 'r-2')
    store.register(device_id: 'dev-1', request_id: 'r-3')
    path = db_path(store)
    store.close

    reopened = DeviceRegistry.open(path)
    reopened.recover!
    receipt = reopened.receipt_for('r-2')

    assert_equal 1, receipt[:device_record_id]
    assert_equal 'RETIRED', receipt[:status]
    assert_equal 2, reopened.receipt_for('r-3')[:device_record_id]
    assert_equal 3, reopened.db[:request_ledger].count
  end
end
