# frozen_string_literal: true

require_relative 'test_helper'

class CrashRecoveryTest < Minitest::Test
  include RegistryTestCase

  # Child hard-exits inside the write transaction, before COMMIT. The WAL may
  # still hold un-checkpointed frames; on reopen SQLite must roll them back
  # atomically and retrying the request must not duplicate anything.
  def test_kill_before_commit_leaves_no_partial_change
    store = new_store
    store.register(device_id: 'dev-1', request_id: 'seed')
    path = db_path(store)
    # Close the parent's SQLite handle before forking: the child must be the
    # only live connection, otherwise an inherited handle keeps the WAL from
    # being recovered on the next open.
    store.close

    pid = fork do
      victim = DeviceRegistry.open(path)
      victim.db.transaction do
        # Uncommitted frame in the WAL for a brand-new device.
        victim.db[:device_records].insert(
          device_id: 'dev-uncommitted', status: 'ACTIVE', request_id: 'dangling'
        )
        # Simulate "process exits while WAL is not finalised": SIGKILL leaves
        # no chance for an application-level ROLLBACK or clean shutdown.
        Process.kill('KILL', Process.pid)
        sleep
      end
    end
    _pid, status = Process.wait2(pid)
    assert_equal Signal.list['KILL'], status.termsig

    assert File.exist?("#{path}-wal"), 'expected an un-checkpointed WAL file'

    recovered = DeviceRegistry.open(path)
    recovered.recover!

    assert_equal 1, recovered.db[:device_records].count
    assert_nil recovered.active_record('dev-uncommitted')
    assert_nil recovered.db[:request_ledger].where(request_id: 'dangling').first

    retry_receipt = recovered.register(device_id: 'dev-1', request_id: 'retry-1')
    assert_equal 'DUPLICATE_REJECTED', retry_receipt[:outcome]
    # No new device row; the rejection itself is a durable receipt so the same
    # retry stays idempotent on every subsequent attempt.
    assert_equal 1, recovered.db[:device_records].count
    assert_equal 1, recovered.db[:device_records].where(status: 'ACTIVE').count
    assert_equal 2, recovered.db[:request_ledger].count
    assert_equal retry_receipt, recovered.receipt_for('retry-1')
    recovered.close
  end

  # Child commits (frame is in the WAL) but is killed before it can answer
  # the caller. The retried request uses the same request id and must return
  # the committed receipt pointing at the row that actually changed, instead
  # of silently applying a different new record.
  def test_commit_then_kill_retry_resolves_actual_record
    path = File.join(@dir, 'crash2.db')

    pid = fork do
      victim = DeviceRegistry.open(path)
      receipt = victim.register(device_id: 'dev-2', request_id: 'once-only')
      File.write(File.join(@dir, 'record_id'), receipt[:device_record_id].to_s)
      victim.db.run('PRAGMA wal_checkpoint(PASSIVE)')
      Process.kill('KILL', Process.pid) # response never reaches the caller
    end
    _pid, status = Process.wait2(pid)
    assert_equal Signal.list['KILL'], status.termsig

    expected_id = File.read(File.join(@dir, 'record_id')).to_i
    recovered = DeviceRegistry.open(path)
    recovered.recover!

    receipt = recovered.receipt_for('once-only')
    assert_equal expected_id, receipt[:device_record_id]
    assert_equal 'REGISTERED', receipt[:outcome]

    retried = recovered.register(device_id: 'dev-2', request_id: 'once-only')
    assert_equal receipt, retried
    assert_equal 1, recovered.db[:device_records].count
    assert_equal 1, recovered.db[:device_records].where(status: 'ACTIVE').count

    # A subsequent distinct register is rejected against the real active row.
    dup = recovered.register(device_id: 'dev-2', request_id: 'retry-2')
    assert_equal 'DUPLICATE_REJECTED', dup[:outcome]
    assert_equal expected_id, dup[:device_record_id]
    recovered.close
  end

  # retire + re-register interrupted between the two commits: recovery leaves
  # a consistent state and the retired history is intact.
  def test_kill_between_retire_and_reregister
    path = File.join(@dir, 'crash3.db')

    pid = fork do
      victim = DeviceRegistry.open(path)
      victim.register(device_id: 'dev-3', request_id: 'reg-0')
      victim.retire(device_id: 'dev-3', request_id: 'ret-0')
      Process.kill('KILL', Process.pid)
    end
    Process.wait2(pid)

    recovered = DeviceRegistry.open(path)
    recovered.recover!
    assert_nil recovered.active_record('dev-3')

    history = recovered.history('dev-3')
    assert_equal %w[RETIRED], history.map { |row| row[:status] }

    new_receipt = recovered.register(device_id: 'dev-3', request_id: 'reg-1')
    assert_equal 'REGISTERED', new_receipt[:outcome]
    assert_equal 2, recovered.history('dev-3').size
    assert_equal 1, recovered.db[:device_records].where(status: 'ACTIVE').count

    # Old receipt still points at the retired row, not the new one.
    old = recovered.receipt_for('ret-0')
    assert_equal 1, old[:device_record_id]
    assert_equal 'RETIRED', old[:status]
    recovered.close
  end
end
