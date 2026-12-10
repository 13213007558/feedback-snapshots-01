# frozen_string_literal: true

require_relative 'test_helper'

class SnapshotTest < Minitest::Test
  include RegistryTestCase

  # A long-running report keeps seeing its own consistent view while another
  # connection retires and re-registers underneath it.
  def test_snapshot_is_stable_while_writers_commit
    store = new_store
    store.register(device_id: 'dev-1', request_id: 'r-1')
    seen = nil

    reader = Thread.new do
      Thread.current.abort_on_exception = true
      store.snapshot do
        before = store.history('dev-1').map { |row| [row[:id], row[:status]] }
        sleep 0.4
        after = store.history('dev-1').map { |row| [row[:id], row[:status]] }
        seen = [before, after]
      end
    end

    sleep 0.1
    writer = Thread.new do
      Thread.current.abort_on_exception = true
      store.retire(device_id: 'dev-1', request_id: 'r-2')
      store.register(device_id: 'dev-1', request_id: 'r-3')
    end
    writer.join
    reader.join

    assert_equal seen.first, seen.last
    assert_equal [[1, 'ACTIVE']], seen.first

    # A fresh connection sees the committed post-write state immediately.
    fresh = store.history('dev-1')
    assert_equal [[1, 'RETIRED'], [2, 'ACTIVE']],
                 fresh.map { |row| [row[:id], row[:status]] }
  end

  def test_snapshot_does_not_mutate_anything
    store = new_store
    store.register(device_id: 'dev-1', request_id: 'r-1')
    store.snapshot do
      assert_equal 1, store.db[:device_records].count
    end
    assert_equal 1, store.db[:device_records].count
    assert_equal 1, store.db[:request_ledger].count
  end
end

class QueryPlanTest < Minitest::Test
  include RegistryTestCase

  def plans(store, sql, *args)
    store.db.fetch("EXPLAIN QUERY PLAN #{sql}", *args).map { |row| row[:detail] }
  end

  def test_hot_path_lookups_use_indexes_not_full_scans
    store = new_store
    200.times do |i|
      store.register(device_id: "dev-#{i}", request_id: "seed-#{i}")
      store.retire(device_id: "dev-#{i}", request_id: "ret-#{i}")
      store.register(device_id: "dev-#{i}", request_id: "new-#{i}")
    end

    active_plan = plans(
      store,
      "SELECT * FROM device_records WHERE device_id = ? AND status = 'ACTIVE'",
      'dev-7'
    ).join('; ')
    assert_match(/USING (COVERING )?INDEX device_records_active_ux/, active_plan, active_plan)
    refute_match(/SCAN device_records/, active_plan)

    ledger_plan = plans(
      store,
      'SELECT * FROM request_ledger WHERE request_id = ?', 'ret-42'
    ).join('; ')
    assert_match(/SEARCH request_ledger USING (COVERING )?(INDEX|PRIMARY KEY)/, ledger_plan)
    refute_match(/SCAN/, ledger_plan)

    history_plan = plans(
      store,
      'SELECT * FROM device_records WHERE device_id = ? ORDER BY id', 'dev-9'
    ).join('; ')
    refute_match(/SCAN device_records/, history_plan)

    receipt_join_plan = plans(
      store,
      'SELECT * FROM request_ledger LEFT JOIN device_records ' \
      'ON device_records.id = request_ledger.device_record_id ' \
      'WHERE request_ledger.request_id = ?', 'new-100'
    ).join('; ')
    refute_match(/SCAN device_records/, receipt_join_plan)
  end

  # Recovery must stay O(1)-ish as history grows: no table-size dependent
  # scan is required, so timing on 10 vs 5_000 rows must stay in the same
  # order of magnitude (asserting a loose 5x ceiling to avoid flakiness).
  def test_recovery_cost_does_not_grow_with_history
    small = new_store('small')
    small.register(device_id: 'd', request_id: 'a')
    small.close
    small_time = measure { DeviceRegistry.open(db_path(small)).recover!.close }

    big = new_store('big')
    5_000.times do |i|
      big.retire(device_id: 'd', request_id: "r#{i}a")
      big.register(device_id: 'd', request_id: "r#{i}b")
    end
    big.close
    big_time = measure { DeviceRegistry.open(db_path(big)).recover!.close }

    assert_operator big_time, :<, [small_time * 5, 0.05].max,
                    "recover! scaled with history: #{small_time} vs #{big_time}"
  end

  private

  def measure
    start = Process.clock_gettime(Process::CLOCK_MONOTONIC)
    yield
    Process.clock_gettime(Process::CLOCK_MONOTONIC) - start
  end
end
