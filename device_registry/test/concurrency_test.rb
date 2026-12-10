# frozen_string_literal: true

require_relative 'test_helper'

class ConcurrencyTest < Minitest::Test
  include RegistryTestCase

  # retire and re-register arriving at the same time, each repeated from
  # several threads with distinct request ids. Regardless of interleaving,
  # exactly one row may end up ACTIVE and no history may be lost.
  def test_concurrent_retire_and_reregister_keep_single_active_row
    store = new_store
    store.register(device_id: 'dev-1', request_id: 'seed')

    threads = 8.times.map do |i|
      Thread.new do
        Thread.current.abort_on_exception = true
        25.times do |j|
          if (i + j).even?
            store.retire(device_id: 'dev-1', request_id: "ret-#{i}-#{j}")
            store.register(device_id: 'dev-1', request_id: "reg-#{i}-#{j}")
          else
            store.register(device_id: 'dev-1', request_id: "reg-#{i}-#{j}")
            store.retire(device_id: 'dev-1', request_id: "ret-#{i}-#{j}")
          end
        end
      end
    end
    threads.each(&:join)

    # The storm may legitimately end on either lifecycle phase; converge to a
    # known state so the single-active-row invariant can be asserted directly.
    store.retire(device_id: 'dev-1', request_id: 'final-retire')
    final = store.register(device_id: 'dev-1', request_id: 'final-register')
    assert_equal 'REGISTERED', final[:outcome]

    active = store.db[:device_records].where(status: 'ACTIVE').all
    assert_equal 1, active.size, "expected one active row, got #{active.inspect}"
    assert_equal 'dev-1', active.first[:device_id]

    history = store.history('dev-1')
    assert_equal history.size, store.db[:device_records].count
    assert(history.all? { |row| %w[ACTIVE RETIRED].include?(row[:status]) })
    assert(history.each_cons(2).all? { |a, b| a[:id] < b[:id] })
  end

  # The exact bug from the brief: two identical register requests race.
  # Only one may create an active row; the other must be recorded as a
  # duplicate and every request id must resolve to a durable receipt.
  def test_duplicate_registration_race_creates_one_row
    store = new_store
    barrier = Queue.new

    threads = 2.times.map do |i|
      Thread.new do
        Thread.current.abort_on_exception = true
        barrier.pop
        store.register(device_id: 'dev-1', request_id: "race-#{i}")
      end
    end
    2.times { barrier.push(:go) }
    receipts = threads.map(&:join).map(&:value)

    outcomes = receipts.map { |r| r[:outcome] }.sort
    assert_equal %w[DUPLICATE_REJECTED REGISTERED], outcomes
    assert_equal 1, store.db[:device_records].where(status: 'ACTIVE').count
    assert_equal 1, store.db[:device_records].count

    receipts.each do |receipt|
      stored = store.receipt_for(receipt[:request_id])
      assert_equal receipt, stored
      assert_equal store.active_record('dev-1')[:id], stored[:device_record_id]
    end
  end

  # Same request id fired from two threads simultaneously: the ledger's
  # primary key plus the UniqueConstraintViolation replay path must collapse
  # them into exactly one ledger entry and one data change.
  def test_same_request_id_race_is_idempotent
    store = new_store
    barrier = Queue.new

    threads = 4.times.map do
      Thread.new do
        Thread.current.abort_on_exception = true
        barrier.pop
        store.register(device_id: 'dev-1', request_id: 'shared-id')
      end
    end
    4.times { barrier.push(:go) }
    results = threads.map(&:join).map(&:value)

    assert_equal 1, results.uniq.size
    assert_equal 1, store.db[:request_ledger].count
    assert_equal 1, store.db[:device_records].count
    assert_equal results.first, store.receipt_for('shared-id')
  end

  # Separate OS processes share one WAL database. BEGIN IMMEDIATE serializes
  # them; after the storm the invariants still hold.
  def test_multiprocess_writers_preserve_invariants
    store = new_store
    store.register(device_id: 'dev-1', request_id: 'seed')
    path = db_path(store)
    store.close

    worker = File.expand_path('registry_worker.rb', __dir__)
    log = File.join(@dir, 'workers.log')
    pids = 3.times.map do |i|
      spawn(Gem.ruby, worker, path, "peer-#{i}", out: log, err: log)
    end
    statuses = pids.map { |pid| Process.wait2(pid).last }
    assert(statuses.all?(&:success?), "worker failed: #{statuses.inspect}")

    check = DeviceRegistry.open(path)
    assert_equal 1, check.db[:device_records].where(status: 'ACTIVE').count
    history = check.history('dev-1')
    assert_equal history.size, check.db[:device_records].count
    check.recover!
    check.close
  end
end
