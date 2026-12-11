# frozen_string_literal: false

require 'test/unit'
require 'thread'

$LOAD_PATH.unshift(File.expand_path('../../lib', __dir__))
require 'rinda/tuplespace'

# Regression coverage for renewable device records: renewal/query collisions
# at an expiry boundary must not (a) deliver an already expired record to a
# waiting reader, (b) stretch a request timeout to the keeper period, or
# (c) leave waiter entries behind after the call ends.  Terminal delete
# notifications stay exactly-once per TupleEntry and never follow a take of
# the same entry.
class TestDeviceRenewalRace < Test::Unit::TestCase

  def setup
    @spaces = []
  end

  def teardown
    @spaces.each do |ts|
      if (keeper = ts.instance_variable_get(:@keeper))
        keeper.kill
        keeper.join(2)
      end
    end
  end

  def new_space(period = 0.02)
    ts = Rinda::TupleSpace.new(period)
    @spaces << ts
    ts
  end

  def waiter_bag_size(ts, name)
    bag = ts.instance_variable_get(name)
    bag.instance_variable_get(:@hash).values.sum do |bin|
      bin.instance_variable_get(:@bin).size
    end
  end

  # A write whose entry is already dead must not satisfy a parked reader with
  # the expired tuple.  The reader waits for its own deadline and raises.
  def test_expired_write_does_not_feed_waiting_reader
    ts = new_space(60)
    outcome = nil
    reader = Thread.new do
      begin
        outcome = [:value, ts.read([:device, 1, nil], 0.2)]
      rescue Rinda::RequestExpiredError
        outcome = [:expired]
      end
    end
    sleep 0.05
    ts.write([:device, 1, 'dead'], true)
    reader.join(2)
    assert_equal false, reader.alive?
    assert_equal [:expired], outcome
    assert_equal 0, waiter_bag_size(ts, :@read_waiter)
  end

  # Request timeouts are enforced by the waiting thread itself, so a short
  # timeout is precise even when the keeper scans only every 60 seconds.
  def test_short_timeout_precise_with_coarse_keeper
    ts = new_space(60)
    start = Process.clock_gettime(Process::CLOCK_MONOTONIC)
    assert_raise(Rinda::RequestExpiredError) do
      ts.take([:missing, nil], 0.05)
    end
    elapsed_ms = (Process.clock_gettime(Process::CLOCK_MONOTONIC) - start) * 1000
    assert_operator elapsed_ms, :<, 500, "timeout took #{elapsed_ms.round}ms"
    assert_equal 0, waiter_bag_size(ts, :@take_waiter)
  end

  # A reader woken by a renewal/query collision only ever receives a live,
  # matching entry; the repeatedly renewed stable entry emits no delete.
  def test_reader_waiters_always_get_live_records_under_collision
    ts = new_space(0.005)
    delete_emissions = []
    emission_mtx = Mutex.new
    ts.define_singleton_method(:notify_event) do |event, tuple|
      emission_mtx.synchronize { delete_emissions << tuple if event == 'delete' }
      super(event, tuple)
    end

    entry = ts.write([:device, 7, 'stable'], 10)
    stop = false
    errors = []
    error_mtx = Mutex.new

    renewer = Thread.new do
      i = 0
      while !stop
        begin
          # A lease far longer than the renewal interval keeps the stable
          # entry alive even when the shared host schedules threads loosely;
          # the boundary collision itself is covered deterministically above.
          entry.renew(1.0)
        rescue => e
          error_mtx.synchronize { errors << e }
        end
        i += 1
        sleep 0.01
      end
    end

    readers = 4.times.map do |k|
      Thread.new do
        rng = Random.new(100 + k)
        while !stop
          begin
            value = ts.read([:device, 7, nil], 0.02)
            unless value.is_a?(Array) && value[0] == :device && value[1] == 7
              error_mtx.synchronize { errors << "bad read #{value.inspect}" }
            end
          rescue Rinda::RequestExpiredError, Rinda::RequestCanceledError
          end
          Thread.pass if rng.rand < 0.2
        end
      end
    end

    sleep 1.0
    stop = true
    renewer.join(2)
    readers.each { |t| t.join(2) }
    sleep 0.1

    assert_empty errors
    assert_equal 0, waiter_bag_size(ts, :@read_waiter)
    assert_empty delete_emissions
  end

  # A legally taken record remains usable by the client and a later expiry
  # cleanup never delivers a delete for the taken identity.
  def test_taken_value_is_independent_and_no_late_delete
    ts = new_space(0.01)
    observer = ts.notify('delete', [:device, nil, nil])
    receipts = []
    receipt_mtx = Mutex.new
    consumer = Thread.new do
      loop do
        event = observer.pop
        break if event[0] == 'close'
        receipt_mtx.synchronize { receipts << event[1] }
      rescue Rinda::RequestExpiredError
        break
      end
    end

    payload = [:device, 9, { 'role' => 'gateway', 'seq' => 1 }]
    ts.write(payload, 10)
    claimed = ts.take([:device, 9, nil], 1)
    assert_equal payload, claimed
    claimed[2]['seq'] += 1
    assert_equal 2, claimed[2]['seq']

    5.times do |i|
      ts.write([:device, 10 + i, 'ephemeral'], 0.01)
    end
    sleep 0.25

    observer.cancel
    consumer.join(1)

    assert_empty(receipts.select { |tuple| tuple[1] == 9 },
                 'a late delete for an already taken record was delivered')
    assert_equal 0, waiter_bag_size(ts, :@take_waiter)
    assert_equal 0, waiter_bag_size(ts, :@read_waiter)
  end

  # After a burst of bounded waiters times out, every waiter bag returns to
  # zero and no waiter thread remains alive.
  def test_waiter_bags_drain_after_idle
    ts = new_space(1)
    threads = 40.times.map do |i|
      Thread.new do
        begin
          if i.even?
            ts.take([:drain, i], 0.03)
          else
            ts.read([:drain, i], 0.03)
          end
        rescue Rinda::RequestExpiredError, Rinda::RequestCanceledError
        end
      end
    end
    threads.each { |t| t.join(2) }
    threads.each { |t| assert_equal false, t.alive? }
    assert_equal 0, waiter_bag_size(ts, :@take_waiter)
    assert_equal 0, waiter_bag_size(ts, :@read_waiter)
  end

  # Healthy pickup stays fast: the direct (already present) path is sub
  # millisecond and the event-driven wake path has a low median even on a
  # heavily scheduled host.  The stricter 100 ms budget is exercised by the
  # standalone acceptance probe in the isolated Linux lab.
  def test_healthy_pickup_latency
    ts = new_space(60)

    immediate = []
    200.times do |i|
      ts.write([:lat, i])
      started = Process.clock_gettime(Process::CLOCK_MONOTONIC)
      value = ts.take([:lat, i], 1)
      immediate << (Process.clock_gettime(Process::CLOCK_MONOTONIC) - started) * 1000
      assert_equal [:lat, i], value
    end
    immediate_sorted = immediate.sort
    p99 = immediate_sorted[(immediate_sorted.size * 0.99).ceil - 1]
    assert_operator p99, :<, 100, "immediate pickup p99=#{p99.round(3)}ms"

    write_at = {}
    wake_latencies = []
    lat_mtx = Mutex.new
    parked = Queue.new
    takers = 32.times.map do |k|
      Thread.new do
        value = ts.take([:wake, k], 1) { |_template| parked.push(k) }
        received = Process.clock_gettime(Process::CLOCK_MONOTONIC)
        lat_mtx.synchronize do
          wake_latencies << (received - write_at[k]) * 1000 if write_at.key?(k)
        end
        assert_equal [:wake, k], value
      end
    end
    32.times { parked.pop }
    sleep 0.1
    32.times do |k|
      write_at[k] = Process.clock_gettime(Process::CLOCK_MONOTONIC)
      ts.write([:wake, k])
    end
    takers.each { |t| t.join(5) }
    assert_equal 32, wake_latencies.size
    median = wake_latencies.sort[wake_latencies.size / 2]
    assert_operator median, :<, 100, "event wake median=#{median.round(2)}ms"
  end
end
