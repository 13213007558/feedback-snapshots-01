# frozen_string_literal: true

require_relative "helper"

class TestConnectionPoolShutdownDrain < Minitest::Test
  # A one-shot thread barrier built on the same primitives TimedStack uses.
  class Latch
    def initialize(count = 1)
      @mutex = Thread::Mutex.new
      @resource = Thread::ConditionVariable.new
      @count = count
    end

    def count_down
      @mutex.synchronize do
        @count -= 1
        @resource.broadcast if @count <= 0
      end
    end

    def await
      @mutex.synchronize do
        @resource.wait(@mutex) while @count > 0
      end
    end
  end

  # A stand-in connection that records every close against a shared ledger.
  class CloseTrackingConnection
    def self.ledger
      @ledger ||= []
    end

    def self.reset
      @ledger = []
    end

    attr_reader :id

    def initialize
      @id = object_id
    end

    def close
      self.class.ledger << @id
    end
  end

  def teardown
    CloseTrackingConnection.reset
    ConnectionPool.reset_instances
  end

  def build_pool(size: 1, timeout: 60)
    ConnectionPool.new(size: size, timeout: timeout) { CloseTrackingConnection.new }
  end

  # A size-1 pool with a holder keeping two nested checkouts while another
  # thread is already waiting. Shutdown races the holder's outer checkin.
  def test_nested_borrow_wakes_waiter_and_closes_only_on_outer_return
    pool = build_pool
    holder_checked_out = Latch.new
    start = Latch.new

    holder = Thread.new do
      pool.checkout                 # outer borrow (count 1)
      pool.checkout                 # nested borrow of the same conn (count 2)
      holder_checked_out.count_down
      start.await

      pool.checkin                  # inner return: count 2 -> 1, no close
      pool.checkin                  # outer return: count 1 -> 0, close here
    end

    holder_checked_out.await

    waiter = Thread.new do
      begin
        pool.checkout
        flunk "waiting borrower should never receive a connection during shutdown"
      rescue ConnectionPool::PoolShuttingDownError
        :shutdown
      end
    end

    # Wait until the borrower is parked inside TimedStack#pop with its long
    # timeout before shutdown begins.
    Thread.pass until waiter.status == "sleep"

    started = Time.now
    shutdown_thread = Thread.new do
      start.await
      pool.shutdown { |conn| conn.close }
    end
    return_thread = Thread.new do
      start.await
      holder.join
    end
    start.count_down
    shutdown_thread.join
    return_thread.join
    waiter.join

    # The waiting borrower exits with an explicit shutdown result immediately,
    # not after its (very long) original timeout.
    assert_equal :shutdown, waiter.value
    assert_operator Time.now - started, :<, 5

    # The inner return closed nothing; the single borrowed connection is closed
    # exactly once, at the outermost return.
    assert_equal 1, CloseTrackingConnection.ledger.size
    assert_equal 1, CloseTrackingConnection.ledger.uniq.size
    assert_equal 0, pool.idle
  end

  def test_with_surfaces_shutdown_result_instead_of_timeout
    pool = build_pool
    holder = Thread.new do
      pool.with { |conn| sleep 0.2; conn }
    end
    Thread.pass until pool.available.zero?

    waiter = Thread.new do
      begin
        pool.with { |conn| conn }
        flunk "waiting #with should not get a connection during shutdown"
      rescue ConnectionPool::PoolShuttingDownError
        :shutdown
      end
    end
    Thread.pass until waiter.status == "sleep"

    pool.shutdown { |conn| conn.close }
    holder.join
    waiter.join

    assert_equal :shutdown, waiter.value
  end

  def test_repeated_shutdown_does_not_reprocess_the_same_connection
    pool = build_pool
    conn = pool.checkout

    pool.shutdown { |c| c.close }   # nothing idle yet: only flips the flag

    assert_empty CloseTrackingConnection.ledger
    pool.checkin                    # outermost return triggers the one close
    closed_once = CloseTrackingConnection.ledger.dup

    pool.shutdown { |c| c.close }   # must not close the returned conn again
    pool.shutdown { |c| c.close }

    assert_equal closed_once, CloseTrackingConnection.ledger
    assert_equal 1, CloseTrackingConnection.ledger.size
    assert_equal 0, pool.idle
  end

  def test_idle_close_failure_still_disposes_of_the_remaining_connections
    pool = build_pool(size: 3)
    all_checked_out = Latch.new(3)
    release = Latch.new

    holders = 3.times.map do
      Thread.new do
        conn = pool.checkout
        all_checked_out.count_down
        release.await
        pool.checkin
        conn
      end
    end

    all_checked_out.await
    release.count_down
    connections = holders.map(&:value)
    assert_equal 3, connections.uniq.size
    assert_equal 3, pool.idle

    # Make one idle connection fail while being closed.
    bad = connections[1]
    bad.define_singleton_method(:close) { raise "boom while closing" }
    good = [connections[0], connections[2]]

    assert_raises(RuntimeError, "boom while closing") do
      pool.shutdown { |conn| conn.close }
    end

    # The failed connection was already removed; the rest stay disposable.
    # A follow-up shutdown drains whatever idle connections remain.
    pool.shutdown { |conn| conn.close }

    closed = CloseTrackingConnection.ledger
    assert_equal good.map(&:id).sort, closed.sort
    refute_includes closed, bad.id
    assert_equal 0, pool.idle
    assert_equal 2, closed.size
  end
end
