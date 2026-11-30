require_relative "helper"

class TestConnectionPoolLeaseEvents < Minitest::Test
  # A normal-looking connection whose inspect leaks an internal name. Audit
  # events must never contain it, directly or through the pool.
  class FakeConnection
    def initialize(name)
      @name = name
    end

    # Deliberately tempting to log.
    def inspect
      "#<FakeConnection internal_name=#{@name}>"
    end
    alias_method :to_s, :inspect

    def work
      :done
    end
  end

  class Sink
    def initialize
      @events = []
      @mutex = Mutex.new
    end

    attr_reader :events

    def call(event)
      @mutex.synchronize { @events << event }
    end

    def of(type)
      events.select { |event| event.type == type }
    end

    def types
      events.map(&:type)
    end
  end

  def teardown
    ConnectionPool.reset_instances
  end

  def build_pool(name: "internal-secret-conn", **options)
    ConnectionPool.new(**options) { FakeConnection.new(name) }
  end

  def test_direct_borrow_reports_borrow_then_return_on_same_lease
    sink = Sink.new
    pool = build_pool(size: 1, on_event: sink)

    conn = pool.with { |leased| leased }

    assert_equal [:borrow, :return], sink.types
    borrow, returned = sink.events

    assert_instance_of FakeConnection, conn
    assert_predicate borrow, :borrow?
    assert_predicate returned, :return?

    assert_equal borrow.pool, returned.pool
    assert_equal borrow.lease, returned.lease
    refute_nil borrow.lease

    assert_equal [1, 0], [borrow.depth, returned.depth]
    assert_nil borrow.timeout
    assert_nil returned.timeout
  end

  def test_lease_tokens_distinguish_separate_borrows
    sink = Sink.new
    pool = build_pool(size: 1, on_event: sink)

    2.times { pool.with { |conn| conn } }

    borrows = sink.of(:borrow)
    returns = sink.of(:return)

    assert_equal 2, borrows.size
    assert_equal 2, returns.size
    assert_equal 2, borrows.map(&:lease).uniq.size
    assert_equal 1, borrows.map(&:pool).uniq.size
    assert_equal borrows.map(&:lease), returns.map(&:lease)
  end

  def test_nested_checkout_reuses_lease_and_returns_only_on_outer_checkin
    sink = Sink.new
    pool = build_pool(size: 1, on_event: sink)

    conn = pool.checkout
    assert_equal [:borrow], sink.types

    same = pool.checkout
    assert_same conn, same
    assert_equal %i[borrow borrow], sink.types
    assert_equal [1, 2], sink.of(:borrow).map(&:depth)
    assert_equal 1, sink.of(:borrow).map(&:lease).uniq.size

    pool.checkin
    assert_equal %i[borrow borrow], sink.types, "inner checkin must not return the lease"

    pool.checkin
    assert_equal %i[borrow borrow return], sink.types
    assert_equal sink.events.first.lease, sink.events.last.lease
    assert_equal 0, sink.events.last.depth
  end

  def test_wrapped_pool_reports_individual_borrows_and_nested_borrow
    sink = Sink.new
    pool = build_pool(size: 1, on_event: sink)
    wrapper = ConnectionPool::Wrapper.new(pool: pool)

    assert_equal :done, wrapper.work # method_missing borrows once
    assert_equal %i[borrow return], sink.types

    wrapper.with do
      wrapper.checkout # nested on the same lease
    end
    wrapper.checkin

    types = sink.types
    assert_equal %i[borrow return borrow borrow return], types
    assert_equal [1, 1, 2], sink.of(:borrow).map(&:depth)
    borrow_leases = sink.of(:borrow).map(&:lease).uniq
    assert_equal 2, borrow_leases.size
    # The two wrapped operations are independent leases, each fully returned.
    assert_equal borrow_leases, sink.of(:return).map(&:lease)
  end

  def test_timeout_reports_an_event_without_lease_or_connection
    sink = Sink.new
    pool = build_pool(size: 1, timeout: 0, on_event: sink)

    holder = Thread.new { pool.with { sleep 0.05 } }
    Thread.pass until holder.status == "sleep"

    assert_raises(ConnectionPool::TimeoutError) { pool.checkout }
    holder.join

    timeout = sink.of(:timeout).fetch(0)
    assert_predicate timeout, :timeout?
    assert_nil timeout.lease
    assert_equal 0, timeout.depth
    assert_equal 0.0, timeout.timeout
    assert_equal sink.events.first.pool, timeout.pool
    # The holder still gets its own borrow/return, and timeout slots between.
    assert_equal %i[borrow timeout return], sink.types
  end

  def test_timeout_with_nil_exception_still_reports_timeout
    sink = Sink.new
    pool = build_pool(size: 0, timeout: 0, on_event: sink)

    assert_nil pool.checkout(exception: false)
    assert_equal [:timeout], sink.types
    assert_nil sink.events.first.lease
  end

  def test_sink_failure_does_not_change_borrow_or_return
    calls = 0
    sink = ->(_event) { calls += 1; raise "audit down" }
    pool = ConnectionPool.new(size: 1, on_event: sink) { FakeConnection.new("secret") }

    result = nil
    assert_silent { result = pool.with { |conn| conn.work } }
    assert_equal :done, result
    assert_equal 2, calls

    # A failing sink on a timeout must not replace TimeoutError.
    holder = Thread.new { pool.with { sleep 0.03 } }
    Thread.pass until holder.status == "sleep"
    assert_raises(ConnectionPool::TimeoutError) { pool.checkout(timeout: 0) }
    holder.join
  end

  def test_events_do_not_expose_connection_details
    sink = Sink.new
    pool = build_pool(size: 1, on_event: sink, name: "very-secret-internal-name")

    pool.with { |conn| conn }
    pool.checkout
    pool.checkin

    sink.events.each do |event|
      refute_includes event.inspect, "very-secret-internal-name"
      refute_includes event.inspect, "FakeConnection"
      refute event.to_h.key?(:connection)
      event.to_h.each_value do |value|
        refute_kind_of FakeConnection, value
      end
    end
  end

  def test_shared_sink_can_join_events_across_two_pools
    sink = Sink.new
    first = build_pool(size: 1, on_event: sink, name: "first-secret")
    second = build_pool(size: 1, on_event: sink, name: "second-secret")

    first.with { |conn| conn }
    second.with { |conn| conn }

    assert_equal 4, sink.events.size
    pool_tokens = sink.events.map(&:pool).uniq
    assert_equal 2, pool_tokens.size
    assert_equal 2, sink.of(:borrow).map(&:lease).uniq.size
    assert_equal sink.of(:borrow).map(&:lease).sort, sink.of(:return).map(&:lease).sort

    # Each lease belongs to exactly one pool token.
    sink.of(:borrow).each do |borrow|
      peers = sink.events.select { |e| e.lease == borrow.lease }
      assert_equal [borrow.pool], peers.map(&:pool).uniq
    end
  end

  def test_seq_is_monotonic_per_pool_and_events_are_immutable
    sink = Sink.new
    pool = build_pool(size: 1, on_event: sink)

    pool.with { |conn| conn }
    pool.with { |conn| conn }

    assert_equal [1, 2, 3, 4], sink.events.map(&:seq)
    assert sink.events.all?(&:frozen?)
    assert_raises(FrozenError) { sink.events.first.instance_variable_set(:@type, :nope) }
  end

  def test_wrap_factory_forwards_on_event
    sink = Sink.new
    wrapper = ConnectionPool.wrap(size: 1, on_event: sink) { FakeConnection.new("wrapped-secret") }

    wrapper.with { |conn| conn }

    assert_equal %i[borrow return], sink.types
    assert_instance_of FakeConnection, wrapper.with { |conn| conn }
  end

  def test_no_sink_means_no_overhead_side_effects
    pool = build_pool(size: 1)
    assert_equal :done, pool.with { |conn| conn.work }
    assert_equal 1, pool.available
  end

  def test_record_and_array_sinks_receive_events
    records = Object.new
    seen = []
    records.define_singleton_method(:record) { |event| seen << event }

    pool = build_pool(size: 1, on_event: records)
    pool.with { |conn| conn }
    assert_equal %i[borrow return], seen.map(&:type)

    array = []
    pool = build_pool(size: 1, on_event: array)
    pool.with { |conn| conn }
    assert_equal %i[borrow return], array.map(&:type)
  end

  def test_invalid_sink_is_rejected_at_construction
    assert_raises(ArgumentError) do
      ConnectionPool.new(size: 1, on_event: 42) { Object.new }
    end
  end

  def test_sink_can_be_installed_and_removed_at_runtime
    pool = build_pool(size: 1)
    pool.with { |conn| conn }

    sink = Sink.new
    pool.on_event = sink
    pool.with { |conn| conn }
    assert_equal %i[borrow return], sink.types
    assert_equal sink, pool.on_event

    pool.on_event = nil
    pool.with { |conn| conn }
    assert_equal 2, sink.events.size

    assert_raises(ArgumentError) { pool.on_event = Object.new }
  end

  def test_event_aliases_and_connection_flag
    sink = Sink.new
    pool = build_pool(size: 1, timeout: 0, on_event: sink)
    pool.with { |conn| conn }

    borrow = sink.of(:borrow).first
    assert_equal borrow.pool, borrow.pool_token
    assert_equal borrow.lease, borrow.lease_token
    assert_equal :borrow, borrow.event
    assert_predicate borrow, :connection?

    holder = Thread.new { pool.with { sleep 0.03 } }
    Thread.pass until holder.status == "sleep"
    assert_raises(ConnectionPool::TimeoutError) { pool.checkout }
    holder.join

    timeout = sink.of(:timeout).first
    refute_predicate timeout, :connection?
  end

  def test_sink_receives_events_when_checkin_force_clears_state
    sink = Sink.new
    pool = build_pool(size: 1, on_event: sink)

    pool.checkout
    pool.checkin(force: true)

    assert_equal %i[borrow return], sink.types
    assert_equal sink.of(:borrow).first.lease, sink.of(:return).first.lease
  end

  def test_timeout_event_is_emitted_outside_pool_locks
    seen = []
    pool = nil
    pool = build_pool(size: 1, timeout: 0, on_event: ->(event) { seen << [event.type, pool.idle] })

    holder = Thread.new { pool.with { sleep 0.03 } }
    Thread.pass until holder.status == "sleep"
    assert_raises(ConnectionPool::TimeoutError) { pool.checkout }
    holder.join

    # Reading the pool here would deadlock if the event were emitted while the
    # stack mutex was still held.
    assert_equal [[:borrow, 0], [:timeout, 0], [:return, 1]], seen
  end
end
