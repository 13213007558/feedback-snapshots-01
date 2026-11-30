require_relative "helper"

class TestConnectionPool < Minitest::Test
  def teardown
    # wipe the `:INSTANCES` const to avoid cross test contamination
    ConnectionPool.reset_instances
  end

  class NetworkConnection
    SLEEP_TIME = 0.02

    def initialize
      @x = 0
    end

    def pass
      Thread.pass
    end

    def do_something(*_args, increment: 1)
      @x += increment
      sleep 0.02
      @x
    end

    def do_something_with_positional_hash(options)
      @x += options[:increment] || 1
      pass
      @x
    end

    def fast
      @x += 1
    end

    def do_something_with_block
      @x += yield
      pass
      @x
    end

    def respond_to?(method_id, *args)
      method_id == :do_magic || super
    end
  end

  class Recorder
    def initialize
      @calls = []
    end

    attr_reader :calls

    def do_work(label)
      @calls << label
    end
  end

  def use_pool(pool, size)
    Array.new(size) {
      Thread.new do
        pool.with { sleep }
      end
    }.each do |thread|
      Thread.pass until thread.status == "sleep"
    end
  end

  def kill_threads(threads)
    threads.each(&:kill)
    threads.each(&:join)
  end

  def test_basic_multithreaded_usage
    pool_size = 5
    pool = ConnectionPool.new(size: pool_size) { NetworkConnection.new }
    generations = 3

    result = Array.new(pool_size * generations) {
      Thread.new do
        pool.with do |net|
          net.do_something
        end
      end
    }.map(&:value)

    assert_equal((1..generations).cycle(pool_size).sort, result.sort)
  end

  def test_timeout
    pool = ConnectionPool.new(timeout: 0, size: 1) { NetworkConnection.new }
    thread = Thread.new {
      pool.with do |net|
        net.do_something
        sleep 0.01
      end
    }

    Thread.pass while thread.status == "run"

    assert_raises Timeout::Error do
      pool.with { |net| net.do_something }
    end

    thread.join

    pool.with do |conn|
      refute_nil conn
    end
  end

  def test_with
    pool = ConnectionPool.new(timeout: 0, size: 1) { Object.new }

    pool.with do
      Thread.new {
        assert_raises Timeout::Error do
          pool.checkout
        end
      }.join
    end

    assert Thread.new { pool.checkout }.join
  end

  def test_then
    pool = ConnectionPool.new { Object.new }

    assert_equal pool.method(:then), pool.method(:with)
  end

  def test_with_timeout
    pool = ConnectionPool.new(timeout: 0, size: 1) { Object.new }

    assert_raises Timeout::Error do
      Timeout.timeout(0.01) do
        pool.with do |obj|
          assert_equal 0, pool.available
          sleep 0.015
        end
      end
    end
    assert_equal 1, pool.available
    # Timeout.timeout creates a watcher thread and does not provide a way to
    # shut it down so we have to disable maxitest's extra thread paranoia or
    # else it will trigger a test failure.
    skip_maxitest_extra_threads
  end

  def skip_maxitest_extra_threads
    @maxitest_threads_before = Thread.list
  end

  def test_invalid_size
    assert_raises ArgumentError, TypeError do
      ConnectionPool.new(timeout: 0, size: nil) { Object.new }
    end
    assert_raises ArgumentError, TypeError do
      ConnectionPool.new(timeout: 0, size: "") { Object.new }
    end
  end

  def test_handle_interrupt_ensures_checkin
    pool = ConnectionPool.new(timeout: 0, size: 1) { Object.new }
    def pool.checkout(**options)
      sleep 0.015
      super
    end

    action = lambda do
      Timeout.timeout(0.01) do
        pool.with do |obj|
          # Timeout::Error will be triggered by any non-trivial Ruby code
          # executed here since it couldn't be raised during checkout.
          # It looks like setting a local variable does not trigger
          # the Timeout check in MRI 2.2.1.
          obj.tap { obj.hash }
        end
      end
    end

    assert_raises Timeout::Error, &action
    assert_equal 1, pool.available
  end

  def test_explicit_return
    pool = ConnectionPool.new(timeout: 0, size: 1) {
      mock = Minitest::Mock.new
      def mock.disconnect!
        raise "should not disconnect upon explicit return"
      end

      mock
    }

    pool.with do |conn|
      return true
    end
  end

  def test_with_timeout_override
    pool = ConnectionPool.new(timeout: 0, size: 1) { NetworkConnection.new }

    t = Thread.new {
      pool.with do |net|
        net.do_something
        sleep 0.01
      end
    }

    Thread.pass while t.status == "run"

    assert_raises Timeout::Error do
      pool.with { |net| net.do_something }
    end

    pool.with(timeout: 2 * NetworkConnection::SLEEP_TIME) do |conn|
      refute_nil conn
    end
  end

  def test_with_options
    pool = ConnectionPool.new(timeout: 0, size: 1) { Object.new }
    stack = pool.instance_variable_get(:@available)

    def stack.connection_stored?(opts)
      raise opts.to_s
    end

    options = {foo: 123}
    e = assert_raises do
      pool.with(**options) {}
    end

    assert_equal e.message, options.to_s
  end

  def test_with_options_on_checkin
    pool = ConnectionPool.new(timeout: 0, size: 1) { Object.new }
    stack = pool.instance_variable_get(:@available)
    stored_options = []

    stack.define_singleton_method(:store_connection) do |connection, **options|
      stored_options << options
      super(connection, **options)
    end

    pool.with(role: :replica) do
      pool.with(role: :primary) {}
    end

    assert_equal [{role: :replica}], stored_options
  end

  def test_checkin
    pool = ConnectionPool.new(timeout: 0, size: 1) { NetworkConnection.new }
    conn = pool.checkout

    Thread.new {
      assert_raises Timeout::Error do
        pool.checkout
      end
    }.join

    pool.checkin

    assert_same conn, Thread.new { pool.checkout }.value
  end

  def test_discard
    pool = ConnectionPool.new(timeout: 0, size: 1) { NetworkConnection.new }
    pool.checkout

    Thread.new {
      assert_raises Timeout::Error do
        pool.checkout
      end
    }.join

    pool.discard_current_connection
    pool.checkin

    assert_equal 1, pool.size
    assert_equal 0, pool.idle
    assert_equal 1, pool.available
  end

  def test_discard_with_argument
    pool = ConnectionPool.new(timeout: 0, size: 1) { NetworkConnection.new }
    pool.checkout

    Thread.new {
      assert_raises Timeout::Error do
        pool.checkout
      end
    }.join

    pool.discard_current_connection { |conn| assert_kind_of NetworkConnection, conn }
    pool.checkin

    assert_equal 1, pool.size
    assert_equal 0, pool.idle
    assert_equal 1, pool.available
  end

  def test_discard_with_argument_and_error
    pool = ConnectionPool.new(timeout: 0, size: 1) { NetworkConnection.new }
    pool.checkout

    Thread.new {
      assert_raises Timeout::Error do
        pool.checkout
      end
    }.join

    pool.discard_current_connection { |conn| raise "boom" }
    pool.checkin

    assert_equal 1, pool.size
    assert_equal 0, pool.idle
    assert_equal 1, pool.available
  end

  def test_returns_value
    pool = ConnectionPool.new(timeout: 0, size: 1) { Object.new }
    assert_equal 1, pool.with { |o| 1 }
  end

  def test_checkin_never_checkout
    pool = ConnectionPool.new(timeout: 0, size: 1) { Object.new }

    e = assert_raises(ConnectionPool::Error) { pool.checkin }
    assert_equal "no connections are checked out", e.message
  end

  def test_checkin_no_current_checkout
    pool = ConnectionPool.new(timeout: 0, size: 1) { Object.new }

    pool.checkout
    pool.checkin

    assert_raises ConnectionPool::Error do
      pool.checkin
    end
  end

  def test_checkin_twice
    pool = ConnectionPool.new(timeout: 0, size: 1) { Object.new }

    pool.checkout
    pool.checkout

    pool.checkin

    Thread.new {
      assert_raises Timeout::Error do
        pool.checkout
      end
    }.join

    pool.checkin

    assert Thread.new { pool.checkout }.join
  end

  def test_checkout
    pool = ConnectionPool.new(size: 1) { NetworkConnection.new }

    conn = pool.checkout

    assert_kind_of NetworkConnection, conn

    assert_same conn, pool.checkout
  end

  def test_checkout_multithread
    pool = ConnectionPool.new(size: 2) { NetworkConnection.new }
    conn = pool.checkout

    t = Thread.new {
      pool.checkout
    }

    refute_same conn, t.value
  end

  def test_checkout_timeout
    pool = ConnectionPool.new(timeout: 0, size: 0) { Object.new }

    assert_raises Timeout::Error do
      pool.checkout
    end
  end

  def test_checkout_timeout_override
    pool = ConnectionPool.new(timeout: 0, size: 1) { NetworkConnection.new }

    thread = Thread.new {
      pool.with do |net|
        net.do_something
        sleep 0.01
      end
    }

    Thread.pass while thread.status == "run"

    assert_raises Timeout::Error do
      pool.checkout
    end

    assert pool.checkout(timeout: 2 * NetworkConnection::SLEEP_TIME)
  end

  def test_passthru
    pool = ConnectionPool.wrap(timeout: 2 * NetworkConnection::SLEEP_TIME, size: 1) { NetworkConnection.new }
    assert_equal 1, pool.do_something
    assert_equal 2, pool.do_something
    assert_equal 5, pool.do_something_with_block { 3 }
    assert_equal 6, pool.with { |net| net.fast }
    assert_equal 8, pool.do_something(increment: 2)
    assert_equal 10, pool.do_something_with_positional_hash({:increment => 2, :symbol_key => 3, "string_key" => 4})
  end

  def test_passthru_respond_to
    pool = ConnectionPool.wrap(timeout: 2 * NetworkConnection::SLEEP_TIME, size: 1) { NetworkConnection.new }
    assert pool.respond_to?(:with)
    assert pool.respond_to?(:do_something)
    assert pool.respond_to?(:do_magic)
    refute pool.respond_to?(:do_lots_of_magic)
  end

  def test_return_value
    pool = ConnectionPool.new(timeout: 2 * NetworkConnection::SLEEP_TIME, size: 1) { NetworkConnection.new }
    result = pool.with { |net|
      net.fast
    }
    assert_equal 1, result
  end

  def test_heavy_threading
    pool = ConnectionPool.new(timeout: 0.5, size: 3) { NetworkConnection.new }

    threads = Array.new(20) {
      Thread.new do
        pool.with do |net|
          sleep 0.01
        end
      end
    }

    threads.map { |thread| thread.join }
  end

  def test_reuses_objects_when_pool_not_saturated
    pool = ConnectionPool.new(size: 5) { NetworkConnection.new }

    ids = 10.times.map {
      pool.with { |c| c.object_id }
    }

    assert_equal 1, ids.uniq.size
  end

  def test_nested_checkout
    recorder = Recorder.new
    pool = ConnectionPool.new(size: 1) { recorder }
    pool.with do |r_outer|
      @other = Thread.new { |t|
        pool.with do |r_other|
          r_other.do_work("other")
        end
      }

      pool.with do |r_inner|
        r_inner.do_work("inner")
      end

      Thread.pass

      r_outer.do_work("outer")
    end

    @other.join

    assert_equal ["inner", "outer", "other"], recorder.calls
  end

  def test_nested_discard
    recorder = Recorder.new
    pool = ConnectionPool.new(size: 1, timeout: 0.01) { {recorder: recorder} }
    pool.with do |r_outer|
      @other = Thread.new { |t|
        pool.with do |r_other|
          r_other[:recorder].do_work("other")
        end
      }

      pool.with do |r_inner|
        @inner = r_inner
        r_inner[:recorder].do_work("inner")
        pool.discard_current_connection
      end

      Thread.pass

      r_outer[:recorder].do_work("outer")
    end

    @other.join

    assert_equal ["inner", "outer", "other"], recorder.calls
    refute_same @inner, pool.checkout
  end

  def test_shutdown_is_executed_for_all_connections
    recorders = []

    pool = ConnectionPool.new(size: 3) {
      Recorder.new.tap { |r| recorders << r }
    }

    threads = use_pool pool, 3

    pool.shutdown do |recorder|
      recorder.do_work("shutdown")
    end

    kill_threads(threads)

    assert_equal %w[shutdown shutdown shutdown], recorders.map { |r| r.calls }.flatten
  end

  def test_checkout_after_reload_cannot_create_new_connections_beyond_size
    pool = ConnectionPool.new(size: 1, name: "bob") { Object.new }
    threads = use_pool pool, 1
    pool.reload {}
    assert_raises ConnectionPool::TimeoutError do
      pool.checkout(timeout: 0)
    end
  ensure
    kill_threads(threads) if threads
  end

  def test_raises_error_after_shutting_down
    pool = ConnectionPool.new(size: 1) { true }

    pool.shutdown {}

    assert_raises ConnectionPool::PoolShuttingDownError do
      pool.checkout
    end
  end

  def test_runs_shutdown_block_asynchronously_if_connection_was_in_use
    recorders = []

    pool = ConnectionPool.new(size: 3) {
      Recorder.new.tap { |r| recorders << r }
    }

    threads = use_pool pool, 2

    pool.checkout

    pool.shutdown do |recorder|
      recorder.do_work("shutdown")
    end

    kill_threads(threads)

    assert_equal [["shutdown"], ["shutdown"], []], recorders.map { |r| r.calls }

    pool.checkin

    assert_equal [["shutdown"], ["shutdown"], ["shutdown"]], recorders.map { |r| r.calls }
  end

  def test_raises_an_error_if_shutdown_is_called_without_a_block
    pool = ConnectionPool.new(size: 1) {}

    assert_raises ArgumentError do
      pool.shutdown
    end
  end

  def test_shutdown_is_executed_for_all_connections_in_wrapped_pool
    recorders = []

    wrapper = ConnectionPool::Wrapper.new(size: 3) {
      Recorder.new.tap { |r| recorders << r }
    }

    threads = use_pool wrapper, 3

    wrapper.pool_shutdown do |recorder|
      recorder.do_work("shutdown")
    end

    kill_threads(threads)

    assert_equal [["shutdown"]] * 3, recorders.map { |r| r.calls }
  end

  def test_reap_removes_idle_connections
    recorders = []
    pool = ConnectionPool.new(size: 1) do
      Recorder.new.tap { |r| recorders << r }
    end

    pool.with { |conn| conn }

    assert_equal 1, pool.idle

    pool.reap(idle_seconds: 0) { |recorder| recorder.do_work("reap") }

    assert_equal 0, pool.idle
    assert_equal [["reap"]], recorders.map(&:calls)
  end

  def test_reap_removes_all_idle_connections
    recorders = []
    pool = ConnectionPool.new(size: 3) do
      Recorder.new.tap { |r| recorders << r }
    end
    threads = use_pool(pool, 3)
    kill_threads(threads)

    assert_equal 3, pool.idle

    pool.reap(idle_seconds: 0) { |recorder| recorder.do_work("reap") }

    assert_equal 0, pool.idle
    assert_equal [["reap"]] * 3, recorders.map(&:calls)
  end

  def test_reap_does_not_remove_connections_if_outside_idle_time
    pool = ConnectionPool.new(size: 1) { Object.new }

    pool.with { |conn| conn }

    pool.reap(idle_seconds: 1000) { |conn| flunk "should not reap active connection" }
  end

  def test_idle_returns_number_of_idle_connections
    pool = ConnectionPool.new(size: 1) { Object.new }

    assert_equal 0, pool.idle

    pool.checkout

    assert_equal 0, pool.idle

    pool.checkin

    assert_equal 1, pool.idle
  end

  def test_idle_with_multiple_connections
    pool = ConnectionPool.new(size: 3) { Object.new }

    assert_equal 0, pool.idle

    threads = use_pool(pool, 3)

    assert_equal 0, pool.idle

    kill_threads(threads)

    assert_equal 3, pool.idle
  end

  def test_reap_raises_error_after_shutting_down
    pool = ConnectionPool.new(size: 1) { true }

    pool.shutdown {}

    assert_raises ConnectionPool::PoolShuttingDownError do
      pool.reap(idle_seconds: 0) {}
    end
  end

  def test_wrapper_wrapped_pool
    wrapper = ConnectionPool::Wrapper.new { NetworkConnection.new }
    assert_equal ConnectionPool, wrapper.wrapped_pool.class
  end

  def test_wrapper_method_missing
    wrapper = ConnectionPool::Wrapper.new { NetworkConnection.new }

    assert_equal 1, wrapper.fast
  end

  def test_wrapper_respond_to_eh
    wrapper = ConnectionPool::Wrapper.new { NetworkConnection.new }

    assert_respond_to wrapper, :with

    assert_respond_to wrapper, :fast
    refute_respond_to wrapper, :"nonexistent method"
  end

  def test_wrapper_with
    wrapper = ConnectionPool::Wrapper.new(timeout: 0, size: 1) { Object.new }

    wrapper.with do
      Thread.new {
        assert_raises Timeout::Error do
          wrapper.with { flunk "connection checked out :(" }
        end
        assert_raises Timeout::Error do
          wrapper.with(timeout: 0.1) { flunk "connection checked out :(" }
        end
      }.join
    end

    assert Thread.new { wrapper.with {} }.join
  end

  class ConnWithEval
    def eval(arg)
      "eval'ed #{arg}"
    end
  end

  def test_wrapper_kernel_methods
    wrapper = ConnectionPool::Wrapper.new(timeout: 0, size: 1) { ConnWithEval.new }

    assert_equal "eval'ed 1", wrapper.eval(1)
  end

  def test_wrapper_with_connection_pool
    recorder = Recorder.new
    pool = ConnectionPool.new(size: 1) { recorder }
    wrapper = ConnectionPool::Wrapper.new(pool: pool)

    pool.with { |r| r.do_work("with") }
    wrapper.do_work("wrapped")

    assert_equal ["with", "wrapped"], recorder.calls
  end

  def test_stats_without_active_connection
    pool = ConnectionPool.new(size: 2) { NetworkConnection.new }

    assert_equal(2, pool.size)
    assert_equal(2, pool.available)
  end

  def test_stats_with_active_connection
    pool = ConnectionPool.new(size: 2) { NetworkConnection.new }

    pool.with do
      assert_equal(1, pool.available)
    end
  end

  def test_stats_with_string_size
    pool = ConnectionPool.new(size: "2") { NetworkConnection.new }

    pool.with do
      assert_equal(2, pool.size)
      assert_equal(1, pool.available)
    end
  end

  def test_after_fork_callback
    skip("MRI feature") unless Process.respond_to?(:fork)
    GC.start # cleanup instances created by other tests

    pool = ConnectionPool.new(size: 2, auto_reload_after_fork: true) { NetworkConnection.new }
    prefork_connection = pool.with { |c| c }
    assert_equal(prefork_connection, pool.with { |c| c })
    ConnectionPool.after_fork
    refute_equal(prefork_connection, pool.with { |c| c })
  end

  def test_after_fork_callback_being_skipped
    skip("MRI feature") unless Process.respond_to?(:fork)
    GC.start # cleanup instances created by other tests

    pool = ConnectionPool.new(size: 2, auto_reload_after_fork: false) { NetworkConnection.new }
    prefork_connection = pool.with { |c| c }
    assert_equal(prefork_connection, pool.with { |c| c })
    ConnectionPool.after_fork
    assert_equal(prefork_connection, pool.with { |c| c })
  end

  def test_after_fork_callback_checkin
    skip("MRI feature") unless Process.respond_to?(:fork)
    GC.start # cleanup instances created by other tests

    pool = ConnectionPool.new(size: 2, auto_reload_after_fork: true) { NetworkConnection.new }
    prefork_connection = pool.checkout
    assert_equal(prefork_connection, pool.checkout)
    ConnectionPool.after_fork
    refute_equal(prefork_connection, pool.checkout)
  end

  def test_automatic_after_fork_callback
    skip("MRI 3.1 feature") unless Process.respond_to?(:_fork)
    GC.start # cleanup instances created by other tests

    pool = ConnectionPool.new(size: 2, auto_reload_after_fork: true) { NetworkConnection.new }
    prefork_connection = pool.with { |c| c }
    assert_equal(prefork_connection, pool.with { |c| c })
    pid = fork do
      refute_equal(prefork_connection, pool.with { |c| c })
      exit!(0)
    end
    assert_equal(prefork_connection, pool.with { |c| c })
    _, status = Process.waitpid2(pid)
    assert_predicate(status, :success?)
  end

  # Fake connection carrying the PID that created it, so a test can prove a
  # connection was created in the child rather than inherited from the parent.
  # The label is a per-process allocation counter so identities are meaningful
  # even across a fork, where object_ids are not comparable.
  class ForkConnection
    @@sequence = 0

    attr_reader :pid, :label

    def initialize(pid)
      @pid = pid
      @label = "#{pid}:#{@@sequence += 1}"
    end

    def close
      @closed = true
    end

    def closed?
      @closed == true
    end
  end

  # Runs +block+ in a forked child and returns [status, child_pid, value].
  # The child always exits, so this does not run TestCase teardown twice.
  def fork_capture
    reader, writer = IO.pipe
    pid = fork do
      reader.close
      begin
        writer.write(Marshal.dump([:ok, Process.pid, yield]))
      rescue => error
        writer.write(Marshal.dump([:error, error.class.name, error.message]))
      ensure
        writer.close
        exit!(0)
      end
    end
    writer.close
    payload = reader.read
    reader.close
    _, status = Process.waitpid2(pid)
    assert_predicate(status, :success?)
    Marshal.load(payload)
  end

  def test_fork_factory_rebuilds_restricted_pools_per_pool_and_keeps_parent_intact
    skip("MRI feature") unless Process.respond_to?(:fork)
    GC.start # cleanup instances created by other tests

    parent_pid = Process.pid
    read_created = []
    write_created = []

    read_pool = ConnectionPool.new(size: 1, fork_factory: -> { ForkConnection.new(Process.pid).tap { |c| read_created << c } }) {
      ForkConnection.new(Process.pid).tap { |c| read_created << c }
    }
    # The write pool is restricted but has no approved factory; it must refuse
    # checkout in the child and never hand over the inherited parent connection.
    write_pool = ConnectionPool.new(size: 1, fork_rebuild: :restricted) {
      ForkConnection.new(Process.pid).tap { |c| write_created << c }
    }

    parent_inner = nil

    # Parent holds a nested borrow across the fork. The outer connection stays
    # checked out while the inner one is also checked out by the same thread.
    read_pool.with do |outer|
      parent_inner = read_pool.checkout
      assert_same outer, parent_inner

      result = fork_capture do
        first = read_pool.with { |c| [c.label, c.pid] }
        write_error = begin
          write_pool.with { |c| c }
          nil
        rescue ConnectionPool::ForkRebuildError => error
          [error.class.name, error.message]
        end
        [first, write_error]
      end

      status, child_pid, payload = result
      assert_equal :ok, status, result.inspect
      first_borrow, write_error = payload
      # The child's first borrow is a new connection created by the approved
      # factory in the child, not the inherited parent connection.
      refute_equal parent_inner.label, first_borrow.first
      refute_equal parent_pid, first_borrow.last
      assert_equal child_pid, first_borrow.last
      # The pool without an approved factory refuses checkout in the child.
      assert_equal "ConnectionPool::ForkRebuildError", write_error.first
    end
    read_pool.checkin # finish the parent's outer borrow

    # The inherited parent connection was never used by the child, so the
    # parent can finish its outer borrow and borrow again with its own factory.
    assert_same parent_inner, read_pool.with { |c| c }
    assert_equal [parent_pid], read_created.map(&:pid).uniq
    assert_empty write_created.select { |c| c.pid != parent_pid }

    # The parent's pool is still fully usable after the child cleaned up.
    assert_equal parent_pid, write_pool.with { |c| c.pid }
  end

  def test_fork_factory_failure_isolated_to_its_pool
    skip("MRI feature") unless Process.respond_to?(:fork)
    GC.start # cleanup instances created by other tests

    healthy = ConnectionPool.new(size: 1, fork_factory: -> { ForkConnection.new(Process.pid) }) {
      ForkConnection.new(Process.pid)
    }
    failing = ConnectionPool.new(size: 1, fork_factory: -> { raise "no route to write db" }) {
      ForkConnection.new(Process.pid)
    }
    failing.checkout # parent creates and holds an inherited connection before fork

    result = fork_capture do
      healthy_conn = healthy.with { |c| c.pid }
      first_failure = begin
        failing.with { |c| c.pid }
        nil
      rescue ConnectionPool::ForkRebuildError => error
        error.message
      end
      # A second borrow raises the recorded failure instead of retrying and
      # never falls back to the inherited connection.
      second_failure = begin
        failing.with { |c| c.pid }
        nil
      rescue ConnectionPool::ForkRebuildError => error
        error.message
      end
      [healthy_conn, first_failure, second_failure]
    end

    status, child_pid, payload = result
    assert_equal :ok, status, result.inspect
    healthy_pid, first_failure, second_failure = payload
    assert_equal child_pid, healthy_pid
    assert_match(/no route to write db/, first_failure)
    assert_equal first_failure, second_failure

    # The parent's failing pool keeps its original factory and connection.
    failing.checkin
    assert_equal Process.pid, failing.with { |c| c.pid }
  end

  def test_fork_factory_missing_in_child_refuses_without_affecting_other_pools
    skip("MRI feature") unless Process.respond_to?(:fork)
    GC.start # cleanup instances created by other tests

    unrestricted = ConnectionPool.new(size: 1) { ForkConnection.new(Process.pid) }
    restricted_unsupported = ConnectionPool.new(size: 1, fork_rebuild: :restricted) { ForkConnection.new(Process.pid) }
    unrestricted.checkout
    restricted_unsupported.checkout

    result = fork_capture do
      served = unrestricted.with { |c| c.pid }
      refused = begin
        restricted_unsupported.with { |c| c.pid }
        nil
      rescue ConnectionPool::ForkRebuildError => error
        error.message
      end
      [served, refused]
    end

    status, _child_pid, payload = result
    assert_equal :ok, status, result.inspect
    served_pid, refused = payload
    # auto_reload rebuilds the unrestricted pool's connection in the child,
    # while the restricted pool without a factory refuses checkout.
    refute_equal Process.pid, served_pid
    assert_match(/no fork_factory configured/, refused)

    unrestricted.checkin
    restricted_unsupported.checkin
    assert_equal Process.pid, unrestricted.with { |c| c.pid }
  end

  def test_fork_strategy_is_per_pool_and_keeps_legacy_behavior_without_it
    skip("MRI feature") unless Process.respond_to?(:fork)
    GC.start # cleanup instances created by other tests

    parent_pid = Process.pid
    legacy = ConnectionPool.new(size: 1, auto_reload_after_fork: true) { ForkConnection.new(Process.pid) }
    inherited = ConnectionPool.new(size: 1, auto_reload_after_fork: false) { ForkConnection.new(Process.pid) }
    legacy_conn = legacy.checkout
    inherited_conn = inherited.checkout

    result = fork_capture do
      # Unmodified pools keep the existing behavior: auto_reload replaces the
      # inherited connection with a child-created one, auto_reload: false hands
      # the inherited parent connection back unchanged.
      [legacy.with { |c| c.pid }, inherited.with { |c| c.pid }]
    end

    status, child_pid, payload = result
    assert_equal :ok, status, result.inspect
    legacy_child_pid, inherited_child_pid = payload
    assert_equal child_pid, legacy_child_pid
    assert_equal parent_pid, inherited_child_pid
    assert_equal parent_pid, legacy_conn.pid
    assert_equal parent_pid, inherited_conn.pid
  end

  def test_fork_factory_option_validation
    assert_raises(ArgumentError) {
      ConnectionPool.new(size: 1, fork_factory: :not_callable) { Object.new }
    }
    assert_raises(ArgumentError) {
      ConnectionPool.new(size: 1, fork_rebuild: :bogus) { Object.new }
    }
  end

  def test_restricted_child_drops_nested_inherited_checkouts_without_returning_them
    skip("MRI feature") unless Process.respond_to?(:fork)
    GC.start # cleanup instances created by other tests

    parent_pid = Process.pid
    pool = ConnectionPool.new(size: 2, fork_factory: -> { ForkConnection.new(Process.pid) }) {
      ForkConnection.new(Process.pid)
    }

    # Two nested checkouts held by the parent at fork time. The child must not
    # push either inherited connection back; it rebuilds from its factory.
    outer = pool.checkout
    refute_nil outer
    nested = pool.checkout
    assert_same outer, nested

    result = fork_capture do
      pool.with { |c| c.pid }
    end
    status, child_pid, served_pid = result
    assert_equal :ok, status, result.inspect
    assert_equal child_pid, served_pid

    # The parent's own nested checkout is untouched and can be closed normally.
    pool.checkin
    pool.checkin
    assert_equal parent_pid, pool.with { |c| c.pid }
  end

  def test_restricted_child_cleanup_only_closes_child_owned_connections
    skip("MRI feature") unless Process.respond_to?(:fork)
    GC.start # cleanup instances created by other tests

    parent_pid = Process.pid
    closed_in_parent = []
    pool = ConnectionPool.new(size: 2, fork_factory: -> { ForkConnection.new(Process.pid) }) {
      ForkConnection.new(Process.pid).tap { |c| c.define_singleton_method(:close) { closed_in_parent << c } }
    }
    parent_conn = pool.checkout

    result = fork_capture do
      child_conn = pool.with { |c| c }
      closed = []
      pool.shutdown { |c| closed << c.pid }
      [child_conn.pid, closed]
    end
    status, child_pid, payload = result
    assert_equal :ok, status, result.inspect
    child_conn_pid, closed_pids = payload
    assert_equal child_pid, child_conn_pid
    assert_equal [child_pid], closed_pids

    # The parent's connection was never closed by the child's cleanup.
    assert_empty closed_in_parent
    pool.checkin
    assert_equal parent_pid, pool.with { |c| c.pid }
  end

  def test_ractors_pool_usage
    begin
      Ractor
    rescue NameError
      skip("Ractor not available")
    end

    silence_warnings do
      obj = "mike"
      r = Ractor.new(obj) do |copy|
        # verify we can create a pool in a Ractor and that we can
        pool = ConnectionPool.new(auto_reload_after_fork: false) { copy }
        checkedout = nil
        pool.with { |y| checkedout = y }
        checkedout
      end

      result = (RUBY_VERSION < "4") ? r.take : r.value
      assert_equal obj, result # same string but different String instance
      refute_equal obj.object_id, result.object_id # was copied across Ractor boundary
    end
  end
end
