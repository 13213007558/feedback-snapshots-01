require "securerandom"
require "timeout"
require_relative "connection_pool/version"

class ConnectionPool
  class Error < ::RuntimeError; end

  class PoolShuttingDownError < ::ConnectionPool::Error; end

  class TimeoutError < ::Timeout::Error; end

  # The immutable payload delivered to an :on_event sink.
  #
  # It intentionally carries no connection object, no inspect output and no
  # exception object: only what a shared audit stream needs to correlate a
  # lease. #pool is a token for one pool for as long as it lives, #lease is a
  # token for one checkout of one connection, and #seq orders the events
  # emitted by this process for this pool.
  #
  # A borrow event is emitted for every successful checkout, including a
  # nested one; #depth counts the outstanding borrows of this lease after the
  # event, so the outermost borrow is 1 and a nested one is 2. A return event
  # is emitted only for the final checkin of that lease, with depth 0. A
  # timeout event has no lease and no connection because no connection was
  # handed out; #timeout is the wait limit that expired.
  LeaseEvent = ::Data.define(:pool, :lease, :type, :seq, :depth, :timeout) do
    # Readable aliases for sinks that key on a single name.
    alias_method :pool_token, :pool
    alias_method :lease_token, :lease
    alias_method :event, :type

    def borrow?
      type == :borrow
    end

    def return?
      type == :return
    end

    def timeout?
      type == :timeout
    end

    # A timeout is the only event without an outstanding lease.
    def connection?
      !timeout?
    end
  end
end

# Generic connection pool class for sharing a limited number of objects or network connections
# among many threads.  Note: pool elements are lazily created.
#
# Example usage with block (faster):
#
#    @pool = ConnectionPool.new { Redis.new }
#    @pool.with do |redis|
#      redis.lpop('my-list') if redis.llen('my-list') > 0
#    end
#
# Using optional timeout override (for that single invocation)
#
#    @pool.with(timeout: 2.0) do |redis|
#      redis.lpop('my-list') if redis.llen('my-list') > 0
#    end
#
# Example usage replacing an existing connection (slower):
#
#    $redis = ConnectionPool.wrap { Redis.new }
#
#    def do_work
#      $redis.lpop('my-list') if $redis.llen('my-list') > 0
#    end
#
# Accepts the following options:
# - :size - number of connections to pool, defaults to 5
# - :timeout - amount of time to wait for a connection if none currently available, defaults to 5 seconds
# - :auto_reload_after_fork - automatically drop all connections after fork, defaults to true
# - :on_event - optional sink for anonymous lease audit events, defaults to nil
#
class ConnectionPool
  # Built once: a Hash literal argument costs a Hash and its keyword copy per call.
  DEFER_INTERRUPTS = {Exception => :never}.freeze
  IMMEDIATE_INTERRUPTS = {Exception => :immediate}.freeze
  private_constant :DEFER_INTERRUPTS, :IMMEDIATE_INTERRUPTS

  def self.wrap(**kwargs, &block)
    Wrapper.new(**kwargs, &block)
  end

  attr_reader :size

  # The current audit sink, if any.
  def on_event
    @event_sink
  end

  def initialize(timeout: 5, size: 5, auto_reload_after_fork: true, name: nil, on_event: nil, &block)
    raise ArgumentError, "Connection pool requires a block" unless block_given?

    @size = Integer(size)
    raise ArgumentError, "Connection pool size cannot be negative" if @size.negative?

    @timeout = Float(timeout)
    @available = TimedStack.new(size: @size, &block)
    @key = :"pool-#{@available.object_id}"
    @key_count = :"pool-#{@available.object_id}-count"
    @key_kwargs = :"pool-#{@available.object_id}-kwargs"
    @key_lease = :"pool-#{@available.object_id}-lease"
    @discard_key = :"pool-#{@available.object_id}-discard"
    @event_sink = nil
    @event_seq = 0
    @event_lock = nil
    @event_pool_token = nil
    self.on_event = on_event unless on_event.nil?
    INSTANCES[self] = self if auto_reload_after_fork && INSTANCES
  end

  # Replaces the audit sink (or disables events with nil). A sink may be a
  # callable, an object responding to #record, or an Array to append to.
  def on_event=(sink)
    unless sink.nil? || sink.respond_to?(:call) || sink.respond_to?(:record) || sink.is_a?(::Array)
      raise ArgumentError, "on_event must respond to #call, #record, or be an Array"
    end

    @event_lock ||= Thread::Mutex.new
    @event_sink = sink
    sink
  end

  def with(**kwargs)
    # We need to manage exception handling manually here in order
    # to work correctly with `Timeout.timeout` and `Thread#raise`.
    # Otherwise an interrupted Thread can leak connections.
    Thread.handle_interrupt(DEFER_INTERRUPTS) do
      conn = checkout(**kwargs)
      begin
        Thread.handle_interrupt(IMMEDIATE_INTERRUPTS) do
          yield conn
        end
      ensure
        checkin
      end
    end
  end
  alias_method :then, :with

  ##
  # Marks the current thread's checked-out connection for discard.
  #
  # When a connection is marked for discard, it will not be returned to the pool
  # when checked in. Instead, the connection will be discarded.
  # This is useful when a connection has become invalid or corrupted
  # and should not be reused.
  #
  # Takes an optional block that will be called with the connection to be discarded.
  # The block should perform any necessary clean-up on the connection.
  #
  # @yield [conn]
  # @yieldparam conn [Object] The connection to be discarded.
  # @yieldreturn [void]
  #
  #
  # Note: This only affects the connection currently checked out by the calling thread.
  # The connection will be discarded when +checkin+ is called.
  #
  # @return [void]
  #
  # @example
  #   pool.with do |conn|
  #     begin
  #       conn.execute("SELECT 1")
  #     rescue SomeConnectionError
  #       pool.discard_current_connection  # Mark connection as bad
  #       raise
  #     end
  #   end
  def discard_current_connection(&block)
    ::Thread.current[@discard_key] = block || proc { |conn| conn }
  end

  def checkout(timeout: @timeout, **kwargs)
    if ::Thread.current[@key]
      ::Thread.current[@key_count] += 1
      emit_lease_event(:borrow, lease: ::Thread.current[@key_lease],
        depth: ::Thread.current[@key_count])
      ::Thread.current[@key]
    else
      timed_out = false
      conn = @available.pop(timeout:, **kwargs) do
        timed_out = true
        emit_lease_event(:timeout, lease: nil, depth: 0, timeout: timeout)
      end

      return nil if timed_out

      lease = SecureRandom.uuid.freeze
      ::Thread.current[@key] = conn
      ::Thread.current[@key_count] = 1
      ::Thread.current[@key_kwargs] = kwargs
      ::Thread.current[@key_lease] = lease
      emit_lease_event(:borrow, lease: lease, depth: 1)
      conn
    end
  end

  def checkin(force: false)
    if ::Thread.current[@key]
      if ::Thread.current[@key_count] == 1 || force
        lease = ::Thread.current[@key_lease]
        begin
          if ::Thread.current[@discard_key]
            begin
              @available.decrement_created
              ::Thread.current[@discard_key].call(::Thread.current[@key])
            rescue
              nil
            ensure
              ::Thread.current[@discard_key] = nil
            end
          else
            @available.push(::Thread.current[@key], **::Thread.current[@key_kwargs])
          end
        ensure
          ::Thread.current[@key] = nil
          ::Thread.current[@key_count] = nil
          ::Thread.current[@key_kwargs] = nil
          ::Thread.current[@key_lease] = nil
          emit_lease_event(:return, lease: lease, depth: 0)
        end
      else
        ::Thread.current[@key_count] -= 1
      end
    elsif !force
      raise ConnectionPool::Error, "no connections are checked out"
    end

    nil
  end

  ##
  # Shuts down the ConnectionPool by passing each connection to +block+ and
  # then removing it from the pool. Attempting to checkout a connection after
  # shutdown will raise +ConnectionPool::PoolShuttingDownError+.
  def shutdown(&block)
    @available.shutdown(&block)
  end

  ##
  # Reloads the ConnectionPool by passing each connection to +block+ and then
  # removing it the pool. Subsequent checkouts will create new connections as
  # needed.
  def reload(&block)
    @available.shutdown(reload: true, &block)
  end

  ## Reaps idle connections that have been idle for over +idle_seconds+.
  # +idle_seconds+ defaults to 60.
  def reap(idle_seconds: 60, &block)
    @available.reap(idle_seconds:, &block)
  end

  # Number of pool entries available for checkout at this instant.
  def available
    @available.length
  end

  # Number of pool entries created and idle in the pool.
  def idle
    @available.idle
  end

  private

  # Emits one anonymous audit event. A broken sink must never change the
  # outcome of a borrow or return, so every exception it raises is swallowed
  # the same way `discard_current_connection` cleanup failures are. The sink is
  # called outside the pool's locks; #seq lets a shared stream order events.
  def emit_lease_event(type, lease:, depth:, timeout: nil)
    sink = @event_sink
    return unless sink

    seq = @event_lock.synchronize { @event_seq += 1 }
    event = LeaseEvent.new(pool: (@event_pool_token ||= SecureRandom.uuid.freeze),
      lease: lease, type: type, seq: seq, depth: depth, timeout: timeout)
    deliver_event(sink, event)
    nil
  end

  # Accepts a callable, an object exposing #record (the convention used by
  # surrounding audit helpers), or an Array to append to.
  def deliver_event(sink, event)
    if sink.respond_to?(:call)
      sink.call(event)
    elsif sink.respond_to?(:record)
      sink.record(event)
    elsif sink.is_a?(::Array)
      sink << event
    end
  rescue StandardError
    nil
  end
end

require_relative "connection_pool/timed_stack"
require_relative "connection_pool/wrapper"
require_relative "connection_pool/fork"
