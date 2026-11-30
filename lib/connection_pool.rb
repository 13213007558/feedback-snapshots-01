require "timeout"
require_relative "connection_pool/version"

class ConnectionPool
  class Error < ::RuntimeError; end

  class PoolShuttingDownError < ::ConnectionPool::Error; end

  class TimeoutError < ::Timeout::Error; end

  # Raised when a pool is configured to rebuild after fork from an approved
  # factory, but that factory is missing or raises while rebuilding. The pool
  # refuses further checkouts instead of falling back to an inherited
  # connection.
  class ForkRebuildError < ::ConnectionPool::Error; end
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
# - :fork_factory - optional factory used to rebuild this pool after fork. When
#   given, the pool is restricted in child processes: inherited connections are
#   discarded without being closed, and new connections are created only by
#   this factory. The parent process keeps using the original block. If the
#   factory raises, checkout in the child raises ConnectionPool::ForkRebuildError.
# - :fork_rebuild - optional strategy for child processes, per pool:
#   * :restricted (or :factory): only serve connections from +:fork_factory+;
#     refuse checkout if none is configured.
#   * :reload: keep the default auto-reload behavior.
#   * :inherit (or :none): leave inherited connections alone (equivalent to
#     `auto_reload_after_fork: false`).
#   A +:fork_factory+ implies :restricted. Pools with neither option keep the
#   existing behavior.
class ConnectionPool
  # Built once: a Hash literal argument costs a Hash and its keyword copy per call.
  DEFER_INTERRUPTS = {Exception => :never}.freeze
  IMMEDIATE_INTERRUPTS = {Exception => :immediate}.freeze
  private_constant :DEFER_INTERRUPTS, :IMMEDIATE_INTERRUPTS

  def self.wrap(**kwargs, &block)
    Wrapper.new(**kwargs, &block)
  end

  attr_reader :size

  def initialize(timeout: 5, size: 5, auto_reload_after_fork: true, name: nil, fork_factory: nil, fork_rebuild: nil, &block)
    raise ArgumentError, "Connection pool requires a block" unless block_given?

    fork_factory, fork_rebuild = normalize_fork_rebuild(fork_factory, fork_rebuild)
    validate_fork_rebuild!(fork_factory, fork_rebuild)

    @size = Integer(size)
    raise ArgumentError, "Connection pool size cannot be negative" if @size.negative?

    @timeout = Float(timeout)
    @name = name
    @fork_factory = fork_factory
    @fork_restricted = !fork_factory.nil? || fork_rebuild == :restricted || fork_rebuild == :factory
    @fork_reload = if @fork_restricted
      false
    elsif fork_rebuild == :inherit || fork_rebuild == :none
      false
    elsif fork_rebuild == :reload
      true
    else
      auto_reload_after_fork != false
    end
    @available = TimedStack.new(size: @size, &block)
    @key = :"pool-#{@available.object_id}"
    @key_count = :"pool-#{@available.object_id}-count"
    @key_kwargs = :"pool-#{@available.object_id}-kwargs"
    @discard_key = :"pool-#{@available.object_id}-discard"
    INSTANCES[self] = self if (@fork_restricted || @fork_reload) && INSTANCES
  end

  ##
  # The approved factory used to rebuild this pool in child processes, if any.
  attr_reader :fork_factory

  ##
  # Called by ConnectionPool.after_fork in a freshly forked child process.
  #
  # Pools with a per-pool fork strategy rebuild independently: a restricted
  # pool keeps only its approved factory and never touches inherited
  # connections beyond dropping them. Other pools keep the historical
  # auto-reload behavior.
  def after_fork
    if @fork_restricted
      prepare_restricted_child
    elsif @fork_reload
      # We're in after_fork, so we know all other threads are dead.
      # All we need to do is ensure the main thread doesn't have a
      # checked out connection
      checkin(force: true)
      reload do |connection|
        # Unfortunately we don't know what method to call to close the connection,
        # so we try the most common one.
        connection.close if connection.respond_to?(:close)
      end
    end
    nil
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
      ::Thread.current[@key]
    else
      conn = @available.pop(timeout:, **kwargs)
      ::Thread.current[@key] = conn
      ::Thread.current[@key_count] = 1
      ::Thread.current[@key_kwargs] = kwargs
      conn
    end
  end

  def checkin(force: false)
    if ::Thread.current[@key]
      if ::Thread.current[@key_count] == 1 || force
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

  ##
  # True when this pool rebuilds from a per-pool factory after fork rather than
  # the default auto-reload behavior.
  def fork_restricted?
    @fork_restricted
  end

  private

  def normalize_fork_rebuild(factory, strategy)
    # A factory alone means "restricted to this factory"; a strategy alone may
    # still be valid (e.g. :reload or :inherit).
    strategy = strategy&.to_sym
    [factory, strategy]
  end

  def validate_fork_rebuild!(factory, strategy)
    unless factory.nil? || factory.respond_to?(:call)
      raise ArgumentError, "fork_factory must respond to #call"
    end
    return if strategy.nil?
    unless [:reload, :inherit, :none, :restricted, :factory].include?(strategy)
      raise ArgumentError, "unknown fork_rebuild strategy: #{strategy.inspect}"
    end
  end

  # Called in the child process. The inherited connections belong to the
  # parent's sessions, so they are dropped without being closed or returned;
  # the pool starts empty and rebuilds through the approved factory.
  def prepare_restricted_child
    # In after_fork all other threads are gone, but the main thread may still
    # carry a (possibly nested) checkout. Drop it without pushing it back.
    if ::Thread.current[@key]
      ::Thread.current[@key] = nil
      ::Thread.current[@key_count] = nil
      ::Thread.current[@key_kwargs] = nil
      ::Thread.current[@discard_key] = nil
    end

    # The inherited stack still holds connections created by the parent. Drop
    # them before any child checkout can observe them, then switch creation to
    # the approved factory. Without a factory the stack refuses checkout, so
    # other pools in the same child remain usable.
    if @fork_factory
      @available.rebuild(factory: @fork_factory)
    else
      @available.rebuild(failure: ConnectionPool::ForkRebuildError.new("no fork_factory configured"))
    end
  end
end

require_relative "connection_pool/timed_stack"
require_relative "connection_pool/wrapper"
require_relative "connection_pool/fork"
