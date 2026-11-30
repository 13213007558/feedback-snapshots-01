##
# The TimedStack manages a pool of homogeneous connections (or any resource
# you wish to manage). Connections are created lazily up to a given maximum
# number.
#
# Examples:
#
#    ts = TimedStack.new(size: 1) { MyConnection.new }
#
#    # fetch a connection
#    conn = ts.pop
#
#    # return a connection
#    ts.push conn
#
#    conn = ts.pop
#    ts.pop timeout: 5
#    #=> raises ConnectionPool::TimeoutError after 5 seconds
class ConnectionPool::TimedStack
  attr_reader :max

  ##
  # Creates a new pool with +size+ connections that are created from the given
  # +block+.
  def initialize(size: 0, &block)
    @create_block = block
    @created = 0
    @que = []
    # Maps each live connection's object_id to the generation it was created
    # in. Keyed by object_id so the pool never calls `hash`/`eql?` on the
    # connection objects themselves. Connections belonging to a retired
    # generation are closed on their final checkin instead of being reused.
    @generations = {}
    # Close block registered for each retired generation, keyed by generation
    # id, so connections returned after a reload are still closed correctly.
    @retirement_blocks = {}
    @generation = 0
    @max = size
    @mutex = Thread::Mutex.new
    @resource = Thread::ConditionVariable.new
    @shutdown_block = nil
  end

  ##
  # The generation that newly created connections currently belong to.
  attr_reader :generation

  ##
  # Returns the generation the given connection belongs to, or +nil+ if the
  # connection is no longer tracked by this stack.
  def generation_of(connection)
    @mutex.synchronize { @generations[connection.object_id] }
  end

  ##
  # Returns +obj+ to the stack. Additional kwargs are ignored in TimedStack but may be
  # used by subclasses that extend TimedStack.
  #
  # Connections that belong to a generation retired by a reload, or that are
  # otherwise no longer tracked, are closed through that generation's block
  # exactly once instead of being offered for reuse.
  def push(obj, **kwargs)
    @mutex.synchronize do
      connection_generation = generation_for(obj)
      if @shutdown_block
        retire_connection(obj)
        @shutdown_block.call(obj)
      elsif connection_generation.nil? || connection_generation == @generation
        # An object pushed directly (not created through the stack) is adopted
        # into the current generation without consuming the creation quota, so
        # a later reload still knows to close it.
        track_generation(obj) if connection_generation.nil?
        store_connection obj, **kwargs
      else
        retire_connection(obj)
        @retirement_blocks[connection_generation]&.call(obj)
        # The returning connection was the last reference to its retired
        # generation, so its close block will never be needed again.
        unless generation_exists?(connection_generation)
          @retirement_blocks.delete(connection_generation)
        end
      end

      @resource.broadcast
    end
  end
  alias_method :<<, :push

  ##
  # Retrieves a connection from the stack. If a connection is available it is
  # immediately returned. If no connection is available within the given
  # timeout a ConnectionPool::TimeoutError is raised.
  #
  # @option options [Float] :timeout (0.5) Wait this many seconds for an available entry
  # @option options [Class] :exception (ConnectionPool::TimeoutError) Exception class to raise
  #   if an entry was not available within the timeout period. Use `exception: false` to return nil.
  #
  # Other options may be used by subclasses that extend TimedStack.
  def pop(timeout: 0.5, exception: ConnectionPool::TimeoutError, **kwargs)
    deadline = current_time + timeout
    @mutex.synchronize do
      loop do
        raise ConnectionPool::PoolShuttingDownError if @shutdown_block
        if (conn = try_fetch_connection(**kwargs))
          return conn
        end

        connection = try_create(**kwargs)
        return connection if connection

        to_wait = deadline - current_time
        if to_wait <= 0
          if exception
            raise exception, "Waited #{timeout} sec, #{length}/#{@max} available"
          else
            return nil
          end
        end
        @resource.wait(@mutex, to_wait)
      end
    end
  end

  ##
  # Shuts down the TimedStack by passing each connection to +block+ and then
  # removing it from the pool. Attempting to checkout a connection after
  # shutdown will raise +ConnectionPool::PoolShuttingDownError+ unless
  # +:reload+ is +true+.
  #
  # When +:reload+ is +true+ the current generation is retired and a new
  # generation begins: idle connections are closed immediately and connections
  # that are still checked out are closed exactly once when they are finally
  # returned, while later checkouts create connections in the new generation.
  def shutdown(reload: false, &block)
    raise ArgumentError, "shutdown must receive a block" unless block

    @mutex.synchronize do
      @shutdown_block = block
      @resource.broadcast

      shutdown_connections
      if reload
        # Keep the block only while checked-out connections of this generation
        # still exist; otherwise every connection was already closed above.
        @retirement_blocks[@generation] = block if generation_exists?(@generation)
        @generation += 1
        @shutdown_block = nil
      end
    end
  end

  ##
  # Reaps connections that were checked in more than +idle_seconds+ ago.
  def reap(idle_seconds:)
    raise ArgumentError, "reap must receive a block" unless block_given?
    raise ArgumentError, "idle_seconds must be a number" unless idle_seconds.is_a?(Numeric)
    raise ConnectionPool::PoolShuttingDownError if @shutdown_block

    count = idle
    count.times do
      conn = @mutex.synchronize do
        raise ConnectionPool::PoolShuttingDownError if @shutdown_block
        reserve_idle_connection(idle_seconds)
      end
      break unless conn

      yield conn
    end
  end

  ##
  # Returns +true+ if there are no available connections.
  def empty?
    (@created - @que.length) >= @max
  end

  ##
  # The number of connections available on the stack.
  def length
    @max - @created + @que.length
  end

  ##
  # The number of connections created and available on the stack.
  def idle
    @que.length
  end

  ##
  # Removes a connection that is being discarded from the pool's bookkeeping
  # and releases its slot. Calling this more than once for the same connection,
  # or for a connection whose generation was already retired, is a no-op so the
  # connection is only ever accounted for (and closed) once.
  def retire(connection)
    @mutex.synchronize do
      retire_connection(connection)
      @resource.broadcast
    end
  end

  private

  def current_time
    Process.clock_gettime(Process::CLOCK_MONOTONIC)
  end

  # Called with the mutex. Drops the connection from the bookkeeping exactly
  # once so that retired connections are never re-stored or closed twice.
  def retire_connection(connection)
    return unless @generations.delete(connection.object_id)

    @created -= 1 unless @created == 0
  end

  # Called with the mutex.
  def generation_for(connection)
    @generations[connection.object_id]
  end

  # Called with the mutex.
  def track_generation(connection)
    @generations[connection.object_id] = @generation
  end

  # Called with the mutex. True while any live connection belongs to the
  # given generation.
  def generation_exists?(generation)
    @generations.value?(generation)
  end

  ##
  # This is an extension point for TimedStack and is called with a mutex.
  #
  # This method must returns a connection from the stack if one exists. Allows
  # subclasses with expensive match/search algorithms to avoid double-handling
  # their stack.
  def try_fetch_connection(**kwargs)
    connection_stored?(**kwargs) && fetch_connection(**kwargs)
  end

  ##
  # This is an extension point for TimedStack and is called with a mutex.
  #
  # This method must returns true if a connection is available on the stack.
  def connection_stored?(**_kwargs)
    !@que.empty?
  end

  ##
  # This is an extension point for TimedStack and is called with a mutex.
  #
  # This method must return a connection from the stack.
  def fetch_connection(**_kwargs)
    @que.pop&.first
  end

  ##
  # This is an extension point for TimedStack and is called with a mutex.
  #
  # This method must shut down all connections on the stack.
  def shutdown_connections(**kwargs)
    while (conn = try_fetch_connection(**kwargs))
      retire_connection(conn)
      @shutdown_block.call(conn)
    end
  end

  ##
  # This is an extension point for TimedStack and is called with a mutex.
  #
  # This method returns the oldest idle connection if it has been idle for more than idle_seconds.
  # This requires that the stack is kept in order of checked in time (oldest first).
  def reserve_idle_connection(idle_seconds)
    return unless idle_connections?(idle_seconds)

    # Most active elements are at the tail of the array.
    # Most idle will be at the head so `shift` rather than `pop`.
    conn = @que.shift.first
    retire_connection(conn)
    conn
  end

  ##
  # This is an extension point for TimedStack and is called with a mutex.
  #
  # Returns true if the first connection in the stack has been idle for more than idle_seconds
  def idle_connections?(idle_seconds)
    return unless connection_stored?
    # Most idle will be at the head so `first`
    age = (current_time - @que.first.last)
    age > idle_seconds
  end

  ##
  # This is an extension point for TimedStack and is called with a mutex.
  #
  # This method must return +obj+ to the stack.
  def store_connection(obj, **_kwargs)
    @que.push [obj, current_time]
  end

  ##
  # This is an extension point for TimedStack and is called with a mutex.
  #
  # This method must create a connection if and only if the total number of
  # connections allowed has not been met.
  def try_create(**_kwargs)
    unless @created == @max
      object = @create_block.call
      @created += 1
      track_generation(object)
      object
    end
  end
end
