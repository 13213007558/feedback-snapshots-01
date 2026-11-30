class ConnectionPool
  class Wrapper < ::BasicObject
    METHODS = [:with, :checkout, :checkin, :pool_shutdown, :pool_size, :pool_available, :wrapped_pool]

    def initialize(**options, &block)
      @pool = options.fetch(:pool) { ::ConnectionPool.new(**options, &block) }
    end

    def wrapped_pool
      @pool
    end

    def with(**kwargs, &block)
      @pool.with(**kwargs, &block)
    end

    def checkout(**kwargs)
      @pool.checkout(**kwargs)
    end

    def checkin(**kwargs)
      @pool.checkin(**kwargs)
    end

    def pool_shutdown(&block)
      @pool.shutdown(&block)
    end

    def pool_size
      @pool.size
    end

    def pool_available
      @pool.available
    end

    def respond_to?(id, *args, **kwargs)
      METHODS.include?(id) || with { |c| c.respond_to?(id, *args, **kwargs) }
    end

    def respond_to_missing?(id, *args, **kwargs)
      with { |c| c.respond_to?(id, *args, **kwargs) }
    end

    def method_missing(name, *args, **kwargs, &block)
      with do |connection|
        connection.send(name, *args, **kwargs, &block)
      end
    end
  end
end
