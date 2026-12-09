# frozen_string_literal: true

require "connection_pool"
require "sidekiq/redis_connection"

module Sidekiq
  module Outbox
    # Named Redis connection pools plus the name of the endpoint the relay
    # currently delivers to. During a cutover both pools stay open so a relay
    # never loses its target: in-flight rows finish on the old endpoint while
    # new rows go to the new endpoint, and every delivered row records which
    # endpoint it landed on.
    class EndpointRegistry
      DEFAULT_NAME = :default

      attr_reader :active_endpoint

      def initialize
        @pools = {}
        @mutex = Mutex.new
        @active_endpoint = DEFAULT_NAME
      end

      # Register a Redis endpoint. Pass either a connection :pool directly or
      # Redis options (:url, :size, ...) which are turned into a pool.
      def register(name, pool: nil, **redis_options)
        name = name.to_sym
        @mutex.synchronize do
          @pools[name] = pool || Sidekiq::RedisConnection.create(redis_options)
        end
        name
      end

      def register_default(pool)
        @mutex.synchronize { @pools[DEFAULT_NAME] = pool }
      end

      def switch(name)
        name = name.to_sym
        @mutex.synchronize do
          raise(ArgumentError, "Unknown Redis endpoint #{name.inspect}; registered: #{@pools.keys.inspect}") unless @pools.key?(name)

          @active_endpoint = name
        end
        name
      end

      def pool_for(name)
        @mutex.synchronize { @pools.fetch(name.to_sym) }
      end

      def active_pool
        pool_for(@active_endpoint)
      end

      def endpoint_names
        @mutex.synchronize { @pools.keys }
      end

      # Convenience for the relay: rows may pin an endpoint (queued before a
      # switch) or follow the currently active endpoint.
      def resolve(entry_endpoint)
        name = entry_endpoint && !entry_endpoint.empty? ? entry_endpoint.to_sym : @active_endpoint
        @mutex.synchronize { @pools.fetch(name, @pools.fetch(@active_endpoint)) }
      end

      def shutdown
        @mutex.synchronize do
          @pools.each_value { |pool| pool.shutdown(&:close) rescue nil }
          @pools.clear
        end
      end
    end
  end
end
