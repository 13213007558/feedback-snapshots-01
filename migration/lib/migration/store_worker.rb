# frozen_string_literal: true

module Migration
  # A single long-lived thread bound to one Store. It owns that store's
  # connection for its whole lifetime, so thousands of enqueues pay the TCP/
  # Postgres handshake exactly once. Work is handed over through a queue and
  # answered through a per-request future, which is cheaper than spawning a
  # thread (and opening a fresh connection) per write.
  class StoreWorker
    def initialize(store)
      @store = store
      @inbox = Queue.new
      @thread =
        Thread.new do
          Thread.current.report_on_exception = false
          loop do
            request = @inbox.pop
            break if request == :shutdown

            begin
              request[:result] = [:ok, request[:block].call(@store)]
            rescue StandardError => e
              request[:result] = [:error, e]
            ensure
              @store.reset_thread_connection
              request[:done] << true
            end
          end
        end
    end

    attr_reader :store

    def call(&block)
      request = { block: block, done: Queue.new }
      @inbox << request
      request[:done].pop
      status, value = request[:result]
      raise value if status == :error
      value
    end

    def shutdown
      @inbox << :shutdown
      @thread.join(5)
      @store.close
    end
  end
end
