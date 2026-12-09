# frozen_string_literal: true

require "sidekiq/outbox/entry"
require "sidekiq/outbox/redis_pusher"

module Sidekiq
  module Outbox
    # Polls the outbox table and delivers pending jobs to Redis.
    #
    # Run one relay per Redis endpoint alongside the Sidekiq processes, e.g.
    # via +bin/outbox_relay+ or a Rails runner. Multiple relays share the table
    # safely through Entry's atomic lease claims.
    #
    # Delivery guarantees:
    # * a target outage leaves rows pending with exponential backoff - the
    #   promise is retried instead of lost;
    # * the Redis-side JID dedupe means a crash mid-delivery never duplicates;
    # * exhausted retries move to the FAILED status where they stay visible
    #   and can be re-armed with Entry.requeue.
    class Relay
      DEFAULT_BATCH_SIZE = 200
      DEFAULT_POLL_INTERVAL = 1.0
      DEFAULT_MAX_ATTEMPTS = 25
      BASE_BACKOFF = 1.0
      MAX_BACKOFF = 300.0

      attr_reader :registry, :pusher, :logger

      def initialize(registry:, pusher: RedisPusher.new, logger: Sidekiq.logger,
                     batch_size: DEFAULT_BATCH_SIZE, poll_interval: DEFAULT_POLL_INTERVAL,
                     max_attempts: DEFAULT_MAX_ATTEMPTS)
        @registry = registry
        @pusher = pusher
        @logger = logger
        @batch_size = batch_size
        @poll_interval = poll_interval
        @max_attempts = max_attempts
        @running = true
        @health_cache = {}
      end

      # One sweep over the table. Returns the number of rows delivered.
      def run_once
        delivered = 0
        # Health is probed fresh per sweep and only cached within it: during a
        # cutover one endpoint can go down while the other serves traffic.
        # Grouping due rows by endpoint and skipping an unreachable target
        # means an old-endpoint outage cannot hold new-endpoint jobs hostage
        # behind a lease.
        @health_cache = {}
        due = Entry.pending.limit(@batch_size * 2).to_a
        grouped = due.group_by { |entry| endpoint_name(entry) }
        grouped.each do |endpoint, entries|
          next unless healthy?(endpoint)

          ids = entries.first(@batch_size).map(&:id)
          claimed = Entry.claim(ids, worker_id: worker_id)
          claimed.each do |entry|
            outcome = deliver(entry)
            delivered += 1 if outcome == :delivered
          end
        end
        delivered
      end

      # Long-running loop. Returns once #stop is called.
      def run
        @logger.info("Sidekiq::Outbox relay started, target=#{@registry.active_endpoint}")
        while @running
          begin
            run_once
          rescue RedisClient::Error => error
            # Whole target unavailable (connection refused, failover, ...).
            # Nothing was marked delivered; try again after a pause.
            @logger.warn("Outbox target unavailable: #{error.message}; retrying in #{@poll_interval}s")
          rescue => error
            @logger.error("Outbox relay sweep failed: #{error.class}: #{error.message}")
          end
          interruptible_sleep(@poll_interval)
        end
        @logger.info("Sidekiq::Outbox relay stopped")
      end

      def stop
        @running = false
      end

      # Deliver one claimed row. The Redis call happens outside any database
      # transaction (the lease is already persisted on the row); the status
      # update is its own short transaction, so one unhealthy endpoint never
      # rolls back work done against another endpoint in the same sweep.
      def deliver(entry)
        pool = @registry.resolve(entry.endpoint)
        target_name = entry.endpoint && !entry.endpoint.empty? ? entry.endpoint : @registry.active_endpoint.to_s
        @pusher.push(entry.decoded_payload, pool: pool)
        entry.mark_delivered!(target_name)
        :delivered
      rescue RedisClient::Error => error
        # Target temporarily unavailable: keep the promise pending.
        if entry.attempts + 1 >= @max_attempts
          entry.mark_failed!(error)
          @logger.error("Outbox entry #{entry.id} exhausted retries: #{error.message}")
          :failed
        else
          entry.mark_retry!(error, backoff_for(entry.attempts + 1))
          @logger.warn("Outbox entry #{entry.id} retry scheduled: #{error.message}")
          :retry
        end
      rescue => error
        # Payload/serialization bugs will not fix themselves by retrying
        # forever; park the row so operators can inspect and requeue it.
        entry.mark_failed!(error)
        @logger.error("Outbox entry #{entry.id} failed permanently: #{error.class}: #{error.message}")
        :failed
      end

      private

      def endpoint_name(entry)
        entry.endpoint && !entry.endpoint.empty? ? entry.endpoint.to_sym : @registry.active_endpoint
      end

      def worker_id
        @worker_id ||= "#{Process.pid}-#{object_id}"
      end

      # Cheap reachability probe. Redis PING is O(1); the result is memoized
      # per sweep (see run_once) so each endpoint is pinged at most once.
      # An unreachable endpoint's rows simply stay unclaimed until next poll.
      def healthy?(endpoint)
        return @health_cache[endpoint] if @health_cache.key?(endpoint)

        @health_cache[endpoint] =
          begin
            @registry.pool_for(endpoint).with { |conn| conn.call("PING") == "PONG" }
            true
          rescue RedisClient::Error => error
            @logger.warn("Outbox endpoint #{endpoint} unhealthy: #{error.message}")
            false
          end
      end

      def backoff_for(attempt)
        [BASE_BACKOFF * (2**[attempt - 1, 10].min), MAX_BACKOFF].min
      end

      def interruptible_sleep(seconds)
        slept = 0.0
        while @running && slept < seconds
          chunk = [0.1, seconds - slept].min
          sleep(chunk)
          slept += chunk
        end
      end
    end
  end
end
