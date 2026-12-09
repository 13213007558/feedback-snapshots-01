# frozen_string_literal: true

module Sidekiq
  module Outbox
    # Pushes one normalized Sidekiq payload to Redis with exactly-once
    # semantics per JID. A Redis-side dedupe key plus a single Lua script make
    # the "check + enqueue" atomic, so a relay crash between the push and the
    # status update cannot create a second copy when the row is retried.
    class RedisPusher
      DEDUPE_PREFIX = "sidekiq:outbox:dedup".freeze
      DEFAULT_TTL_SECONDS = 30 * 24 * 60 * 60

      # KEYS[1] = dedupe key for this JID
      # ARGV    = ttl, target kind, payload, [queue/at]
      LUA_SCRIPT = <<~LUA
        local key = KEYS[1]
        local ttl = tonumber(ARGV[1])
        if redis.call("SET", key, "1", "NX", "EX", ttl) == false then
          return 0
        end
        if ARGV[2] == "schedule" then
          redis.call("ZADD", "schedule", ARGV[3], ARGV[4])
        else
          local queue = ARGV[3]
          local payload = ARGV[4]
          redis.call("SADD", "queues", queue)
          redis.call("LPUSH", "queue:" .. queue, payload)
        end
        return 1
      LUA

      def initialize(ttl_seconds: DEFAULT_TTL_SECONDS)
        @ttl_seconds = ttl_seconds
        @script_sha = nil
      end

      # @return [Boolean] true when this call enqueued the job, false when a
      #   previous delivery already owned the JID (still a success for the relay).
      def push(payload, pool:)
        jid = payload.fetch("jid")
        scheduled = payload.key?("at")
        args = if scheduled
                 [@ttl_seconds, "schedule", payload["at"].to_s, Sidekiq.dump_json(payload.except("at"))]
               else
                 payload = payload.merge("enqueued_at" => now_ms)
                 [@ttl_seconds, "queue", payload["queue"].to_s, Sidekiq.dump_json(payload)]
               end

        pool.with do |conn|
          begin
            result = evalsha(conn, jid, args)
          rescue RedisClient::CommandError => error
            raise unless error.message =~ /NOSCRIPT/

            @script_sha = nil
            result = evalsha(conn, jid, args)
          rescue RedisClient::Error
            # Failover/reconnect: drop the cached SHA and make one attempt on a
            # fresh connection from the pool. Mirrors Sidekiq::Client#raw_push;
            # the Lua NX guard keeps every attempt idempotent per JID.
            @script_sha = nil
            conn.close rescue nil
            raise
          end
          result == 1
        end
      rescue RedisClient::Error
        # Second pool checkout yields a reconnected socket; reload the script.
        @script_sha = nil
        pool.with do |fresh|
          evalsha(fresh, jid, args) == 1
        end
      end

      private

      def evalsha(conn, jid, args)
        @script_sha ||= conn.call("SCRIPT", "LOAD", LUA_SCRIPT)
        conn.call("EVALSHA", @script_sha, "1", dedupe_key(jid), *args)
      end

      def dedupe_key(jid)
        "#{DEDUPE_PREFIX}:#{jid}"
      end

      def now_ms
        Process.clock_gettime(Process::CLOCK_REALTIME, :millisecond)
      end
    end
  end
end
