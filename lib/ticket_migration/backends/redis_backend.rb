# frozen_string_literal: true

require_relative '../scripts'

module TicketMigration
  module Backends
    # Adapter over a real standalone Redis connection (the redis-rb gem). It
    # loads the canonical Lua from {Scripts} once and executes every mutating
    # operation through EVALSHA, so the production path and the offline
    # {FakeRedis} path run the same logic. The thin non-scripting commands it
    # adds are the read/scan/diagnostic surface the migrator needs.
    class RedisBackend
      attr_reader :name

      # @param redis [Redis] a connected redis-rb client
      # @param name [Symbol,Symbol] label used in reports
      def initialize(redis, name: :redis)
        @redis = redis
        @name = name
        @shas = {}
        load_scripts
      end

      def load_scripts
        Scripts.all.each do |name, source|
          @shas[name] = @redis.script('load', source)
        end
      end

      def now_ms
        seconds, microseconds = @redis.time
        (seconds * 1000) + (microseconds / 1000)
      end

      # ------------------------------------------------------------- tickets
      def upsert_ticket(key, value, absolute_expire_at, receipt, epoch)
        @redis.evalsha(
          @shas.fetch(:upsert),
          keys: [key, Scripts.tombstone_key(key)],
          argv: [value, absolute_expire_at, receipt, epoch]
        )
      end

      def withdraw_ticket(key, receipt, epoch)
        @redis.evalsha(
          @shas.fetch(:withdraw),
          keys: [key, Scripts.tombstone_key(key)],
          argv: [receipt, epoch]
        )
      end

      def merge_ticket(key, value, deadline, source_tomb_epoch, receipt, source_epoch)
        @redis.evalsha(
          @shas.fetch(:merge),
          keys: [key, Scripts.tombstone_key(key)],
          argv: [value, deadline, source_tomb_epoch, receipt, source_epoch]
        )
      end

      # ---------------------------------------------------------------- reads
      def get(key)
        @redis.get(key)
      end

      def pttl(key)
        @redis.pttl(key)
      end

      def pexpiretime(key)
        @redis.pexpiretime(key)
      end

      def tomb_epoch(key)
        (@redis.hget(Scripts.tombstone_key(key), key) || 0).to_i
      end

      def tombstoned?(key)
        tomb_epoch(key).positive?
      end

      def alive?(key)
        @redis.exists(key) == 1
      end

      # Absolute server-side expiry for a key, normalized to the -1/-2 sentinel
      # convention shared with FakeRedis.
      def deadline_of(key)
        @redis.pexpiretime(key)
      end

      def scan_keys(pattern)
        keys = []
        @redis.scan_each(match: pattern) do |key|
          keys << key unless key.end_with?('::tomb')
        end
        keys
      end

      # Logical ticket keys protected by a tombstone hash ("<ticket>::tomb").
      # Scanning the hash namespace rather than the live keyspace is what lets a
      # backfill propagate a withdrawal whose ticket key was already deleted.
      def tombstone_keys(pattern)
        ticket_glob = pattern.sub(/\*$/, '')
        @redis.scan_each(match: "#{ticket_glob}*::tomb").flat_map do |hash_key|
          @redis.hkeys(hash_key).select { |ticket_key| ticket_key.start_with?(ticket_glob) }
        end.uniq.sort
      end

      def flushdb
        @redis.flushdb
      end

      def dbsize
        @redis.dbsize
      end

      def ping
        @redis.ping
      end

      def close
        @redis.close
      end
    end
  end
end
