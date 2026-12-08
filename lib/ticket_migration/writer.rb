# frozen_string_literal: true

require 'securerandom'
require 'thread'

module TicketMigration
  # Simulates the Ruby processes that continuously create, renew and withdraw
  # tickets. A writer routes each mutation according to the migrator's current
  # authority (:source, :target or :dual). Under :dual every successful mutation
  # is replayed on the non-authoritative side through the *same* atomic
  # primitives, which is what keeps both sides converging during the cutover
  # window without ever reviving a tombstoned key.
  class Writer
    attr_reader :name, :operations, :failures

    def initialize(name, migrator, key_pool:, ttl_ms:, rng: Random.new)
      @name = name
      @migrator = migrator
      @key_pool = key_pool
      @ttl_ms = ttl_ms
      @rng = rng
      @operations = 0
      @failures = []
      @stopped = false
      @mutex = Mutex.new
    end

    def stop
      @mutex.synchronize { @stopped = true }
    end

    # One random lifecycle step. +clock+ returns the authoritative current time
    # in ms; deadlines are expressed as absolute instants on that clock.
    def step(clock)
      key = @key_pool.sample(random: @rng)
      now_ms = clock.call
      roll = @rng.rand(100)
      op = if roll < 55 then :create
           elsif roll < 80 then :renew
           else :withdraw
           end
      if op == :create
        create_now(key, now_ms + @ttl_ms)
      elsif op == :renew
        renew_now(key, now_ms + @ttl_ms)
      else
        withdraw_now(key)
      end
    rescue StandardError => e
      @mutex.synchronize { @failures << [:step, key, e.class, e.message] }
      raise
    end

    # Explicit lifecycle calls used to schedule deterministically-timed races
    # (e.g. the mid-batch renew/withdraw storm). Each takes the absolute
    # deadline instant and goes through the same authority-aware routing as
    # random {#step} traffic.
    def renew_now(key, absolute_expire_at)
      routed(key) { |store| store.renew(key, payload(key), absolute_expire_at) }
    end

    def withdraw_now(key)
      routed(key) { |store| store.withdraw(key) }
    end

    def create_now(key, absolute_expire_at)
      routed(key) { |store| store.create(key, payload(key), absolute_expire_at) }
    end

    # Run +count+ steps (or until stopped) spaced by +interval+ seconds. Returns
    # the number of operations performed. Used directly by the deterministic
    # harness and inside a Thread by the live stress run.
    def run(clock, count: nil, interval: 0.001)
      done = 0
      loop do
        break if @mutex.synchronize { @stopped }
        break unless count.nil? || done < count

        step(clock)
        done += 1
        @operations = done
        sleep interval unless interval.zero?
      end
      done
    end

    def spawn_thread(clock, interval: 0.001)
      Thread.new { run(clock, interval: interval) }
    end

    private

    # Execute a mutation on the authoritative side(s). Before the migration
    # opens its window (+:source+ with no dual phase yet) only A is written;
    # once the window is open, every mutation is mirrored to both servers. The
    # idempotent Lua primitives make the ordering harmless: renewals only extend
    # a deadline and withdrawals plant a permanent tombstone on both sides. A
    # tombstone rejection (receipt.ok == false) is an expected, successful
    # outcome, not a failure.
    def routed(key)
      if @migrator.dual_write?
        primary = yield(@migrator.source)
        yield(@migrator.target)
        primary
      elsif @migrator.authority == :target
        yield(@migrator.target)
      else
        yield(@migrator.source)
      end
    end

    def payload(key)
      "#{@name}:#{key}:#{SecureRandom.hex(3)}"
    end
  end
end
