# frozen_string_literal: true

require_relative '../ticket_migration'

module TicketMigration
  # End-to-end migration drill over two backends. The deterministic variant uses
  # {FakeRedis} with a shared, explicitly advanced logical clock and a seeded
  # RNG, so it is reproducible and asserts exact (not probabilistic) expiry
  # behavior. Both servers read the same clock, modelling NTP-aligned
  # authoritative hosts; {#run_with_skew} adds a fixed offset to probe how much
  # drift the absolute-deadline protocol actually tolerates. The live variant
  # swaps in {Backends::RedisBackend} against two real servers.
  class Drill
    REPORT = Struct.new(:outcomes, :verification, :phase_log, :stats, keyword_init: true)

    def self.build_fake(ttl_ms: 5_000, seed: 1234, key_count: 24, now: 1_000_000,
                        skew_ms: 0)
      source_backend = FakeRedis.new(name: :A, now: now)
      target_backend = FakeRedis.new(name: :B, now: now + skew_ms)
      new(source_backend, target_backend,
          ttl_ms: ttl_ms, seed: seed, key_count: key_count, now: now, skew_ms: skew_ms)
    end

    def initialize(source_backend, target_backend, ttl_ms:, seed:, key_count:, now:,
                   skew_ms: 0)
      @source_backend = source_backend
      @target_backend = target_backend
      @ttl_ms = ttl_ms
      @rng = Random.new(seed)
      @key_count = key_count
      @base_now = now
      @skew_ms = skew_ms
      @phase_log = []
      @stats = { steps: 0, storm_events: 0 }
    end

    def run
      @source = TicketStore.new(@source_backend)
      @target = TicketStore.new(@target_backend)
      @migrator = Migrator.new(@source, @target)
      keys = Array.new(@key_count) { |i| "backoff:ticket:#{i.to_s.rjust(3, '0')}" }
      @writers = [
        Writer.new('worker-0', @migrator, key_pool: keys, ttl_ms: @ttl_ms, rng: Random.new(7)),
        Writer.new('worker-1', @migrator, key_pool: keys, ttl_ms: @ttl_ms, rng: Random.new(99))
      ]
      clock = -> { @source_backend.now_ms }

      # Phase 1: ordinary source-only operation, before any migration.
      seed_initial_tickets(keys, clock)
      warm_writers(clock, rounds: 40)

      # Phase 2: open dual-write, backfill with a mid-batch renew/delete storm.
      @migrator.begin_migration
      forward_with_midpoint_storm(clock)
      warm_writers(clock, rounds: 20)

      # Phase 3: make B authoritative, but keep dual-write on so A stays in
      # lockstep and the later rollback has no single-sided gap.
      @migrator.drain(@migrator.source, @migrator.target)
      @migrator.bump_authority_epoch(:target)
      log(:cutover, "target B authoritative (dual-write maintained)")
      warm_writers(clock, rounds: 25)

      # Phase 4: roll back to A, still dual-write, then converge and verify in
      # the fully-synced dual state.
      @migrator.drain(@migrator.target, @migrator.source)
      @migrator.bump_authority_epoch(:source)
      log(:rollback, "source A authoritative again (dual-write maintained)")
      warm_writers(clock, rounds: 25)
      final_convergence

      verification = Verifier.new(@migrator, writers: @writers, now: clock).verify
      REPORT.new(outcomes: @migrator.outcomes, verification: verification,
                 phase_log: @phase_log, stats: @stats)
    end

    private

    def seed_initial_tickets(keys, clock)
      now = clock.call
      keys.each do |key|
        @source.create(key, "seed:#{key}", now + @ttl_ms)
      end
      log(:seed, "created #{keys.size} tickets on A")
    end

    def warm_writers(clock, rounds:)
      rounds.times do
        @writers.each { |writer| tick_clock; writer.step(clock) }
        @stats[:steps] += @writers.size
      end
      log(:warm, "#{rounds} writer rounds; authority=#{@migrator.authority} epoch=#{@migrator.epoch}")
    end

    # Walk the batch; halfway through, fire concurrent renewals and withdrawals
    # on both already-visited and not-yet-visited keys, exercising both races.
    def forward_with_midpoint_storm(clock)
      ordered = @migrator.keys_on(@source)
      halfway = (ordered.length / 2.0).floor
      ordered.each_with_index do |key, index|
        if index == halfway && halfway.positive?
          storm(ordered, halfway, clock)
          log(:midpoint, "concurrent renew+delete storm at index #{halfway}")
        end
        @migrator.migrate_key(key)
        tick_clock
      end
      log(:forward, "backfilled #{ordered.size} logical keys A -> B")
    end

    def storm(ordered, halfway, clock)
      visited = ordered[0...halfway]
      unvisited = ordered[halfway..] || []
      deadline = clock.call + @ttl_ms * 2
      [visited.sample, unvisited.sample].compact.uniq.each do |key|
        @writers.first.renew_now(key, deadline)
      end
      [visited.sample, unvisited.sample].compact.uniq.each do |key|
        @writers.last.withdraw_now(key)
      end
      @stats[:storm_events] += 4
    end

    def final_convergence
      @migrator.drain(@migrator.source, @migrator.target)
      @migrator.drain(@migrator.target, @migrator.source)
      log(:converge, "final bidirectional drain; both sides synced")
    end

    def tick_clock
      return unless @source_backend.respond_to?(:advance)

      @source_backend.advance(10)
      @target_backend.advance(10, to: @source_backend.now_ms + @skew_ms)
    end

    def log(phase, message)
      @phase_log << [phase, message, @source_backend.now_ms]
    end
  end
end
