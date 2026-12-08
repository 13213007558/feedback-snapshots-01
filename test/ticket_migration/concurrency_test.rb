# frozen_string_literal: true

require 'minitest/autorun'
require_relative '../../lib/ticket_migration'
require_relative '../../lib/ticket_migration/drill'

# Drives many real Ruby threads against the two in-process Redis stand-ins while
# a migration backfill runs concurrently, asserting the same guarantees hold
# under genuine interleaving (not just the deterministic drill ordering).
class ConcurrencyTest < Minitest::Test
  NOW = 2_000_000

  def build_pair(skew = 0)
    a = TicketMigration::FakeRedis.new(name: :A, now: NOW)
    b = TicketMigration::FakeRedis.new(name: :B, now: NOW + skew)
    [a, b, TicketMigration::TicketStore.new(a), TicketMigration::TicketStore.new(b)]
  end

  def test_concurrent_writers_and_migration_never_revive_or_drift
    _a, _b, sa, sb = build_pair
    migrator = TicketMigration::Migrator.new(sa, sb)
    keys = Array.new(40) { |i| "backoff:ticket:#{i.to_s.rjust(3, '0')}" }
    ttl = 30_000

    keys.each { |key| sa.create(key, 'seed', NOW + ttl) }
    migrator.begin_migration

    writers = Array.new(4) do |idx|
      TicketMigration::Writer.new("w#{idx}", migrator,
                                  key_pool: keys, ttl_ms: ttl,
                                  rng: Random.new(idx * 101 + 5))
    end
    clock = -> { sa.backend.now_ms }

    writer_threads = writers.map do |writer|
      Thread.new { writer.run(clock, count: 200, interval: 0) }
    end

    # A migrator thread repeatedly scans and merges while writers mutate.
    migrator_thread = Thread.new do
      30.times do
        migrator.keys_on(sa).each { |key| migrator.migrate_key(key) }
        migrator.keys_on(sb).each { |key| migrator.merge_one_way(sb, sa, key) }
      end
    end

    writer_threads.each(&:join)
    migrator_thread.join
    migrator.drain(sa, sb)
    migrator.drain(sb, sa)

    writers.each { |writer| assert_empty writer.failures, "#{writer.name} had failures" }

    # No withdrawn key is ever alive on either side; both carry the tombstone.
    withdrawn = (sa.receipts + sb.receipts).select { |r| r.op == :withdraw }.map(&:key).uniq
    withdrawn.each do |key|
      refute sa.alive?(key), "#{key} revived on A"
      refute sb.alive?(key), "#{key} revived on B"
      assert sa.tombstoned?(key), "#{key} missing tombstone on A"
      assert sb.tombstoned?(key), "#{key} missing tombstone on B"
    end

    # Every key live on both sides shares the exact same absolute deadline.
    shared = keys.select { |key| sa.alive?(key) && sb.alive?(key) }
    shared.each do |key|
      assert_equal sa.deadline_of(key), sb.deadline_of(key),
                   "#{key} deadline drifted across servers"
    end

    # No side holds a key whose tombstone exists on the other side.
    (migrator.keys_on(sa) + migrator.keys_on(sb)).uniq.each do |key|
      if sa.tombstoned?(key) || sb.tombstoned?(key)
        refute sa.alive?(key), "#{key} alive on A despite tombstone"
        refute sb.alive?(key), "#{key} alive on B despite tombstone"
      end
    end
  end

  def test_deterministic_drill_passes_under_clock_skew
    # Even with 150ms of inter-server clock skew, absolute deadlines must match.
    report = TicketMigration::Drill.build_fake(skew_ms: 150).run
    assert report.verification.ok?, report.verification.failures.join("\n")
    assert_equal 0, report.verification.max_abs_drift_ms
  end

  def test_deterministic_drill_zero_client_failures
    report = TicketMigration::Drill.build_fake.run
    assert report.verification.ok?
    assert_equal 0, report.verification.failures.size
    assert(report.verification.checks > 100)
  end
end
