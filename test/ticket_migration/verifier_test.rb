# frozen_string_literal: true

require 'minitest/autorun'
require_relative '../../lib/ticket_migration'
require_relative '../../lib/ticket_migration/drill'

class VerifierTest < Minitest::Test
  NOW = 3_000_000

  def build_migrator
    a = TicketMigration::FakeRedis.new(name: :A, now: NOW)
    b = TicketMigration::FakeRedis.new(name: :B, now: NOW)
    sa = TicketMigration::TicketStore.new(a)
    sb = TicketMigration::TicketStore.new(b)
    [a, b, sa, sb, TicketMigration::Migrator.new(sa, sb)]
  end

  def test_drift_boundary_predicate
    # The budget comparison is a plain absolute-difference check: 100ms is
    # within a 100ms budget, 101ms is not.
    verifier = TicketMigration::Verifier.new(build_migrator.last, max_drift_ms: 100)
    assert verifier.send(:within_budget?, 100)
    assert verifier.send(:within_budget?, 0)
    refute verifier.send(:within_budget?, 101)
  end

  def test_full_drill_achieves_zero_drift_so_promise_and_budget_both_hold
    _a, b, sa, _sb, migrator = build_migrator
    migrator.begin_migration
    deadline = NOW + 5_000
    sa.create('backoff:ticket:sync', 'v', deadline)
    migrator.migrate_key('backoff:ticket:sync')
    result = TicketMigration::Verifier.new(migrator, max_drift_ms: 100).verify
    assert result.ok?, result.failures.inspect
    assert_equal 0, result.max_abs_drift_ms
    assert_equal sa.deadline_of('backoff:ticket:sync'),
                 b.deadline_of('backoff:ticket:sync')
  end

  def test_absolute_deadline_is_independent_of_later_clock_moves
    a, _b, sa, _sb, _migrator = build_migrator
    deadline = NOW + 5_000
    sa.create('backoff:ticket:clock', 'v', deadline)
    a.advance(2_500)
    # The stored absolute instant is unchanged even though half the TTL elapsed.
    assert_equal deadline, a.pexpiretime('backoff:ticket:clock')
    assert_equal 2_500, a.pttl('backoff:ticket:clock')
  end

  def test_full_drill_reports_zero_drift_under_skew
    report = TicketMigration::Drill.build_fake(skew_ms: 99).run
    assert report.verification.ok?
    assert_equal 0, report.verification.max_abs_drift_ms
  end
end
