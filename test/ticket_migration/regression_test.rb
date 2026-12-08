# frozen_string_literal: true

require 'minitest/autorun'
require_relative '../../lib/ticket_migration'

# Regression coverage for the two production incidents described in the brief:
# old withdrawn tickets outliving a migration (revival) and freshly renewed
# tickets disappearing early because a relative TTL was restarted on copy.
class RegressionTest < Minitest::Test
  NOW = 4_000_000

  def setup
    @a = TicketMigration::FakeRedis.new(name: :A, now: NOW)
    @b = TicketMigration::FakeRedis.new(name: :B, now: NOW)
    @sa = TicketMigration::TicketStore.new(@a)
    @sb = TicketMigration::TicketStore.new(@b)
    @m = TicketMigration::Migrator.new(@sa, @sb)
    @m.begin_migration
  end

  # A renewed ticket must keep its absolute deadline after being copied, even
  # though the copy happens later in wall-clock time. Restarting a relative TTL
  # would push the target deadline away from the promised instant.
  def test_renewed_ticket_keeps_promised_instant_after_late_copy
    key = 'backoff:ticket:renewed'
    @sa.create(key, 'v1', NOW + 10_000)
    @a.advance(3_000)
    promised = @a.now_ms + 10_000
    @sa.renew(key, 'v2', promised)

    @a.advance(4_000) # time passes before the migrator reaches this key
    @m.migrate_key(key)

    assert_equal promised, @sb.deadline_of(key),
                 'target must inherit the absolute deadline, not restart a TTL'
    assert_equal @sa.deadline_of(key), @sb.deadline_of(key)
  end

  # A ticket withdrawn on the source while an earlier live copy already reached
  # the target must be deleted and tombstoned there, never left alive.
  def test_withdrawal_during_migration_does_not_revive_on_target
    key = 'backoff:ticket:withdrawn'
    @sa.create(key, 'v', NOW + 10_000)
    @m.migrate_key(key)
    assert @sb.alive?(key)

    @sa.withdraw(key)
    outcome = @m.migrate_key(key)

    assert_equal 'tombstone', outcome.status
    refute @sb.alive?(key)
    assert @sb.tombstoned?(key)
  end

  # A live copy arriving at a side that already holds a tombstone must be
  # dropped (status tomb), never written over the tombstone.
  def test_incoming_live_copy_is_dropped_against_existing_tombstone
    key = 'backoff:ticket:local-tomb'
    @sa.create(key, 'v', NOW + 10_000)
    # Target withdraws first, while the source still holds a live replica.
    @m.migrate_key(key)
    @sb.withdraw(key)
    assert @sa.alive?(key)

    outcome = @m.merge_one_way(@sa, @sb, key)
    assert_equal 'tomb', outcome.status
      refute @sb.alive?(key)
      assert @sb.tombstoned?(key)
    end

  # Rolling state back after a target-side withdrawal must not leave a live
  # replica on the source once the tombstone propagates.
  def test_target_side_withdrawal_survives_rollback_drain
    key = 'backoff:ticket:rollback'
    @sa.create(key, 'v', NOW + 10_000)
    @m.migrate_key(key)
    @m.bump_authority_epoch(:target)
    @sb.withdraw(key) # withdrawn while B is authoritative

    outcome = @m.merge_one_way(@sb, @sa, key)
    assert_equal 'tombstone', outcome.status
    refute @sa.alive?(key)
    assert @sa.tombstoned?(key)
  end

  # A key that expires naturally (no withdrawal) is simply absent; the migrator
  # must not invent a tombstone or a copy for it.
  def test_natural_expiry_does_not_create_fabricated_state
    key = 'backoff:ticket:expires'
    @sa.create(key, 'v', NOW + 1_000)
    @m.migrate_key(key)
    @a.advance(to: NOW + 1_001)
    @b.advance(to: NOW + 1_001)
    @m.drain(@sa, @sb)

    refute @sa.alive?(key)
    refute @sb.alive?(key)
    refute @sa.tombstoned?(key), 'natural expiry must not plant a tombstone'
  end
end
