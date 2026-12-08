# frozen_string_literal: true

require 'minitest/autorun'
require_relative '../../lib/ticket_migration'

# The migration protocol is fully exercised against TicketMigration::FakeRedis,
# a faithful in-process Redis stand-in running the exact Lua logic that
# Backends::RedisBackend SCRIPT LOADs onto real servers. No sockets are needed.
class TicketMigrationTest < Minitest::Test
  NOW = 1_000_000

  def setup
    @a = TicketMigration::FakeRedis.new(name: :A, now: NOW)
    @b = TicketMigration::FakeRedis.new(name: :B, now: NOW)
    @sa = TicketMigration::TicketStore.new(@a)
    @sb = TicketMigration::TicketStore.new(@b)
    @m = TicketMigration::Migrator.new(@sa, @sb)
  end

  def test_scripts_load_with_stable_sha
    TicketMigration::Scripts.all.each do |name, source|
      sha = @a.script('load', source)
      assert_equal TicketMigration::Scripts.sha(name), sha
      assert_equal [1], @a.script('exists', sha)
    end
  end

  def test_create_stores_absolute_deadline
    receipt = @sa.create('backoff:ticket:x', 'v', NOW + 5_000)
    assert receipt.ok
    assert_equal NOW + 5_000, @a.pexpiretime('backoff:ticket:x')
    assert_equal NOW + 5_000, receipt.expire_at
  end

  def test_renewal_never_shortens_deadline
    @sa.create('backoff:ticket:x', 'v', NOW + 5_000)
    receipt = @sa.renew('backoff:ticket:x', 'v2', NOW + 3_000)
    assert receipt.ok
    assert_equal NOW + 5_000, @a.pexpiretime('backoff:ticket:x'),
                 'an earlier renew must not shorten the promised deadline'
  end

  def test_renewal_extends_deadline
    @sa.create('backoff:ticket:x', 'v', NOW + 5_000)
    @sa.renew('backoff:ticket:x', 'v2', NOW + 8_000)
    assert_equal NOW + 8_000, @a.pexpiretime('backoff:ticket:x')
  end

  def test_withdraw_plants_permanent_tombstone
    @sa.create('backoff:ticket:x', 'v', NOW + 5_000)
    receipt = @sa.withdraw('backoff:ticket:x')
    assert receipt.alive_at_withdraw
    refute @sa.alive?('backoff:ticket:x')
    assert @sa.tombstoned?('backoff:ticket:x')
  end

  def test_tombstone_blocks_recreate_and_renew_forever
    @sa.create('backoff:ticket:x', 'v', NOW + 5_000)
    @sa.withdraw('backoff:ticket:x')
    create = @sa.create('backoff:ticket:x', 'v2', NOW + 9_000)
    renew = @sa.renew('backoff:ticket:x', 'v3', NOW + 9_000)
    refute create.ok
    refute renew.ok
    refute @sa.alive?('backoff:ticket:x')
    assert @sa.tombstoned?('backoff:ticket:x')
  end

  def test_withdraw_is_idempotent_when_already_expired
    @sa.withdraw('backoff:ticket:ghost')
    receipt = @sa.withdraw('backoff:ticket:ghost')
    assert receipt.ok
    refute receipt.alive_at_withdraw
    assert @sa.tombstoned?('backoff:ticket:ghost')
  end

  def test_natural_expiry_removes_key_but_keeps_no_tombstone
    @sa.create('backoff:ticket:temp', 'v', NOW + 1_000)
    @a.advance(to: NOW + 1_001)
    refute @sa.alive?('backoff:ticket:temp')
    refute @sa.tombstoned?('backoff:ticket:temp')
    assert_equal(-2, @sa.deadline_of('backoff:ticket:temp'))
  end

  def test_backfill_copies_live_ticket_with_same_absolute_deadline
    @sa.create('backoff:ticket:x', 'v', NOW + 5_000)
    @m.begin_migration
    outcome = @m.migrate_key('backoff:ticket:x')
    assert_equal 'merged', outcome.status
    assert_equal NOW + 5_000, @sb.deadline_of('backoff:ticket:x')
    assert_equal @sa.deadline_of('backoff:ticket:x'), @sb.deadline_of('backoff:ticket:x')
  end

  def test_backfill_propagates_tombstone_and_deletes_live_copy
    @sa.create('backoff:ticket:x', 'v', NOW + 5_000)
    @m.begin_migration
    @m.migrate_key('backoff:ticket:x')
    assert @sb.alive?('backoff:ticket:x')
    @sa.withdraw('backoff:ticket:x')
    outcome = @m.migrate_key('backoff:ticket:x')
    assert_equal 'tombstone', outcome.status
    refute @sb.alive?('backoff:ticket:x'), 'withdrawn ticket must not live on target'
    assert @sb.tombstoned?('backoff:ticket:x')
  end

  def test_tombstone_scan_finds_deleted_ticket
    @sa.withdraw('backoff:ticket:gone')
    keys = @m.keys_on(@sa)
    assert_includes keys, 'backoff:ticket:gone'
  end

  def test_merge_against_local_tombstone_drops_incoming_copy
    @sa.create('backoff:ticket:x', 'v', NOW + 5_000)
    @m.begin_migration
    @m.migrate_key('backoff:ticket:x')
    # target withdraws first, then a stale source copy flows in
    @sb.withdraw('backoff:ticket:x')
    outcome = @m.merge_one_way(@sa, @sb, 'backoff:ticket:x')
    assert_equal 'tomb', outcome.status
    refute @sb.alive?('backoff:ticket:x')
    assert @sb.tombstoned?('backoff:ticket:x')
  end

  def test_merge_is_idempotent_on_repeat
    @sa.create('backoff:ticket:x', 'v', NOW + 5_000)
    @m.begin_migration
    first = @m.migrate_key('backoff:ticket:x')
    second = @m.migrate_key('backoff:ticket:x')
    assert_equal 'merged', first.status
    assert_equal 'skipped', second.status
  end

  def test_epoch_increments_across_authority_phases
    assert_equal 1, @m.epoch
    @m.begin_migration
    assert_equal 2, @m.epoch
    @m.bump_authority_epoch(:target)
    assert_equal 3, @m.epoch
    @m.bump_authority_epoch(:source)
    assert_equal 4, @m.epoch
  end

  def test_dual_write_mirrors_withdrawal_to_both_sides
    @sa.create('backoff:ticket:x', 'v', NOW + 5_000)
    @m.begin_migration
    writer = TicketMigration::Writer.new('w', @m, key_pool: ['backoff:ticket:x'], ttl_ms: 5_000)
    writer.withdraw_now('backoff:ticket:x')
    refute @sa.alive?('backoff:ticket:x')
    refute @sb.alive?('backoff:ticket:x')
    assert @sa.tombstoned?('backoff:ticket:x')
    assert @sb.tombstoned?('backoff:ticket:x')
  end

  def test_dual_write_renewal_keeps_deadlines_identical
    @sa.create('backoff:ticket:x', 'v', NOW + 5_000)
    @m.begin_migration
    writer = TicketMigration::Writer.new('w', @m, key_pool: ['backoff:ticket:x'], ttl_ms: 5_000)
    writer.renew_now('backoff:ticket:x', NOW + 7_500)
    assert_equal @sa.deadline_of('backoff:ticket:x'), @sb.deadline_of('backoff:ticket:x')
    assert_equal NOW + 7_500, @sb.deadline_of('backoff:ticket:x')
  end
end
