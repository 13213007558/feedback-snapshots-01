# frozen_string_literal: true

# Self-contained tests for the optional Redis::TtlMigration contract.
#
# These tests do not need a live Redis or the socket-based test/helper.rb: they
# drive the real Redis command methods through an in-memory Redis double
# (test/support/memory_redis.rb) with a controllable clock, and assert on the
# exact command vectors the two migration paths actually emit plus the values
# and TTLs read back from the double's target keyspace.

require "minitest/autorun"
require_relative "../support/memory_redis"

class TtlMigrationContractTest < Minitest::Test
  def setup
    @clock = MemoryRedis::Clock.new
    @fake = MemoryRedis::Client.new(clock: @clock)
    @redis = Redis.new
    @redis.instance_variable_set(:@client, @fake)
    @migration = @redis.ttl_migration(clock: @clock)
  end

  # ---------------------------------------------------------------------------
  # Actual TTL readings classify permanent / missing / unconfirmable samples
  # ---------------------------------------------------------------------------

  def test_approve_uses_actual_pttl_to_classify_permanent_limited_and_missing
    @fake.seed("permanent", "kept-forever")
    permanent = @migration.approve("permanent")
    assert_equal :permanent, permanent.state
    assert_equal(-1, permanent.reading)
    assert permanent.permanent?
    assert permanent.migratable?
    assert_nil permanent.expires_at_ms
    assert_nil permanent.remaining_ms

    missing = @migration.approve("never-existed")
    assert_equal :missing, missing.state
    assert_equal(-2, missing.reading)
    assert missing.missing?
    refute missing.migratable?

    @fake.seed("short", "ephemeral", ttl_ms: 5_000)
    limited = @migration.approve("short")
    assert_equal :limited, limited.state
    assert_equal 5_000, limited.reading
    assert_equal 5_000, limited.remaining_ms
    assert_equal @clock.now_ms + 5_000, limited.expires_at_ms
    assert limited.limited?
    assert limited.migratable?
  end

  def test_approve_classifies_a_raising_ttl_sample_as_unconfirmed
    failure = Redis::CommandError.new("ERR simulated PTTL failure")
    @fake.error_on("PTTL", failure)

    approval = @migration.approve("unreadable")

    assert_equal :unconfirmed, approval.state
    assert approval.unconfirmed?
    assert_same failure, approval.error
    refute approval.migratable?
  end

  def test_approve_classifies_an_unexpected_ttl_reply_as_unconfirmed
    @fake.reply_on("PTTL", "not-an-integer")

    approval = @migration.approve("weird")

    assert_equal :unconfirmed, approval.state
    assert_equal :unexpected_ttl_reply, approval.detail
  end

  def test_unconfirmed_samples_fail_closed_on_both_paths
    @fake.error_on("PTTL", Redis::CommandError.new("ERR boom"))

    copy_result = @migration.copy("unreadable", "copy-target")
    restore_result = @migration.restore_snapshot("unreadable", "restore-target")

    assert copy_result.denied?
    assert_equal :unconfirmed, copy_result.reason
    assert restore_result.denied?
    assert_equal :unconfirmed, restore_result.reason
    assert_empty @fake.commands_for("COPY")
    assert_empty @fake.commands_for("DUMP")
    assert_empty @fake.commands_for("RESTORE")
    assert_nil @redis.get("copy-target")
    assert_nil @redis.get("restore-target")
  end

  def test_missing_source_is_denied_on_both_paths_without_any_write
    copy_result = @migration.copy("ghost", "copy-target")
    restore_result = @migration.restore_snapshot("ghost", "restore-target")
    verbs = @fake.commands.map { |argv| argv.first }

    assert copy_result.denied?
    assert_equal :source_missing, copy_result.reason
    assert restore_result.denied?
    assert_equal :source_missing, restore_result.reason
    assert_empty @fake.commands_for("COPY")
    assert_empty @fake.commands_for("DUMP")
    assert_empty @fake.commands_for("RESTORE")
    assert_equal %i[pttl pttl], verbs
    assert_nil @redis.get("copy-target")
    assert_nil @redis.get("restore-target")
  end

  # ---------------------------------------------------------------------------
  # Scenario 2: permanent keys migrate with no expiry on both paths
  # ---------------------------------------------------------------------------

  def test_copy_path_migrates_permanent_key_and_target_reads_back_permanent
    @fake.seed("perm-src", "permanent-value")

    result = @migration.copy("perm-src", "perm-dst")
    verbs = @fake.commands.map { |argv| argv.first }

    assert result.completed?, result.inspect
    assert_equal :completed, result.status
    assert_equal :copied, result.reason
    assert_equal :copy, result.path
    refute result.replaced?
    assert_equal :permanent, result.approval.state

    # Read back the target's actual value and TTL from the double.
    assert_equal "permanent-value", @redis.get("perm-dst")
    assert_equal(-1, @redis.pttl("perm-dst"))

    assert_equal %i[pttl exists copy], verbs
    assert_equal [:copy, "perm-src", "perm-dst"], @fake.commands_for("COPY").first
  end

  def test_copy_path_migrates_limited_key_and_preserves_approved_deadline
    @fake.seed("limited-src", "finite-value", ttl_ms: 10_000)

    result = @migration.copy("limited-src", "limited-dst", db: 2)

    assert result.completed?, result.inspect
    assert_equal :copied, result.reason
    assert_equal :limited, result.approval.state
    assert_equal "finite-value", @redis.get("limited-dst")
    # COPY copies the source's absolute deadline; with the clock frozen the
    # target reads back the same remaining lifetime.
    assert_equal 10_000, @redis.pttl("limited-dst")
    assert_equal [:copy, "limited-src", "limited-dst", "DB", 2],
                 @fake.commands_for("COPY").first
  end

  def test_restore_path_migrates_permanent_key_with_ttl_zero_and_no_absttl
    @fake.seed("perm-src", "permanent-value")

    result = @migration.restore_snapshot("perm-src", "perm-dst")
    verbs = @fake.commands.map { |argv| argv.first }
    dump_argv = @fake.commands_for("DUMP").first
    restore_argv = @fake.commands_for("RESTORE").first

    assert result.completed?, result.inspect
    assert_equal :restored, result.reason
    assert_equal :restore, result.path
    assert_equal :permanent, result.approval.state

    assert_equal "permanent-value", @redis.get("perm-dst")
    assert_equal(-1, @redis.pttl("perm-dst"))

    assert_equal %i[pttl exists dump restore], verbs
    assert_equal [:dump, "perm-src"], dump_argv
    # Permanent approval restores with relative TTL 0 (persist) and no flags.
    assert_equal [:restore, "perm-dst", 0, restore_argv[3]], restore_argv
    refute_includes restore_argv, "ABSTTL"
    refute_includes restore_argv, "REPLACE"
    assert_kind_of String, restore_argv[3]
  end

  # ---------------------------------------------------------------------------
  # Scenario 1: a short-TTL source expires after the read, before delivery.
  # The stale read-time remaining duration must never resurrect the record.
  # ---------------------------------------------------------------------------

  def test_copy_path_refuses_short_key_that_expires_after_read
    @fake.seed("short-src", "ephemeral", ttl_ms: 5_000)
    # The clock moves while the conflict probe is in flight: after the PTTL
    # sample (deadline base + 5000) and EXISTS, 6000 ms have elapsed.
    @fake.after_command = lambda do |name, _argv, _reply|
      @clock.advance!(6_000) if name == "EXISTS"
    end

    result = @migration.copy("short-src", "short-dst")
    verbs = @fake.commands.map { |argv| argv.first }

    assert result.denied?
    assert_equal :expired, result.reason
    assert_equal :copy, result.path
    assert result.approval.limited?

    # Target was never written: no value and the canonical "key does not exist".
    assert_nil @redis.get("short-dst")
    assert_equal(-2, @redis.pttl("short-dst"))

    assert_equal %i[pttl exists], verbs
    assert_empty @fake.commands_for("COPY")
  end

  def test_restore_path_refuses_short_key_expiring_after_snapshot_before_late_restore
    @fake.seed("short-src", "ephemeral", ttl_ms: 5_000)
    # DUMP captures the live value at t=base; then the maintenance window
    # advances the controlled clock past the source deadline before RESTORE.
    @fake.after_command = lambda do |name, _argv, reply|
      @clock.advance!(6_000) if name == "DUMP" && !reply.nil?
    end

    result = @migration.restore_snapshot("short-src", "short-dst")
    verbs = @fake.commands.map { |argv| argv.first }

    assert result.denied?
    assert_equal :expired, result.reason
    assert_equal :restore, result.path
    assert result.approval.limited?

    assert_nil @redis.get("short-dst")
    assert_equal(-2, @redis.pttl("short-dst"))

    assert_equal %i[pttl exists dump], verbs
    assert_empty @fake.commands_for("RESTORE")
  end

  def test_regression_late_restore_does_not_replay_read_time_remaining_ttl
    # Two-phase maintenance script: approve + DUMP now, RESTORE later. Driving
    # the same controlled clock past the anchored deadline reproduces the
    # "late restore" hazard. A contract that hands approval.remaining_ms
    # (5000) to a relative RESTORE would create a fresh target and fail every
    # assertion below.
    base = @clock.now_ms
    @fake.seed("short-src", "ephemeral", ttl_ms: 5_000)

    approval = @migration.approve("short-src")
    assert_equal base + 5_000, approval.expires_at_ms
    payload = @redis.dump("short-src")

    @clock.advance!(6_000)

    result = @migration.restore(approval, "late-dst", payload)
    verbs = @fake.commands.map { |argv| argv.first }

    assert result.denied?
    assert_equal :expired, result.reason
    assert_equal %i[pttl dump exists], verbs
    assert_empty @fake.commands_for("RESTORE")
    assert_nil @redis.get("late-dst")
    assert_equal(-2, @redis.pttl("late-dst"))
  end

  def test_late_restore_within_window_uses_absttl_absolute_deadline
    # Positive counterpart: with only part of the lifetime consumed, the
    # contracted RESTORE must carry the absolute deadline + ABSTTL, and the
    # target's read-back TTL is the source deadline minus elapsed clock.
    base = @clock.now_ms
    @fake.seed("short-src", "still-alive", ttl_ms: 10_000)

    approval = @migration.approve("short-src")
    payload = @redis.dump("short-src")
    @clock.advance!(1_000)

    result = @migration.restore(approval, "late-dst", payload)
    restore_argv = @fake.commands_for("RESTORE").first

    assert result.completed?, result.inspect
    assert_equal :restored, result.reason
    assert_equal "still-alive", @redis.get("late-dst")
    assert_equal 9_000, @redis.pttl("late-dst")

    assert_equal [:restore, "late-dst", base + 10_000, payload, "ABSTTL"], restore_argv
    refute_equal 10_000, restore_argv[2]
    assert_equal base + 10_000, restore_argv[2]
  end

  def test_naive_remaining_ttl_replay_is_a_detectable_resurrection
    # Tripwire for the regression oracle itself: the textbook buggy script
    # reads the remaining duration once and replays it verbatim on a late
    # RESTORE. Against the same clock/double it resurrects the expired record
    # with a fresh positive TTL and emits a relative RESTORE without ABSTTL.
    clock = MemoryRedis::Clock.new(2_000_000_000_000)
    fake = MemoryRedis::Client.new(clock: clock)
    redis = Redis.new
    redis.instance_variable_set(:@client, fake)

    fake.seed("naive-src", "naive-value", ttl_ms: 5_000)
    remaining = redis.pttl("naive-src")
    payload = redis.dump("naive-src")
    clock.advance!(6_000)

    redis.restore("naive-dst", remaining, payload)

    assert_equal "naive-value", redis.get("naive-dst")
    assert_operator redis.pttl("naive-dst"), :>, 0
    naive_restore = fake.commands_for("RESTORE").first
    assert_equal [:restore, "naive-dst", 5_000, payload], naive_restore
    refute_includes naive_restore, "ABSTTL"
  end

  # ---------------------------------------------------------------------------
  # Scenario 3: an existing destination cannot be overwritten without approval
  # ---------------------------------------------------------------------------

  def test_copy_path_keeps_existing_destination_value_and_ttl
    @fake.seed("src", "source-value")
    @fake.seed("dst", "keep-target", ttl_ms: 12_345)

    result = @migration.copy("src", "dst")
    verbs = @fake.commands.map { |argv| argv.first }

    assert result.denied?
    assert_equal :destination_exists, result.reason
    assert_equal :copy, result.path

    # Target value and expiry are untouched by the unapproved replacement.
    assert_equal "keep-target", @redis.get("dst")
    assert_equal 12_345, @redis.pttl("dst")

    assert_equal %i[pttl exists], verbs
    assert_empty @fake.commands_for("COPY")
  end

  def test_restore_path_keeps_existing_destination_value_and_ttl
    @fake.seed("src", "source-value")
    @fake.seed("dst", "keep-target", ttl_ms: 12_345)

    result = @migration.restore_snapshot("src", "dst")
    verbs = @fake.commands.map { |argv| argv.first }

    assert result.denied?
    assert_equal :destination_exists, result.reason
    assert_equal :restore, result.path

    assert_equal "keep-target", @redis.get("dst")
    assert_equal 12_345, @redis.pttl("dst")

    # The conflict guard runs before DUMP, so even the snapshot is skipped.
    assert_equal %i[pttl exists], verbs
    assert_empty @fake.commands_for("DUMP")
    assert_empty @fake.commands_for("RESTORE")
  end

  def test_approved_replace_updates_existing_destination_on_copy_path
    @fake.seed("src", "new-value")
    @fake.seed("dst", "old-value", ttl_ms: 12_345)

    result = @migration.copy("src", "dst", replace: true)

    assert result.completed?, result.inspect
    assert result.replaced?
    assert_equal "new-value", @redis.get("dst")
    # Source is permanent; COPY copies the nil deadline.
    assert_equal(-1, @redis.pttl("dst"))
    assert_equal [:copy, "src", "dst", "REPLACE"], @fake.commands_for("COPY").first
  end

  def test_approved_replace_updates_existing_destination_on_restore_path
    @fake.seed("src", "new-value", ttl_ms: 5_000)
    @fake.seed("dst", "old-value", ttl_ms: 12_345)

    result = @migration.restore_snapshot("src", "dst", replace: true)
    restore_argv = @fake.commands_for("RESTORE").first

    assert result.completed?, result.inspect
    assert result.replaced?
    assert_equal "new-value", @redis.get("dst")
    assert_equal 5_000, @redis.pttl("dst")
    assert_includes restore_argv, "REPLACE"
    assert_includes restore_argv, "ABSTTL"
    assert_equal @clock.now_ms + 5_000, restore_argv[2]
  end

  # ---------------------------------------------------------------------------
  # Command transcript across both paths and backward-compatible raw calls
  # ---------------------------------------------------------------------------

  def test_command_transcript_records_exact_vectors_for_both_paths
    base = @clock.now_ms
    @fake.seed("copy-src", "copy-value")
    @fake.seed("restore-src", "restore-value", ttl_ms: 3_000)

    @migration.copy("copy-src", "copy-dst")
    @migration.restore_snapshot("restore-src", "restore-dst")

    transcript = @fake.commands
    restore_payload = transcript[6][3]

    assert_equal [
      [:pttl, "copy-src"],
      [:exists, "copy-dst"],
      [:copy, "copy-src", "copy-dst"],
      [:pttl, "restore-src"],
      [:exists, "restore-dst"],
      [:dump, "restore-src"],
      [:restore, "restore-dst", base + 3_000, restore_payload, "ABSTTL"]
    ], transcript
  end

  def test_existing_raw_copy_and_restore_calls_remain_unchanged
    @fake.seed("raw-src", "raw-value", ttl_ms: 5_000)

    # Raw COPY keeps its boolean reply and copies the source deadline.
    assert_equal true, @redis.copy("raw-src", "raw-dst")
    assert_equal "raw-value", @redis.get("raw-dst")
    assert_equal 5_000, @redis.pttl("raw-dst")
    assert_equal [:copy, "raw-src", "raw-dst"], @fake.commands_for("COPY").first

    payload = @redis.dump("raw-src")

    # Raw RESTORE with the classic relative TTL shape is unchanged (no flags).
    assert_equal "OK", @redis.restore("raw-restored", 0, payload)
    assert_equal "raw-value", @redis.get("raw-restored")
    assert_equal(-1, @redis.pttl("raw-restored"))
    assert_equal [:restore, "raw-restored", 0, payload],
                 @fake.commands_for("RESTORE").first

    # The optional absttl keyword emits ABSTTL with the absolute timestamp.
    deadline = @clock.now_ms + 7_000
    assert_equal "OK", @redis.restore("raw-absttl", deadline, payload, absttl: true)
    assert_equal [:restore, "raw-absttl", deadline, payload, "ABSTTL"],
                 @fake.commands_for("RESTORE").last

    # Without replace, restoring over a live target is an error reply...
    assert_raises(Redis::CommandError) do
      @redis.restore("raw-restored", 1_000, payload)
    end
    # ...and explicit replace still updates it.
    assert_equal "OK", @redis.restore("raw-restored", 0, payload, replace: true)
    assert_equal "raw-value", @redis.get("raw-restored")
  end

  def test_redis_exposes_ttl_migration_factory
    migration = @redis.ttl_migration
    assert_kind_of Redis::TtlMigration, migration
    assert_same @redis, migration.instance_variable_get(:@client)
  end
end
