require "minitest/autorun"
require "stringio"

require_relative "../lib/blind_index"
require_relative "../examples/rotation_rehearsal"

class RotationSafetyTest < Minitest::Test
  ALGORITHM = {algorithm: :pbkdf2_sha256, iterations: 1_000}.freeze

  FIXTURE_RECORDS = {
    "acct-01" => "alice.fictional@example.test",
    "acct-02" => "bob.old-value@example.test",
    "acct-03" => "carol.fictional@example.test",
    "acct-04" => "dave.fictional@example.test",
    "acct-05" => "erin.fictional@example.test"
  }.freeze
  CHANGED_ID = "acct-02".freeze
  CHANGED_VALUE = "bob.new-value@example.test".freeze

  def setup
    @master_key = BlindIndex.generate_key
    @field = BlindIndex::Rotation::FieldRef.new(
      table: "fictional_accounts",
      attribute: :contact,
      bidx_attribute: "contact_bidx",
      index_options: ALGORITHM
    )
    @log_io = StringIO.new
    @logger = BlindIndex::Rotation::SafeLogger.new(@log_io)
    @registry = BlindIndex::Rotation::Registry.new(@field, logger: @logger)
    @store = BlindIndex::Rotation::MemoryRecordStore.new
    @coordinator = BlindIndex::Rotation::Coordinator.new(
      registry: @registry, store: @store, logger: @logger
    )
    @registry.add_generation(id: 1, master_key: @master_key, **ALGORITHM)
    @registry.activate!(1)
  end

  def index_for(value, generation_id)
    BlindIndex.generate_bidx(value, key: @registry.pin(generation_id).key, **ALGORITHM)
  end

  def seed_fixtures(generation_id = 1)
    FIXTURE_RECORDS.each do |id, value|
      @coordinator.seed_record(id, value, generation_id: generation_id)
    end
  end

  def add_generation_two
    @registry.add_generation(id: 2, master_key: @master_key, **ALGORITHM)
    @registry.pin(2)
  end

  def test_rotation_layer_loads_alongside_original_api
    assert_equal "2.8.1", BlindIndex::VERSION
    assert BlindIndex.respond_to?(:backfill)
    assert_equal BlindIndex::Backfill, BlindIndex::Backfill
    assert defined?(BlindIndex::Rotation::SafeBackfill)
    assert defined?(BlindIndex::Rotation::PauseGate)
  end

  def test_upstream_key_generator_vector_is_unchanged
    assert_equal(
      "289737bab72fa97b1f4b081cef00d7b7d75034bcf3183c363feaf3e6441777bc",
      BlindIndex.index_key(table: "users", bidx_attribute: "email_bidx", master_key: "0" * 64)
    )
  end

  def test_generation_keys_are_field_and_generation_bound
    key_one = @registry.pin(1).key
    assert_equal 32, key_one.bytesize
    assert_equal Encoding::BINARY, key_one.encoding

    add_generation_two
    key_two = @registry.pin(2).key
    refute_equal key_one, key_two

    derived_again = BlindIndex.index_key(
      table: "fictional_accounts",
      bidx_attribute: "contact_bidx",
      master_key: @master_key,
      encode: false
    )
    assert_equal derived_again, key_one

    assert_equal "contact_bidx", @field.generation_bidx_attribute(1)
    assert_equal "contact_bidx_v2", @field.generation_bidx_attribute(2)
    assert_match(/\Ag1:[0-9a-f]{12}\z/, @registry.pin(1).key_ref)
    assert_match(/\Ag2:[0-9a-f]{12}\z/, @registry.pin(2).key_ref)
    refute_match(/[0-9a-f]{64}/i, @registry.pin(1).key_ref)
  end

  def test_pin_compute_uses_the_shared_blind_index_path
    pin = @registry.pin(1)
    value = "pin-value@example.test"
    assert_equal(
      BlindIndex.generate_bidx(value, key: pin.key, **ALGORITHM),
      pin.compute(value)
    )
  end

  def test_model_write_channel_pins_active_generation
    @coordinator.seed_record("r1", "old@example.test", generation_id: 1)
    assert_equal index_for("old@example.test", 1), @store.index_for("r1", 1)

    add_generation_two
    @registry.activate!(2)
    receipt = @coordinator.write_field("r1", "new@example.test")

    assert_equal 2, receipt.generation_id
    assert_equal 2, receipt.revision
    assert_equal index_for("new@example.test", 2), @store.index_for("r1", 2)
    # The approved old slot is preserved and still indexes the previous value.
    assert_equal index_for("old@example.test", 1), @store.index_for("r1", 1)
    assert_equal 1, @store.provenance_for("r1", 1)[:revision]
    assert_equal 2, @store.provenance_for("r1", 2)[:revision]
  end

  def test_cas_conflict_leaves_existing_index_untouched
    @store.add_record(id: "r1", value: "v1", revision: 1)
    snapshot = @store.snapshot("r1")
    @store.mutate_field!("r1", "v2")

    conflict = assert_raises(BlindIndex::Rotation::Conflict) do
      @store.write_index_if_current!(
        "r1", 2, "would-be-stale-index",
        expected_revision: snapshot.revision, key_ref: "g2:deadbeefdead"
      )
    end

    assert_equal "r1", conflict.id
    assert_equal 1, conflict.expected_revision
    assert_equal 2, conflict.actual_revision
    assert_nil @store.index_for("r1", 2)
  end

  def test_batch_race_is_reported_reread_and_retried_without_mixing_generations
    seed_fixtures
    target_pin = add_generation_two

    on_batch_read = lambda do |batch, report|
      next unless report.batch_id == "batch-1"

      # The pause point: cut over the active generation and race an online
      # write to one record that batch 1 already read.
      @registry.activate!(2)
      @coordinator.write_field(CHANGED_ID, CHANGED_VALUE)
    end

    result = BlindIndex::Rotation::SafeBackfill.new(
      coordinator: @coordinator,
      pin: target_pin,
      batch_size: 3,
      logger: @logger,
      on_batch_read: on_batch_read
    ).perform

    assert_equal 2, result.batch_count
    assert_equal [2], result.generations_used

    batch_one, batch_two = result.reports
    assert_equal "batch-1", batch_one.batch_id
    assert_equal 2, batch_one.generation_id
    assert_equal target_pin.key_ref, batch_one.pin.key_ref
    assert_equal %w[acct-01 acct-02 acct-03], batch_one.snapshots.map { |s| s[:id] }
    assert_equal [CHANGED_ID], batch_one.stale_ids
    assert_equal(
      [{id: CHANGED_ID, reason: :revision_changed, expected_revision: 1, actual_revision: 2}],
      batch_one.needs_reread
    )
    assert_equal [CHANGED_ID], batch_one.retried_ids
    assert_equal :written, batch_one.retried.first[:outcome]
    assert_equal 2, batch_one.retried.first[:revision]
    assert_equal %w[acct-01 acct-02 acct-03], batch_one.written_ids.sort

    assert_equal %w[acct-04 acct-05], batch_two.snapshots.map { |s| s[:id] }
    assert_equal 2, batch_two.generation_id
    assert_equal [], batch_two.needs_reread
    assert_equal [], batch_two.retried

    # Final actual indexes always match the record's present value and revision.
    FIXTURE_RECORDS.each do |id, original|
      current_value = @store.snapshot(id).value
      assert_equal index_for(current_value, 2), @store.index_for(id, 2), "g2 index mismatch for #{id}"
      assert_equal @store.revision_of(id), @store.provenance_for(id, 2)[:revision]
      assert_equal index_for(original, 1), @store.index_for(id, 1), "g1 index changed for #{id}"
    end

    # The stale snapshot value never reaches the generation-2 slot.
    stale_g2 = index_for(FIXTURE_RECORDS[CHANGED_ID], 2)
    assert_nil @store.ids.find { |id| @store.index_for(id, 2) == stale_g2 }
    assert_equal index_for(CHANGED_VALUE, 2), @store.index_for(CHANGED_ID, 2)

    event_lines = @logger.lines
    assert event_lines.any? { |line| line.include?("batch_conflict") && line.include?("id=#{CHANGED_ID}") }
    assert event_lines.any? { |line| line.include?("record_reread_retry") && line.include?("outcome=written") }
    assert event_lines.any? { |line| line.include?("generation_activated") && line.include?("from=1 to=2") }
  end

  def test_active_and_legacy_channels_serve_current_and_historical_reads
    seed_fixtures
    add_generation_two
    @registry.activate!(2)

    result = BlindIndex::Rotation::SafeBackfill.new(
      coordinator: @coordinator, pin: @registry.pin(2), batch_size: 3,
      logger: BlindIndex::Rotation::NullLogger.new
    ).perform
    assert_equal 0, result.stale_records.size

    active = @coordinator.read_active(FIXTURE_RECORDS[CHANGED_ID])
    assert_equal 2, active.generation_id
    assert_equal [CHANGED_ID], active.matches
    assert_equal [CHANGED_ID], active.current_matches

    legacy = @coordinator.read_legacy(FIXTURE_RECORDS[CHANGED_ID], generation_id: 1)
    assert_equal :legacy, legacy.channel
    assert_equal 1, legacy.generation_id
    assert_equal [CHANGED_ID], legacy.matches
    assert_equal [CHANGED_ID], legacy.current_matches

    # An online move after backfill: the confirmed g1 index still legally
    # answers the previous value, but it is no longer current; the new channel
    # only matches the index produced from the actual current write.
    @coordinator.write_field(CHANGED_ID, CHANGED_VALUE)

    legacy_old = @coordinator.read_legacy(FIXTURE_RECORDS[CHANGED_ID], generation_id: 1)
    assert_equal [CHANGED_ID], legacy_old.matches
    assert_empty legacy_old.current_matches

    active_new = @coordinator.read_active(CHANGED_VALUE)
    assert_equal [CHANGED_ID], active_new.matches
    assert_equal [CHANGED_ID], active_new.current_matches

    active_old = @coordinator.read_active(FIXTURE_RECORDS[CHANGED_ID])
    assert_empty active_old.matches
    assert_empty active_old.current_matches
  end

  def test_legacy_window_close_blocks_old_read_channel
    @coordinator.seed_record("r1", "legacy@example.test", generation_id: 1)
    add_generation_two
    @registry.activate!(2)
    @registry.close_legacy_window!(1)

    error = assert_raises(BlindIndex::Rotation::ChannelClosed) do
      @coordinator.read_legacy("legacy@example.test", generation_id: 1)
    end
    assert_includes error.message, "generation 1"
    # The confirmed old index itself is still present in the double.
    assert_equal index_for("legacy@example.test", 1), @store.index_for("r1", 1)
  end

  def test_safe_logger_whitelists_fields_and_scrubs_secrets
    logger = BlindIndex::Rotation::SafeLogger.new(StringIO.new, redact_values: ["fictional-plaintext"])
    line = logger.event("batch_complete", batch_id: "batch-1", id: "r1", generation: 2,
                        key_ref: "g2:abcdef012345", written: 1)
    assert_includes line, "[blind_index.rotation] batch_complete"
    assert_includes line, "batch_id=batch-1"
    assert_includes line, "key_ref=g2:abcdef012345"

    assert_raises(ArgumentError) do
      logger.event("bad_event", plaintext: "fictional-plaintext")
    end

    leaked_key = BlindIndex.generate_key
    scrubbed = logger.scrub("raw=#{leaked_key} value=fictional-plaintext")
    refute_includes scrubbed, leaked_key
    refute_includes scrubbed, "fictional-plaintext"
    assert_includes scrubbed, "[REDACTED_KEY]"
    assert_includes scrubbed, "[REDACTED_FIELD]"
  end

  def test_pause_gate_threaded_batch_pause_and_resume
    gate = BlindIndex::Rotation::PauseGate.new
    gate.arm!

    store = BlindIndex::Rotation::MemoryRecordStore.new
    4.times { |i| store.add_record(id: "p#{i + 1}", value: "v#{i}", revision: 1) }
    field = BlindIndex::Rotation::FieldRef.new(table: "paused", attribute: :contact, index_options: ALGORITHM)
    registry = BlindIndex::Rotation::Registry.new(field, logger: BlindIndex::Rotation::NullLogger.new)
    registry.add_generation(id: 1, key: BlindIndex.generate_key, **ALGORITHM)
    registry.activate!(1)
    coordinator = BlindIndex::Rotation::Coordinator.new(
      registry: registry, store: store, logger: BlindIndex::Rotation::NullLogger.new
    )

    backfill = BlindIndex::Rotation::SafeBackfill.new(
      coordinator: coordinator,
      pin: registry.pin(1),
      batch_size: 2,
      logger: BlindIndex::Rotation::NullLogger.new,
      on_batch_read: ->(batch, report) { gate.call(batch, report) }
    )

    outcome = {}
    worker = Thread.new { outcome[:result] = backfill.perform }
    batch = gate.wait_for_read(timeout: 5)
    assert_equal %w[p1 p2], batch.map(&:id)
    assert worker.alive?, "backfill should be paused inside the hook"

    gate.release
    worker.join(5)
    assert_equal false, worker.alive?
    assert_nil outcome[:error]
    assert_equal 2, outcome[:result].batch_count
    assert_equal 4, outcome[:result].total_written
  end

  def test_plain_model_class_uses_same_generation_pin_as_model_channel
    registry = @registry
    key_provider = BlindIndex::Rotation.model_key_provider(registry)
    model_class = Class.new do
      extend BlindIndex::Model
      attr_accessor :contact, :contact_bidx

      blind_index :contact, algorithm: :pbkdf2_sha256, iterations: 1_000,
                           key: key_provider
    end

    instance = model_class.new
    instance.contact = "model-channel@example.test"
    assert_equal index_for("model-channel@example.test", 1), instance.contact_bidx
    assert_equal(
      model_class.generate_contact_bidx("model-channel@example.test"),
      instance.contact_bidx
    )

    add_generation_two
    @registry.activate!(2)
    instance.contact = "model-channel@example.test"
    assert_equal index_for("model-channel@example.test", 2), instance.contact_bidx
    refute_equal index_for("model-channel@example.test", 1), instance.contact_bidx
  end

  def test_rehearsal_script_passes_end_to_end_without_leaks
    output = StringIO.new
    result = RotationRehearsal.run!(output: output)

    assert_equal 0, result[:leak_count]
    assert_equal 30, result[:checks]
    assert_includes result[:transcript], "REHEARSAL PASSED"
    assert_includes output.string, "REHEARSAL PASSED"
    assert_includes result[:transcript], "batch_conflict"
    assert_includes result[:transcript], "record_reread_retry"
  end
end
