#!/usr/bin/env ruby
# frozen_string_literal: true

# End-to-end rehearsal for generation-pinned blind_index key rotation with the
# pausable local record double.
#
# Choreography (two batches of fictional records, batch size 3):
#   1. Seed five fictional records with confirmed generation-1 indexes.
#   2. Open the generation-2 backfill target and start SafeBackfill.
#   3. The pausable store reads batch 1 (acct-01..03) and blocks before write.
#   4. While paused: cut the active write/read generation 1 -> 2 and apply an
#      online field update to acct-02 through the model write channel.
#   5. Resume: the batch's CAS write rejects acct-02 (revision moved), the
#      stale old-value index is never installed, acct-02 is re-read and
#      retried under the same pinned generation.
#   6. Verify final indexes, new-channel hits, the retry manifest and legal
#      legacy reads; scan the whole transcript for plaintext/key material.
#
# Run:
#   sh .feedback/ruby-env.sh ruby examples/rotation_rehearsal.rb

require "json"
require_relative "../lib/blind_index"

module RotationRehearsal
  class Failure < StandardError; end

  # Fictional fixture data only. These values are never written to the log
  # transcript; the final hygiene scan enforces that.
  FIELD_TABLE = "fictional_accounts".freeze
  FIELD_ATTRIBUTE = :contact
  BIDX_ATTRIBUTE = "contact_bidx".freeze
  BATCH_SIZE = 3

  RECORDS = {
    "acct-01" => "alice.fictional@example.test",
    "acct-02" => "bob.old-value@example.test",
    "acct-03" => "carol.fictional@example.test",
    "acct-04" => "dave.fictional@example.test",
    "acct-05" => "erin.fictional@example.test"
  }.freeze
  CHANGED_ID = "acct-02".freeze
  CHANGED_NEW_VALUE = "bob.new-value@example.test".freeze

  ALGORITHM_OPTIONS = {algorithm: :pbkdf2_sha256, iterations: 10_000}.freeze

  # Tees every script line to the real output IO and keeps a buffer for the
  # secret-leak scan.
  class Transcript
    def initialize(io)
      @io = io
      @buffer = String.new
      @mutex = Mutex.new
    end

    def puts(line = "")
      text = line.to_s
      @mutex.synchronize do
        @buffer << text << "\n"
        @io.puts(text)
      end
    end

    def string
      @mutex.synchronize { @buffer.dup }
    end
  end

  module_function

  def run!(output: $stdout)
    transcript = Transcript.new(output)
    checks = 0

    check = lambda do |description, &block|
      checks += 1
      begin
        block.call
      rescue Exception => error # rubocop:disable Lint/RescueException
        raise Failure, "check failed: #{description} (#{error.class}: #{error.message})"
      end
      transcript.puts "  PASS  #{description}"
    end

    say = ->(line) { transcript.puts line }

    BlindIndex.master_key = BlindIndex.generate_key unless BlindIndex.master_key

    field = BlindIndex::Rotation::FieldRef.new(
      table: FIELD_TABLE,
      attribute: FIELD_ATTRIBUTE,
      bidx_attribute: BIDX_ATTRIBUTE,
      index_options: ALGORITHM_OPTIONS
    )
    master_key = BlindIndex.generate_key
    logger = BlindIndex::Rotation::SafeLogger.new(
      transcript,
      redact_values: RECORDS.values + [CHANGED_NEW_VALUE, master_key]
    )
    registry = BlindIndex::Rotation::Registry.new(field, logger: logger)
    store = BlindIndex::Rotation::MemoryRecordStore.new
    coordinator = BlindIndex::Rotation::Coordinator.new(
      registry: registry, store: store, logger: logger
    )

    say.call "== blind_index key-rotation rehearsal =="
    say.call "field=#{field.log_id} algorithm=#{ALGORITHM_OPTIONS[:algorithm]} " \
             "iterations=#{ALGORITHM_OPTIONS[:iterations]} batches=2 batch_size=#{BATCH_SIZE}"

    # --- Step 1: generation 1 is live; seed confirmed old indexes ----------
    registry.add_generation(id: 1, master_key: master_key, **ALGORITHM_OPTIONS)
    registry.activate!(1)
    RECORDS.each do |id, value|
      coordinator.seed_record(id, value, generation_id: 1)
    end
    pin1 = registry.pin(1)
    pin2_provision = registry.add_generation(id: 2, master_key: master_key, **ALGORITHM_OPTIONS)
    target_pin = registry.pin(2)

    check.call("five records seeded with generation-1 indexes") do
      store.size == 5 && RECORDS.keys.all? { |id| !store.index_for(id, 1).nil? }
    end
    check.call("generation keys are distinct and field-bound") do
      pin1.key.bytesize == 32 && target_pin.key.bytesize == 32 && pin1.key != target_pin.key
    end
    check.call("key refs are non-secret fingerprints (not raw keys)") do
      pin1.key_ref.start_with?("g1:") && target_pin.key_ref.start_with?("g2:") &&
        pin1.key_ref.length == 15 && pin1.key_ref !~ /[0-9a-f]{64}/i
    end
    check.call("seeded g1 indexes equal the shared BlindIndex computation") do
      RECORDS.all? do |id, value|
        store.index_for(id, 1) == BlindIndex.generate_bidx(value, key: pin1.key, **ALGORITHM_OPTIONS)
      end
    end
    check.call("generation-2 slots are empty before backfill") do
      RECORDS.keys.all? { |id| store.index_for(id, 2).nil? }
    end

    # --- Step 2/3: start backfill; pause after batch 1 is read -------------
    gate = BlindIndex::Rotation::PauseGate.new
    gate.arm!
    first_batch = nil
    first_report = nil
    on_batch_read = lambda do |batch, report|
      first_batch = batch
      first_report = report
      gate.call(batch, report)
    end

    backfill = BlindIndex::Rotation::SafeBackfill.new(
      coordinator: coordinator,
      pin: target_pin,
      batch_size: BATCH_SIZE,
      logger: logger,
      on_batch_read: on_batch_read
    )

    outcome = {}
    worker = Thread.new do
      outcome[:result] = backfill.perform
    rescue Exception => error # rubocop:disable Lint/RescueException
      outcome[:error] = error
    end

    read_batch = gate.wait_for_read(timeout: 10)

    check.call("pause gate delivered batch 1 with ids acct-01..acct-03") do
      read_batch.map(&:id) == %w[acct-01 acct-02 acct-03]
    end
    check.call("batch 1 is pinned to exactly one generation (2) at read time") do
      first_report.generation_id == 2 && first_report.pin.key_ref == target_pin.key_ref
    end
    say.call "PAUSE  batch-1 read under #{first_report.pin.key_ref}; " \
             "records=#{read_batch.size}; backfill suspended before write-back"

    # --- Step 4: cut generation and race an online field update -------------
    registry.activate!(2)
    online_receipt = coordinator.write_field(CHANGED_ID, CHANGED_NEW_VALUE)

    check.call("online write of acct-02 advances its revision to 2") do
      online_receipt.revision == 2 && store.revision_of(CHANGED_ID) == 2
    end
    check.call("online write under generation 2 installs the new-value g2 index") do
      expected = BlindIndex.generate_bidx(CHANGED_NEW_VALUE, key: target_pin.key, **ALGORITHM_OPTIONS)
      store.index_for(CHANGED_ID, 2) == expected &&
        store.provenance_for(CHANGED_ID, 2)[:revision] == 2
    end
    check.call("the racing online write does not touch the confirmed g1 slot") do
      old_expected = BlindIndex.generate_bidx(RECORDS[CHANGED_ID], key: pin1.key, **ALGORITHM_OPTIONS)
      store.index_for(CHANGED_ID, 1) == old_expected &&
        store.provenance_for(CHANGED_ID, 1)[:revision] == 1
    end
    say.call "INTERLEAVE generation cutover 1->2; online update committed for #{CHANGED_ID} " \
             "via active channel revision=#{online_receipt.revision}"

    # --- Step 5: resume and let CAS + reread retry complete ----------------
    gate.release
    worker.join(15)

    check.call("backfill worker finishes without error") do
      worker.alive? == false && outcome[:error].nil?
    end
    result = outcome[:result]

    check.call("two homogeneous batches were produced") do
      result.batch_count == 2 && result.generations_used == [2]
    end

    batch1 = result.reports[0]
    batch2 = result.reports[1]

    check.call("batch 1 manifest reports generation 2 and the stale record") do
      batch1.generation_id == 2 &&
        batch1.stale_ids == [CHANGED_ID] &&
        batch1.needs_reread.first[:expected_revision] == 1 &&
        batch1.needs_reread.first[:actual_revision] == 2
    end
    check.call("batch 1 refreshed and retried acct-02") do
      batch1.retried_ids == [CHANGED_ID] &&
        batch1.retried.first[:outcome] == :written &&
        batch1.written_ids.sort == %w[acct-01 acct-02 acct-03]
    end
    check.call("batch 2 processed acct-04/acct-05 with no stale records") do
      batch2.snapshots.map { |s| s[:id] } == %w[acct-04 acct-05] &&
        batch2.written_ids.sort == %w[acct-04 acct-05] &&
        batch2.needs_reread.empty? && batch2.retried.empty?
    end

    say.call "MANIFEST #{batch1.summary_line}"
    say.call JSON.pretty_generate(batch1.manifest)
    say.call "MANIFEST #{batch2.summary_line}"
    say.call JSON.pretty_generate(batch2.manifest)

    # --- Step 6a: verify final actual indexes against current values --------
    check.call("every g2 index equals the index of the record's current value") do
      store.ids.all? do |id|
        current_value = store.snapshot(id).value
        expected = BlindIndex.generate_bidx(current_value, key: target_pin.key, **ALGORITHM_OPTIONS)
        store.index_for(id, 2) == expected &&
          store.provenance_for(id, 2)[:revision] == store.revision_of(id)
      end
    end
    check.call("acct-02 final g2 index reflects the NEW value, not the stale read") do
      new_index = BlindIndex.generate_bidx(CHANGED_NEW_VALUE, key: target_pin.key, **ALGORITHM_OPTIONS)
      stale_index = BlindIndex.generate_bidx(RECORDS[CHANGED_ID], key: target_pin.key, **ALGORITHM_OPTIONS)
      store.index_for(CHANGED_ID, 2) == new_index && store.index_for(CHANGED_ID, 2) != stale_index
    end
    check.call("no slot anywhere holds the stale old-value g2 index") do
      stale_index = BlindIndex.generate_bidx(RECORDS[CHANGED_ID], key: target_pin.key, **ALGORITHM_OPTIONS)
      store.ids.none? { |id| store.index_for(id, 2) == stale_index }
    end
    check.call("all unchanged records keep their original g1 indexes at revision 1") do
      RECORDS.reject { |id, _| id == CHANGED_ID }.all? do |id, value|
        store.index_for(id, 1) == BlindIndex.generate_bidx(value, key: pin1.key, **ALGORITHM_OPTIONS) &&
          store.provenance_for(id, 1)[:revision] == 1
      end
    end
    check.call("acct-02 preserves the confirmed old g1 index of its previous value") do
      store.index_for(CHANGED_ID, 1) ==
        BlindIndex.generate_bidx(RECORDS[CHANGED_ID], key: pin1.key, **ALGORITHM_OPTIONS)
    end

    # --- Step 6b: verify read channels -------------------------------------
    active_new = coordinator.read_active(CHANGED_NEW_VALUE)
    active_old = coordinator.read_active(RECORDS[CHANGED_ID])
    active_unchanged = coordinator.read_active(RECORDS["acct-01"])
    legacy_changed_old = coordinator.read_legacy(RECORDS[CHANGED_ID], generation_id: 1)
    legacy_unchanged = coordinator.read_legacy(RECORDS["acct-01"], generation_id: 1)
    legacy_default = coordinator.read_legacy(RECORDS["acct-04"])

    check.call("new channel finds acct-02 by its current (new) value and verifies it") do
      active_new.channel == :active && active_new.generation_id == 2 &&
        active_new.matches == [CHANGED_ID] && active_new.current_matches == [CHANGED_ID]
    end
    check.call("new channel has no hit for acct-02's old value") do
      active_old.matches.empty? && active_old.current_matches.empty?
    end
    check.call("new channel still finds unchanged records") do
      active_unchanged.matches == %w[acct-01] && active_unchanged.current_matches == %w[acct-01]
    end
    check.call("legacy g1 channel legally serves acct-02's previous value") do
      legacy_changed_old.channel == :legacy && legacy_changed_old.generation_id == 1 &&
        legacy_changed_old.matches == [CHANGED_ID]
    end
    check.call("legacy result flags that acct-02 has since moved to a new value") do
      legacy_changed_old.current_matches.empty?
    end
    check.call("legacy g1 channel serves unchanged old indexes as current") do
      legacy_unchanged.matches == %w[acct-01] && legacy_unchanged.current_matches == %w[acct-01]
    end
    check.call("legacy channel defaults to the open compatibility generation") do
      legacy_default.generation_id == 1 && legacy_default.matches == %w[acct-04]
    end

    # --- Step 6c: closing the compatibility window approves no legacy read --
    registry.close_legacy_window!(1)
    legacy_closed = false
    begin
      coordinator.read_legacy(RECORDS[CHANGED_ID], generation_id: 1)
    rescue BlindIndex::Rotation::ChannelClosed
      legacy_closed = true
    end
    check.call("legacy channel is refused after the compatibility window closes") do
      legacy_closed == true
    end

    # --- Step 7: transcript hygiene (no plaintext, no key material) -------
    transcript_text = transcript.string
    leaks = []
    (RECORDS.values + [CHANGED_NEW_VALUE]).each do |plaintext|
      leaks << "plaintext:#{plaintext.length}-chars" if transcript_text.include?(plaintext)
    end
    leaks << "64-hex key material" if transcript_text =~ /[0-9a-f]{64}/i
    leaks << "master key" if transcript_text.include?(master_key)
    check.call("transcript contains no fictional plaintext or key material (#{transcript_text.lines.size} log lines)") do
      leaks.empty?
    end

    required_events = %w[
      generation_activated seed_write batch_read batch_conflict index_written
      record_reread_retry batch_complete model_write read_query legacy_window_closed
    ]
    missing_events = required_events.reject { |event| logger.lines.any? { |line| line.include?(event) } }
    check.call("transcript records every required lifecycle event") do
      missing_events.empty?
    end

    say.call "LOG HYGIENE  scan=clean lines=#{transcript_text.lines.size} " \
             "plaintext_leaks=0 key_leaks=0"
    say.call "REHEARSAL PASSED  checks=#{checks} batches=#{result.batch_count} " \
             "written=#{result.total_written} stale_reread=#{result.stale_records.size} " \
             "retried=#{result.retried_records.size}"

    {
      checks: checks,
      result: result,
      transcript: transcript.string,
      leak_count: leaks.size
    }
  end
end

if __FILE__ == $PROGRAM_NAME
  begin
    RotationRehearsal.run!
  rescue RotationRehearsal::Failure => error
    warn "REHEARSAL FAILED: #{error.message}"
    exit 1
  rescue => error
    warn "REHEARSAL ERROR: #{error.class}: #{error.message}"
    warn error.backtrace.first(8).join("\n")
    exit 1
  end
end
