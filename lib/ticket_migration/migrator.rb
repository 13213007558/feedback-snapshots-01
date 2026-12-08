# frozen_string_literal: true

require 'securerandom'
require 'thread'

require_relative 'scripts'

module TicketMigration
  # Drives a live, reversible migration of backoff tickets between two
  # independent Redis servers while writers keep creating, renewing and
  # withdrawing keys.
  #
  # Correctness rests on three guarantees enforced entirely by the server-side
  # Lua primitives (never by client read/modify/write):
  #
  #   1. No revival. Withdrawn keys carry a permanent tombstone; {#drain} and
  #      {#migrate_key} propagate it, and every merge refuses to write over one
  #      and deletes any stale live copy it meets.
  #   2. Deadlines only move forward, and are carried as absolute PEXPIREAT
  #      instants, so a renewed ticket keeps the exact instant it was promised
  #      regardless of which server is authoritative or how their clocks skew.
  #   3. Cutover is a dual-write window rather than a flag flip, so a write
  #      landing during migration cannot be lost on either side.
  class Migrator
    # Per-key outcome of one merge, used for the final acceptance report.
    Outcome = Struct.new(:key, :status, :source_deadline, :target_deadline,
                         :tombstoned, :at_ms, keyword_init: true)

    # Which side writers treat as authoritative for single-write operations.
    # :dual means both sides are written for every mutation (a cutover window).
    attr_reader :authority, :epoch

    def initialize(source_store, target_store, key_prefix: 'backoff:ticket:')
      @source = source_store
      @target = target_store
      @key_prefix = key_prefix
      @authority = :source
      @epoch = 1
      @dual_write = false
      @outcomes = []
      @mutex = Mutex.new
      # Both stores stamp receipts and tombstones with the migrator's epoch.
      epoch_provider = -> { @epoch }
      @source.epoch_provider = epoch_provider
      @target.epoch_provider = epoch_provider
    end

    # True once the migration window has opened: every mutation is then applied
    # to both servers for the rest of the round trip, so no authority handoff
    # ever introduces a single-sided write gap.
    def dual_write?
      @dual_write
    end

    attr_reader :outcomes, :key_prefix

    def source
      @source
    end

    def target
      @target
    end

    # All logical ticket keys a side currently has something to say about: live
    # tickets plus keys protected by a tombstone. Both must be migrated, because a
    # withdrawn key whose live copy is already gone still carries a tombstone the
    # other side must learn.
    def keys_on(store)
      pattern = "#{@key_prefix}*"
      (store.backend.scan_keys(pattern) + store.backend.tombstone_keys(pattern)).uniq.sort
    end

    # Migrate one key atomically. Reads the source state, then runs the merge
    # primitive on the target. Safe to re-run (idempotent): a second pass finds
    # the target already at an equal-or-later deadline (or already tombstoned)
    # and reports +skipped+/+tomb+.
    def migrate_key(key)
      merge_one_way(@source, @target, key)
    end

    # Migrate a slice of the keyspace. Yields after each key so a test can inject
    # concurrent renewals/deletions mid-batch. Returns the outcomes produced.
    def migrate_batch(keys)
      keys.map do |key|
        outcome = migrate_key(key)
        yield(key, outcome) if block_given?
        outcome
      end
    end

    # ------------------------------------------------------------- cutover
    # Authority phases, each handoff tagged with a fresh, strictly increasing
    # epoch. The dual-write window stays open across every handoff:
    #
    #   source-only (1) --begin_migration----> dual (2, backfill A->B, drain)
    #   dual (2)        --bump(:target)------> target authority, still dual (3)
    #   dual (3)        --bump(:source)------> source authority, still dual (4)
    #
    # Because writers mirror to both servers for the whole window, no handoff
    # ever introduces a single-sided write gap where a write could be lost.
    def begin_migration
      bump_epoch
      @authority = :dual
      @dual_write = true
      self
    end

    # Record an authority handoff (A -> B or B -> A) while the dual-write window
    # stays open. The epoch bump marks the new phase in receipts and tombstones
    # without introducing a single-sided write gap.
    def bump_authority_epoch(side)
      raise ArgumentError, "unknown authority #{side.inspect}" unless %i[source target].include?(side)

      bump_epoch
      @authority = side
      self
    end

    # Repeatedly merge from +from+ to +to+ until a clean pass changes nothing,
    # bounding convergence to a handful of passes under continuous writes.
    def drain(from, to, max_passes: 5)
      passes = 0
      loop do
        passes += 1
        keys = keys_on(from)
        changed = 0
        keys.each do |key|
          outcome = merge_one_way(from, to, key)
          changed += 1 if %w[merged tombstone].include?(outcome.status)
        end
        break if changed.zero? || passes >= max_passes
      end
      passes
    end

    def merge_one_way(from, to, key)
      value = from.backend.get(key)
      source_tomb_epoch = from.backend.tomb_epoch(key)
      source_deadline = from.backend.deadline_of(key)
      source_epoch = from.receipt_epoch(key)

      # A key that is neither alive nor tombstoned on the source has nothing to
      # say; leave the destination untouched rather than fabricating state.
      if value.nil? && source_tomb_epoch.zero?
        return record(Outcome.new(key: key, status: 'noop', source_deadline: source_deadline,
                                  target_deadline: to.backend.deadline_of(key),
                                  tombstoned: false, at_ms: now))
      end

      deadline = source_deadline && source_deadline.positive? ? source_deadline : -2
      status, target_deadline, = to.backend.merge_ticket(
        key, value || '', deadline, source_tomb_epoch, receipt_id, source_epoch
      )

      record(Outcome.new(key: key, status: status, source_deadline: source_deadline,
                         target_deadline: target_deadline,
                         tombstoned: %w[tombstone tomb].include?(status), at_ms: now))
    end

    private

    def bump_epoch
      @mutex.synchronize { @epoch += 1 }
    end

    def record(outcome)
      @mutex.synchronize { @outcomes << outcome }
      outcome
    end

    def receipt_id
      SecureRandom.hex(8)
    end

    def now
      [@source.backend.now_ms, @target.backend.now_ms].max
    end
  end
end
