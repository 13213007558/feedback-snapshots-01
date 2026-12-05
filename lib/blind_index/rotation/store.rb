module BlindIndex
  module Rotation
    # A point-in-time view of one record as read by a batch. It deliberately
    # carries the field value the batch computed from alongside the revision
    # token that makes write-back conditional.
    RecordSnapshot = Struct.new(:id, :value, :revision, keyword_init: true)

    # Raised when a batch's conditional write loses the race with an online
    # write (or any other mutation) of the same record. The stale index is
    # never written; the caller re-reads and retries.
    class Conflict < StandardError
      attr_reader :id, :expected_revision, :actual_revision

      def initialize(id:, expected_revision:, actual_revision:)
        @id = id
        @expected_revision = expected_revision
        @actual_revision = actual_revision
        super("revision conflict for record #{id}: expected #{expected_revision}, actual #{actual_revision}")
      end
    end

    # One page of the record double, using a stable insertion order and offset
    # cursor. Production adapters map this to find_in_batches / keyset pages.
    BatchPage = Struct.new(:snapshots, :cursor, :finished, keyword_init: true)

    # The mutable record behind the double. Index slots are keyed by generation
    # id, mirroring separate index columns per key generation.
    class StoredRecord
      attr_accessor :id, :value, :revision
      attr_reader :indexes, :provenance

      def initialize(id:, value:, revision: 1)
        @id = id.to_s
        @value = value
        @revision = revision.to_i
        @indexes = {}
        @provenance = {}
      end
    end

    # Pausable local record double used by the rehearsal and tests.
    #
    # Every field mutation bumps a monotonic +revision+; index write-backs are
    # compare-and-swap on that revision, so a batch that read revision N can
    # only install an index while the record is still at revision N.
    class MemoryRecordStore
      def initialize(records = [])
        @mutex = Mutex.new
        @records = {}
        @order = []
        records.each { |record| add_record(record) }
      end

      def add_record(id:, value:, revision: 1)
        synchronize do
          raise ArgumentError, "Duplicate record id: #{id}" if @records.key?(id.to_s)
          record = StoredRecord.new(id: id, value: value, revision: revision)
          @records[record.id] = record
          @order << record.id
          record
        end
      end

      def find_batch(batch_size:, cursor: 0)
        batch_size = batch_size.to_i
        raise ArgumentError, "batch_size must be positive" if batch_size <= 0

        synchronize do
          ids = @order.drop(cursor).first(batch_size)
          snapshots = ids.map { |id| snapshot_locked(id) }
          next_cursor = cursor + ids.size
          BatchPage.new(
            snapshots: snapshots,
            cursor: next_cursor,
            finished: next_cursor >= @order.size
          )
        end
      end

      def snapshot(id)
        synchronize { snapshot_locked(id) }
      end

      def revision_of(id)
        synchronize { fetch_locked(id).revision }
      end

      # Simulates an online model write to the sensitive field: the value
      # changes and the revision token advances exactly once.
      def mutate_field!(id, value)
        synchronize do
          record = fetch_locked(id)
          record.value = value
          record.revision += 1
          record.revision
        end
      end

      # Conditional index install used by batch backfill. Raises Conflict when
      # the record moved after the batch read it, leaving the existing index
      # slot untouched.
      def write_index_if_current!(id, generation_id, index, expected_revision:, key_ref:)
        synchronize do
          record = fetch_locked(id)
          if record.revision != expected_revision
            raise Conflict.new(
              id: record.id,
              expected_revision: expected_revision,
              actual_revision: record.revision
            )
          end
          install_index_locked(record, generation_id, index, key_ref)
          true
        end
      end

      # Unconditional install used by the approved model write channel, which
      # performs the field mutation and index update together.
      def write_index!(id, generation_id, index, key_ref:)
        synchronize do
          record = fetch_locked(id)
          install_index_locked(record, generation_id, index, key_ref)
          true
        end
      end

      def index_for(id, generation_id)
        synchronize { fetch_locked(id).indexes[generation_id.to_i] }
      end

      def provenance_for(id, generation_id)
        synchronize { fetch_locked(id).provenance[generation_id.to_i] }
      end

      def find_ids_by_index(generation_id, index)
        synchronize do
          @order.select do |id|
            @records[id].indexes[generation_id.to_i] == index
          end
        end
      end

      def size
        synchronize { @order.size }
      end

      def ids
        synchronize { @order.dup }
      end

      private

      def synchronize(&block)
        @mutex.synchronize(&block)
      end

      def fetch_locked(id)
        @records.fetch(id.to_s) { raise ArgumentError, "Unknown record id: #{id}" }
      end

      def snapshot_locked(id)
        record = fetch_locked(id)
        RecordSnapshot.new(id: record.id, value: record.value, revision: record.revision)
      end

      def install_index_locked(record, generation_id, index, key_ref)
        generation_id = generation_id.to_i
        record.indexes[generation_id] = index
        record.provenance[generation_id] = {
          revision: record.revision,
          key_ref: key_ref,
          written_at: Time.now.utc
        }
      end
    end
  end
end
