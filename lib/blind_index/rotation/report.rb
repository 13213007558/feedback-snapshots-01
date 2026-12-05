module BlindIndex
  module Rotation
    # Raised when a read channel targets a generation that is not an approved
    # active or in-window legacy channel.
    class ChannelClosed < BlindIndex::Error
    end

    class WriteReceipt
      attr_reader :id, :generation_id, :key_ref, :revision

      def initialize(id:, generation_id:, key_ref:, revision:)
        @id = id
        @generation_id = generation_id
        @key_ref = key_ref
        @revision = revision
      end

      def to_h
        {id: id, generation: generation_id, key_ref: key_ref, revision: revision}
      end
    end

    # Result of one approved read channel query. +matches+ are record ids whose
    # generation slot equals the index of the queried value; +current_matches+
    # is the subset whose stored index also agrees with the record's present
    # field value under the same pin (used by the new/current channel).
    class QueryResult
      attr_reader :channel, :pin, :matches, :current_matches

      def initialize(channel:, pin:, matches:, current_matches:)
        @channel = channel
        @pin = pin
        @matches = matches.dup
        @current_matches = current_matches.dup
      end

      def hits
        matches.size
      end

      def generation_id
        pin.generation_id
      end

      def key_ref
        pin.key_ref
      end

      def to_h
        {
          channel: channel,
          field: pin.field.log_id,
          generation: pin.generation_id,
          key_ref: pin.key_ref,
          matches: matches,
          current_matches: current_matches
        }
      end
    end

    # The per-batch manifest required by the rotation run: which field and key
    # generation the batch was pinned to, what it read, what it wrote, and
    # exactly which records had to be re-read after losing the race.
    class BatchReport
      attr_reader :batch_id, :pin, :read_at, :finished_at, :snapshots,
                  :written, :needs_reread, :retried

      def initialize(batch_id:, pin:, snapshots:)
        @batch_id = batch_id
        @pin = pin
        @read_at = Time.now.utc
        @finished_at = nil
        @snapshots = snapshots.map { |snapshot| {id: snapshot.id, revision: snapshot.revision} }
        @written = []
        @needs_reread = []
        @retried = []
      end

      def generation_id
        pin.generation_id
      end

      def field_log_id
        pin.field.log_id
      end

      def finish!
        @finished_at = Time.now.utc
      end

      def written_ids
        @written.uniq
      end

      def stale_ids
        @needs_reread.map { |entry| entry[:id] }
      end

      def retried_ids
        @retried.map { |entry| entry[:id] }
      end

      # A batch is homogeneous by construction: the pin is frozen at open.
      def mixed_generation?
        false
      end

      def manifest
        {
          batch_id: batch_id,
          field: field_log_id,
          generation: generation_id,
          key_ref: pin.key_ref,
          algorithm: pin.algorithm.to_s,
          read_records: snapshots.map { |s| s[:id] },
          read_revisions: snapshots.each_with_object({}) { |s, h| h[s[:id]] = s[:revision] },
          written: written_ids,
          needs_reread: needs_reread,
          retried: retried,
          counts: {
            read: snapshots.size,
            written: written_ids.size,
            stale: needs_reread.size,
            retried: retried.size
          }
        }
      end

      def summary_line
        counts = manifest[:counts]
        stale_list = stale_ids.join(",")
        "batch=#{batch_id} field=#{field_log_id} generation=#{generation_id} " \
          "key_ref=#{pin.key_ref} read=#{counts[:read]} written=#{counts[:written]} " \
          "stale=#{counts[:stale]} reread=#{counts[:retried]} stale_ids=#{stale_list.empty? ? "-" : stale_list}"
      end
    end

    class BackfillResult
      attr_reader :reports

      def initialize(reports)
        @reports = reports
      end

      def batch_count
        reports.size
      end

      def total_written
        reports.sum { |report| report.written_ids.size }
      end

      def stale_records
        reports.flat_map(&:needs_reread)
      end

      def retried_records
        reports.flat_map(&:retried)
      end

      def generations_used
        reports.map(&:generation_id).uniq
      end

      def to_h
        {
          batches: reports.map(&:manifest),
          totals: {
            batches: batch_count,
            written: total_written,
            stale: stale_records.size,
            retried: retried_records.size,
            generations: generations_used
          }
        }
      end
    end
  end
end
