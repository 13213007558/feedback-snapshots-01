module BlindIndex
  module Rotation
    # Generation-pinned, race-safe batch backfill.
    #
    # Each batch resolves one frozen Pin (the approved rotation target) when
    # the page is read. Indexes are computed from the snapshots taken at read
    # time, but install is conditional on the snapshot revision: if an online
    # write moved a record between read and write-back, the CAS raises
    # Conflict, the stale index is discarded, the record is reported in
    # BatchReport#needs_reread and then re-read and retried under the same
    # homogeneous batch pin. A generation cutover during the pause cannot mix
    # generations inside a batch because the Pin object never changes.
    class SafeBackfill
      attr_reader :pin, :batch_size, :reread_rounds

      def initialize(coordinator:, pin:, batch_size: 1000, logger: NullLogger.new,
                     on_batch_read: nil, reread_rounds: 3)
        @coordinator = coordinator
        @store = coordinator.store
        @pin = pin
        @batch_size = batch_size
        @logger = logger
        @on_batch_read = on_batch_read
        @reread_rounds = reread_rounds
      end

      def perform
        reports = []
        cursor = 0
        batch_number = 0

        loop do
          page = @store.find_batch(batch_size: batch_size, cursor: cursor)
          break if page.snapshots.empty?

          batch_number += 1
          reports << process_batch(page.snapshots, batch_number)
          cursor = page.cursor
          break if page.finished
        end

        BackfillResult.new(reports)
      end

      private

      def process_batch(snapshots, batch_number)
        report = BatchReport.new(batch_id: "batch-#{batch_number}", pin: pin, snapshots: snapshots)

        logger.event(
          "batch_read",
          batch_id: report.batch_id,
          field: pin.field.log_id,
          generation: pin.generation_id,
          key_ref: pin.key_ref,
          records: snapshots.size
        )

        # Pause point for the pausable record double / operational hooks.
        @on_batch_read&.call(snapshots, report)

        snapshots.each do |snapshot|
          conflict = attempt_write(snapshot, report, source: :batch)
          if conflict.is_a?(Conflict)
            report.needs_reread << {
              id: conflict.id,
              reason: :revision_changed,
              expected_revision: conflict.expected_revision,
              actual_revision: conflict.actual_revision
            }
          end
        end

        retry_stale_records(report)

        report.finish!
        logger.event(
          "batch_complete",
          batch_id: report.batch_id,
          field: pin.field.log_id,
          generation: pin.generation_id,
          key_ref: pin.key_ref,
          records: report.snapshots.size,
          written: report.written_ids.size,
          stale: report.needs_reread.size,
          retried: report.retried.size
        )

        report
      end

      # Computes from the snapshot value and installs conditionally. Returns
      # true on success or the Conflict object when the row moved.
      def attempt_write(snapshot, report, source:)
        index = pin.compute(snapshot.value)
        @store.write_index_if_current!(
          snapshot.id,
          pin.generation_id,
          index,
          expected_revision: snapshot.revision,
          key_ref: pin.key_ref
        )

        report.written << snapshot.id
        logger.event(
          "index_written",
          batch_id: report.batch_id,
          id: snapshot.id,
          generation: pin.generation_id,
          key_ref: pin.key_ref,
          revision: snapshot.revision,
          source: source
        )
        true
      rescue Conflict => error
        logger.event(
          "batch_conflict",
          batch_id: report.batch_id,
          id: error.id,
          generation: pin.generation_id,
          reason: error.class.name.split("::").last,
          expected_revision: error.expected_revision,
          actual_revision: error.actual_revision
        )
        error
      end

      def retry_stale_records(report)
        report.needs_reread.each do |entry|
          id = entry[:id]
          outcome = nil

          reread_rounds.times do |round|
            current = @store.snapshot(id)
            result = attempt_write(current, report, source: :reread)
            if result == true
              report.retried << {
                id: id,
                outcome: :written,
                rounds: round + 1,
                revision: current.revision,
                generation: pin.generation_id
              }
              logger.event(
                "record_reread_retry",
                batch_id: report.batch_id,
                id: id,
                generation: pin.generation_id,
                round: round + 1,
                revision: current.revision,
                outcome: :written
              )
              outcome = :written
              break
            end
          end

          unless outcome
            report.retried << {id: id, outcome: :exhausted, generation: pin.generation_id}
            logger.event(
              "reread_retry_exhausted",
              batch_id: report.batch_id,
              id: id,
              generation: pin.generation_id,
              reason: :repeated_conflict,
              outcome: :exhausted
            )
          end
        end
      end

      def logger
        @logger || NullLogger.new
      end
    end
  end
end
