# frozen_string_literal: true

module SolidQueue
  # Records each accepted retry intent for a failed execution, so replaying the
  # same intent—during a reload, a retried request, or a dual-write cutover—
  # doesn't start the work twice, and every accepted intent reaches one final
  # outcome.
  #
  # Local integer ids (job ids and failed execution ids) are assigned by each
  # queue database independently, so they can't identify an intent across
  # stores. The rows here are keyed by the failed execution's durable
  # +failure_key+ plus the caller's +intent_key+ instead.
  class FailureDisposition < Record
    DISPATCHED = "dispatched"

    STATUSES = %w[ dispatched succeeded failed discarded ].freeze

    # A separate ledger database, reachable from every queue database in the
    # transition, is optional. Without it the ledger lives in the queue
    # database and deduplicates intents per store.
    def self.ledger_connection_config
      configured = SolidQueue.failure_disposition_connects_to
      configured.is_a?(Hash) && configured.key?(:database) ? configured.fetch(:database).fetch(:writing) : configured
    end

    establish_connection ledger_connection_config if SolidQueue.failure_disposition_connects_to

    scope :for_reference, ->(reference) { where(failure_key: reference) }
    scope :for_business_key, ->(business_key) { where(business_key: business_key) }
    scope :terminal, -> { where.not(finished_at: nil) }
    scope :unfinished, -> { where(finished_at: nil) }

    class << self
      # Older installations only get the ledger after running
      # solid_queue:update. Every path degrades to the pre-ledger behaviour
      # until then instead of failing job processing.
      def table_exists?
        return true if @table_exists

        @table_exists = connection_pool.with_connection { |connection| connection.table_exists?(table_name) }
      rescue ActiveRecord::ActiveRecordError
        false
      end

      # Reserves +intent_key+ for +failure_key+. Returns the disposition only
      # when this call created it. A concurrent or repeated claim gets nil and
      # must not dispatch the job again.
      #
      # A disposition that is still unfinished records the local job row that
      # is currently executing the intent, so later finalization can find it.
      # That +job_id+ is store-local bookkeeping, not a cross-store
      # association: a shared ledger may live in a different database from any
      # queue's jobs table.
      def claim!(failure_key:, business_key:, intent_key:, job_id: nil)
        return unless table_exists?

        attributes = {
          failure_key: failure_key,
          business_key: business_key,
          intent_key: intent_key,
          job_id: job_id,
          status: DISPATCHED,
          created_at: Time.current,
          updated_at: Time.current
        }

        inserted = if supports_insert_conflict_target?
          insert(attributes, unique_by: [ :failure_key, :intent_key ]).any?
        else
          create!(attributes)
          true
        end

        return unless inserted

        disposition = find_by!(failure_key: failure_key, intent_key: intent_key)
        claim_attempt!(disposition, job_id: job_id) if job_id
        disposition
      end

      # A retried job keeps its row and its job id across the retry, so the
      # same intent can be dispatched again after an interrupted run (a
      # crashed worker, a released claim). Reopening it lets that execution
      # record its final result; a retry for a job that already finished is
      # still rejected.
      def reopen_interrupted_attempt(failure_key, intent_key, job_id)
        return unless table_exists? && failure_key && intent_key && job_id

        where(failure_key: failure_key, intent_key: intent_key, job_id: job_id, status: DISPATCHED)
          .update_all(finished_at: nil, updated_at: Time.current)
      end

      # In the shared-ledger setup the same intent can only be claimed once
      # across all stores. Each claim also records its local attempt so both
      # stores can see the work is in flight and which local row owns it.
      def claim_attempt!(disposition, job_id:)
        return unless disposition && table_exists?

        FailureDispositionAttempt.claim!(
          failure_disposition_id: disposition.id,
          failure_key: disposition.failure_key,
          intent_key: disposition.intent_key,
          job_id: job_id
        )
      end

      # A retried job carries the intent it's executing in its serialized
      # arguments. That pair identifies the disposition in a shared ledger;
      # local job ids can't, because each store assigns its own. When the token
      # is gone (for example Active Job re-enqueued the job for another
      # automatic retry), a single outstanding intent for the work item is
      # unambiguously the one this execution belongs to.
      def record_outcome(job, outcome:)
        return unless table_exists?

        token = job.arguments["solid_queue_failure_disposition"] if job.arguments.is_a?(Hash)

        if token.is_a?(Hash)
          closed = where(failure_key: token["failure_key"], intent_key: token["intent_key"], finished_at: nil)
            .update_all(status: outcome, finished_at: Time.current, updated_at: Time.current)
          return if closed > 0
        end

        unfinished = where(failure_key: job.failure_key, finished_at: nil)
        if unfinished.count == 1
          unfinished.first.update_columns(status: outcome, finished_at: Time.current, updated_at: Time.current)
        end
      rescue ActiveRecord::ActiveRecordError => error
        SolidQueue.instrument(:failure_disposition_error, job_id: job.id, error: error)
      end

      # Bulk discards delete jobs without running destroy callbacks. Close the
      # intents they were executing so no accepted retry is left unfinished.
      def close_for_jobs(job_ids, outcome: "discarded")
        return unless table_exists?

        references = Job.where(id: Array(job_ids)).pluck(:active_job_id).compact_blank
        where(failure_key: references, finished_at: nil)
          .update_all(status: outcome, finished_at: Time.current, updated_at: Time.current)
      end

      def shared?
        SolidQueue.failure_disposition_connects_to.present?
      end

      # Business-level view keyed by the original work item: how many retry
      # intents were accepted, what each one was, and which have reached a
      # final result. Safe to call with either the failure key or the
      # underlying job's business key.
      def summary_for(reference)
        unless table_exists? && column_names.include?("business_key")
          return { reference: reference, intents: [], accepted: 0, unfinished: 0, succeeded: 0, failed: 0, discarded: 0 }
        end

        dispositions = for_reference(reference).or(for_business_key(reference)).order(:id)
        {
          reference: reference,
          intents: dispositions.map do |disposition|
            {
              intent_key: disposition.intent_key,
              failure_key: disposition.failure_key,
              business_key: disposition.business_key,
              status: disposition.status,
              finished_at: disposition.finished_at
            }
          end,
          accepted: dispositions.size,
          unfinished: dispositions.unfinished.size,
          succeeded: dispositions.where(status: "succeeded").size,
          failed: dispositions.where(status: "failed").size,
          discarded: dispositions.where(status: "discarded").size
        }
      end
    end

    def terminal?
      finished_at.present?
    end
  end
end
