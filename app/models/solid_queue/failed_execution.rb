# frozen_string_literal: true

require "digest"

module SolidQueue
  class FailedExecution < Execution
    include Dispatching, Batchable

    class ReferenceMismatch < StandardError; end
    class NotFound < StandardError; end

    serialize :error, coder: JSON

    before_save :expand_error_details_from_exception, if: :exception
    before_create :assign_failure_identity

    attr_accessor :exception

    class << self
      # Bulk retry. The jobs can be copies from another database, so they're
      # resolved by failure identity rather than by their local job ids.
      def retry_all(jobs, intent_key: nil, business_key: nil)
        SolidQueue.instrument(:retry_all, jobs_size: jobs.size) do |payload|
          transaction do
            executions = lock_all_from_jobs(jobs).uniq(&:failure_key)
            retried = executions.filter_map do |failed_execution|
              disposition = failed_execution.claim_retry(intent_key: intent_key, business_key: business_key)
              [ failed_execution, disposition ] if disposition
            end

            retried.each do |failed_execution, disposition|
              failed_execution.job.record_failure_disposition(disposition)
            end

            job_ids = retried.map { |failed_execution, _| failed_execution.job_id }
            Job.where(id: job_ids).find_each(&:reset_execution_counters)

            payload[:size] = dispatch_jobs(job_ids)
          end
        end
      end

      # Retries the failed execution that belongs to +reference+—an Active Job
      # id, an explicit failure key, or a failure uid—instead of trusting a
      # local integer id that another database may have reused. Returns the
      # accepted disposition, or nil when there is no matching failed execution
      # in this database.
      def retry_by_reference(reference, intent_key: nil, business_key: nil)
        failed_execution = find_by_reference(reference)
        failed_execution&.retry(reference: reference, intent_key: intent_key, business_key: business_key)
      end

      # Same as retry_by_reference, but refuses to report success when this
      # database has no failed execution for the given reference.
      def retry_by_reference!(reference, intent_key: nil, business_key: nil)
        find_by_reference(reference) or raise NotFound, "No failed execution found for reference #{reference.inspect}"
        retry_by_reference(reference, intent_key: intent_key, business_key: business_key)
      end

      def find_by_reference(reference)
        return if reference.blank?

        for_reference(reference).order(created_at: :desc, id: :desc).first
      end

      # Matches rows that predate the failure_key column too, through the job's
      # Active Job id, so a database can resolve a reference it received before
      # the migration ran.
      def for_reference(reference)
        for_references([ reference ])
      end

      def for_references(references)
        references = Array(references).compact_blank
        return none if references.empty?

        by_job = where(job_id: Job.where(active_job_id: references).select(:id))
        return by_job unless failure_identity_migrated?

        # A reference can be either the work item or one specific failed
        # attempt; both resolve to the same failed execution.
        where(failure_key: references).or(where(failure_uid: references)).or(by_job)
      end

      # Installations that haven't run solid_queue:update yet keep the old
      # local-id behaviour instead of failing on missing columns.
      def failure_identity_migrated?
        @failure_identity_migrated = column_names.include?("failure_key") if @failure_identity_migrated.nil?
        @failure_identity_migrated
      end

      private
        def lock_all_from_jobs(jobs)
          references = jobs.filter_map { |job| job.failure_key.presence }
          job_ids = jobs.select { |job| job.failure_key.blank? }.map(&:id)

          scope = if references.present?
            for_references(references)
          else
            none
          end
          scope = scope.or(where(job_id: job_ids)) if job_ids.present?

          scope.order(:job_id).lock.includes(:job)
        end
    end

    # The durable identity of the work item behind this failure. Each queue
    # database assigns its own local ids, so retries must travel by this value.
    def failure_key
      (has_attribute?(:failure_key) && self[:failure_key]).presence || job&.failure_key
    end

    # Identity of this particular failed attempt, used to tell a replay of the
    # same retry intent apart from a genuinely new retry after another failure.
    def failure_uid
      (has_attribute?(:failure_uid) && self[:failure_uid]).presence || derived_failure_uid
    end

    def retry(reference: nil, intent_key: nil, business_key: nil)
      if reference.present? && self.class.failure_identity_migrated? && reference != failure_key && reference != failure_uid
        raise ReferenceMismatch, "Failed execution #{failure_uid} does not belong to reference #{reference.inspect}"
      end

      SolidQueue.instrument(:retry, job_id: job.id, failure_key: failure_key) do |payload|
        transaction do
          with_lock do
            persist_failure_identity
            disposition = claim_retry(intent_key: intent_key, business_key: business_key)
            next unless disposition

            job.reset_execution_counters
            job.record_failure_disposition(disposition)
            job.prepare_for_execution
            payload[:intent_key] = disposition.intent_key
            destroy!
            disposition
          end
        end
      end
    end

    # Represents the pre-migration path, where retries still go by local id
    # and there is no ledger available to deduplicate them. Truthy so callers
    # still dispatch, but it records nothing.
    class UnclaimedDisposition
      def failure_key = nil
      def intent_key = nil
      def business_key = nil
      def update_columns(*) = nil
    end

    def claim_retry(intent_key: nil, business_key: nil)
      return UnclaimedDisposition.new unless self.class.failure_identity_migrated?

      intent_key ||= retry_intent_key
      business_key ||= failure_key

      claimed = FailureDisposition.transaction(requires_new: true) do
        FailureDisposition.claim!(
          failure_key: failure_key,
          business_key: business_key,
          intent_key: intent_key,
          job_id: job_id
        )
      end
      return claimed if claimed

      # A retry whose earlier attempt was interrupted (released claim, crashed
      # worker) can be dispatched again; one that already finished can't.
      FailureDisposition.reopen_interrupted_attempt(failure_key, intent_key, job_id)
      nil
    rescue ActiveRecord::RecordNotUnique
      nil
    end

    # The default intent identifies this failed attempt. A copy of the failed
    # execution in another store keeps its failure_uid, so replaying the same
    # page submit there converges on the same intent key. A genuinely new
    # failure after a finished retry gets a new failure row and therefore a new
    # uid, so it remains retryable.
    def retry_intent_key(explicit_intent_key = nil)
      explicit_intent_key.presence || "#{failure_key}:#{failure_uid}"
    end

    %i[ exception_class message backtrace ].each do |attribute|
      define_method(attribute) { error.with_indifferent_access[attribute] }
    end

    private
      TRUNCATED_MESSAGE_OMISSION = "... (truncated)"

      def assign_failure_identity
        return unless self.class.failure_identity_migrated?

        self[:failure_key] ||= job&.failure_key
        self[:failure_uid] ||= SecureRandom.uuid
      end

      # Old rows are backfilled the first time a retry touches them, so a
      # database upgraded mid-transition can resolve them by reference without
      # a blocking migration.
      def persist_failure_identity
        return unless self.class.failure_identity_migrated?
        return unless self[:failure_key].blank? || self[:failure_uid].blank?

        update_columns(
          failure_key: failure_key,
          failure_uid: failure_uid,
          updated_at: Time.current
        )
      end

      def derived_failure_uid
        @derived_failure_uid ||= begin
          timestamp = created_at&.utc&.iso8601(6)
          digest = Digest::SHA256.hexdigest([ failure_key, timestamp, error.to_json ].join("\0"))
          "derived:#{digest}"
        end
      end

      def expand_error_details_from_exception
        if exception
          self.error = fit_into_error_column(exception_class: exception_class_name, message: exception_message, backtrace: exception_backtrace)
        end
      end

      def exception_class_name
        exception.class.name
      end

      def exception_message
        exception.message
      end

      def exception_backtrace
        exception.backtrace
      end

      # Columns with a size limit, like MySQL's TEXT, reject (or truncate into invalid JSON)
      # errors that don't fit. Drop backtrace lines first and, if that's not enough, cut the
      # message, measuring the error as it'll be stored, after JSON escaping.
      def fit_into_error_column(error)
        if (limit = error_column_limit) && serialized_error_size(error) > limit
          error[:backtrace] = truncate_backtrace(error, limit) if error[:backtrace]
          error[:message] = truncate_message(error, limit) if serialized_error_size(error) > limit
        end

        error
      end

      def error_column_limit
        column = self.class.connection_pool.with_connection do |connection|
          connection.schema_cache.columns_hash(self.class.table_name)["error"]
        end

        column&.limit
      end

      def serialized_error_size(error)
        self.class.type_for_attribute(:error).serialize(error).bytesize
      end

      def truncate_backtrace(error, limit)
        # Each kept line adds its own encoded size plus a separating comma
        available = limit - serialized_error_size(error.merge(backtrace: [])) + 1

        error[:backtrace].take_while do |line|
          (available -= serialized_error_size(line) + 1) >= 0
        end
      end

      def truncate_message(error, limit)
        message = error[:message].to_s

        # Every byte cut from the message shrinks its encoded size by at least one byte,
        # so cutting the overflow converges in very few iterations, even with escaping
        while message.present? && (overflow = serialized_error_size(error.merge(message: message)) - limit) > 0
          truncate_to = message.bytesize - overflow

          message = if truncate_to > TRUNCATED_MESSAGE_OMISSION.bytesize
            message.truncate_bytes(truncate_to, omission: TRUNCATED_MESSAGE_OMISSION)
          else
            ""
          end
        end

        message
      end
  end
end
