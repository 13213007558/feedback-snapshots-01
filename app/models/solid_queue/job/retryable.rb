# frozen_string_literal: true

require "digest"

module SolidQueue
  class Job
    module Retryable
      extend ActiveSupport::Concern

      # Fields that change as a job runs, or that are local to one database, and
      # therefore can't take part in an identity that has to survive a copy to
      # another store.
      VOLATILE_FAILURE_ARGUMENTS = %w[ executions exception_executions provider_job_id solid_queue_concurrency_lock ].freeze

      included do
        has_one :failed_execution

        scope :failed, -> { includes(:failed_execution).where.not(failed_execution: { id: nil }) }

        before_destroy :close_failure_disposition_as_discarded
      end

      # Identity of the logical work item, independent of the local job id that
      # each queue database assigns from its own sequence. Active Job assigns a
      # UUID once per enqueue and keeps it across automatic retries, so it is
      # the same value in every database that holds a copy of the job. Jobs
      # created without an Active Job id fall back to a digest of their stable
      # content so two stores can still agree on which work item they mean.
      #
      # Callers can opt into an explicit identity by passing a
      # `solid_queue_failure_key` argument. This is useful for jobs enqueued
      # outside Active Job, where the arguments alone are not unique.
      def failure_key
        return active_job_id if active_job_id.present?

        explicit = arguments["solid_queue_failure_key"] if arguments.is_a?(Hash)
        return explicit.to_s if explicit.present?

        "digest:#{Digest::SHA256.hexdigest(canonical_failure_identity.to_json)}"
      end

      # Points the accepted retry intent at this job row, so its final result
      # can be written back without trusting values from another database.
      # The serialized token keeps the link recoverable even if the job row is
      # replaced before finishing.
      def record_failure_disposition(disposition)
        return if disposition.nil? || disposition.failure_key.blank?

        disposition.update_columns(job_id: id, updated_at: Time.current)

        arguments["solid_queue_failure_disposition"] = {
          "failure_key" => disposition.failure_key,
          "intent_key" => disposition.intent_key,
          "business_key" => disposition.business_key
        }

        update_column :arguments, arguments
      end

      def close_failure_disposition(outcome)
        FailureDisposition.record_outcome(self, outcome: outcome)
      end

      def retry(reference: nil, intent_key: nil, business_key: nil)
        failed_execution&.retry(reference: reference, intent_key: intent_key, business_key: business_key)
      end

      def failure_dispositions
        return FailureDisposition.none unless FailureDisposition.table_exists?

        FailureDisposition.for_reference(failure_key).order(:id)
      end

      def failed_with(exception)
        attributes = { job_id: id, exception: exception }
        attributes[:failure_key] = failure_key if FailedExecution.failure_identity_migrated?

        FailedExecution.transaction(requires_new: true) do
          FailedExecution.create!(**attributes)
        end
      rescue ActiveRecord::RecordNotUnique
        if (failed_execution = FailedExecution.find_by(job_id: id))
          failed_execution.exception = exception
          failed_execution.failure_key ||= failure_key if FailedExecution.failure_identity_migrated?
          failed_execution.save!
        else
          retry
        end
      end

      def reset_execution_counters
        arguments["executions"] = 0
        arguments["exception_executions"] = {}
        save!
      end

      private
        # A job that's destroyed instead of finishing (discarded manually or on
        # conflict) still owes the retry intent a final result.
        def close_failure_disposition_as_discarded
          close_failure_disposition("discarded")
        end

        def canonical_failure_identity
          {
            class_name: class_name,
            queue_name: queue_name,
            arguments: canonicalize_failure_arguments(arguments)
          }
        end

        def canonicalize_failure_arguments(value)
          case value
          when Hash
            value.each_with_object({}) do |(key, nested), canonical|
              next if VOLATILE_FAILURE_ARGUMENTS.include?(key.to_s)
              canonical[key.to_s] = canonicalize_failure_arguments(nested)
            end.sort.to_h
          when Array
            value.map { |nested| canonicalize_failure_arguments(nested) }
          else
            value
          end
        end
    end
  end
end
