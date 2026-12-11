# frozen_string_literal: true

module SolidQueue
  # Records that one store is executing a given retry intent. When two queue
  # databases share a disposition ledger, the disposition itself is claimed
  # once; the attempts table shows that both stores saw the same user action
  # and which local job row is running it in each.
  class FailureDispositionAttempt < Record
    establish_connection FailureDisposition.ledger_connection_config if SolidQueue.failure_disposition_connects_to

    class << self
      def table_exists?
        return true if @table_exists

        @table_exists = connection_pool.with_connection { |connection| connection.table_exists?(table_name) }
      rescue ActiveRecord::ActiveRecordError
        false
      end

      def claim!(failure_disposition_id:, failure_key:, intent_key:, job_id:)
        return unless table_exists?

        attributes = {
          failure_disposition_id: failure_disposition_id,
          failure_key: failure_key,
          intent_key: intent_key,
          job_id: job_id,
          created_at: Time.current,
          updated_at: Time.current
        }

        if supports_insert_conflict_target?
          insert(attributes, unique_by: [ :failure_key, :intent_key, :job_id ])
        else
          create!(attributes)
        end
      rescue ActiveRecord::RecordNotUnique
        nil
      end
    end
  end
end
