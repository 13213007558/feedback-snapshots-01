# frozen_string_literal: true

require "securerandom"
require "active_record"

module Sidekiq
  module Outbox
    # One row per promised job. Inserted inside the caller's database
    # transaction, so the row only becomes visible once the business data is
    # durably committed and is removed automatically when the transaction
    # rolls back.
    class Entry < ActiveRecord::Base
      self.table_name = Schema::TABLE_NAME

      PENDING = 0
      DELIVERED = 1
      FAILED = 2

      LEASE_SECONDS = 60

      scope :pending, -> {
        where(status: PENDING)
          .where("available_at <= ?", Time.now)
          .where("claimed_at IS NULL OR claimed_at <= ?", Time.now - LEASE_SECONDS)
          .order(:id)
      }
      scope :stuck_failed, -> { where(status: FAILED).order(:id) }

      def self.create_for_job!(payload, target: nil, available_at: nil)
        create!(
          jid: payload.fetch("jid"),
          job_class: payload.fetch("class").to_s,
          queue: payload.fetch("queue").to_s,
          payload: Sidekiq.dump_json(payload),
          status: PENDING,
          endpoint: target,
          available_at: available_at || Time.now
        )
      end

      def decoded_payload
        Sidekiq.load_json(payload)
      end

      # Claim rows with a durable lease. Two calling styles:
      # * claim(limit) - pick the oldest `limit` due rows (used by tests and
      #   single-endpoint deployments);
      # * claim(ids) with an Array - lease exactly those rows (used by the
      #   relay after grouping by endpoint, so an unhealthy endpoint's rows are
      #   never leased on its behalf).
      #
      # The conditional UPDATE is atomic on every supported database and works
      # like SELECT ... FOR UPDATE SKIP LOCKED while also surviving a relay
      # crash: a lease older than LEASE_SECONDS is claimable again, and the
      # Redis-side JID dedupe guarantees the retried row never duplicates a
      # job that was already enqueued.
      def self.claim(limit_or_ids, worker_id: default_worker_id)
        now = Time.now
        # Every claim gets a unique token: two sweeps in the same thread get
        # distinct leases, so re-selecting on claimed_by never matches rows
        # held by an earlier sweep whose lease already expired.
        lease_token = "#{worker_id}-#{now.to_f}-#{SecureRandom.hex(4)}"
        ids =
          if limit_or_ids.is_a?(Array)
            limit_or_ids
          else
            pending.limit(limit_or_ids).pluck(:id)
          end
        return [] if ids.empty?

        affected = where(id: ids, status: PENDING)
          .where("claimed_at IS NULL OR claimed_at <= ?", now - LEASE_SECONDS)
          .update_all(claimed_by: lease_token, claimed_at: now, updated_at: now)
        return [] if affected.zero?

        where(id: ids, claimed_by: lease_token, claimed_at: now).to_a
      end

      def self.default_worker_id
        "#{Process.pid}-#{Thread.current.object_id}"
      end

      def mark_delivered!(endpoint)
        update!(status: DELIVERED, delivered_at: Time.now, endpoint: endpoint,
                last_error: nil, claimed_by: nil, claimed_at: nil, updated_at: Time.now)
      end

      def mark_retry!(error, backoff_seconds)
        update!(
          status: PENDING,
          attempts: attempts + 1,
          available_at: Time.now + backoff_seconds,
          last_error: truncate_error(error),
          claimed_by: nil,
          claimed_at: nil,
          updated_at: Time.now
        )
      end

      def mark_failed!(error)
        update!(
          status: FAILED,
          attempts: attempts + 1,
          last_error: truncate_error(error),
          claimed_by: nil,
          claimed_at: nil,
          updated_at: Time.now
        )
      end

      # Re-arm a row that exhausted its retries; the relay picks it up again.
      def self.requeue(failed_ids)
        where(id: Array(failed_ids), status: FAILED)
          .update_all(["status = ?, available_at = ?, claimed_by = NULL, claimed_at = NULL, updated_at = ?",
                       PENDING, Time.now, Time.now])
      end

      # Delivered rows are an audit trail. Delete them after a retention window
      # so the table stays small.
      def self.cleanup!(older_than:)
        where(status: DELIVERED).where("delivered_at < ?", Time.now - older_than).delete_all
      end

      private

      def truncate_error(error)
        message = error.is_a?(Exception) ? "#{error.class}: #{error.message}" : error.to_s
        message.slice(0, 4096)
      end
    end
  end
end
