# frozen_string_literal: true

require "securerandom"
require "sidekiq/client"
require "sidekiq/outbox/entry"

module Sidekiq
  module Outbox
    # Drop-in replacement for Sidekiq::Client (and TransactionAwareClient).
    #
    # Instead of opening a Redis connection inside an +after_commit+ callback,
    # the normalized job payload is inserted into the outbox table as part of
    # the caller's current database transaction:
    #
    #   ActiveRecord::Base.transaction do
    #     order.save!
    #     OrderJob.perform_async(order.id)   # one INSERT into sidekiq_outbox_entries
    #   end
    #
    # The row commits and rolls back together with the business data. No Redis
    # call happens on the request path, so a Redis cutover or an unavailable
    # target cannot make a committed job disappear. A separate relay process
    # (Sidekiq::Outbox::Relay) delivers pending rows idempotently.
    class OutboxClient
      include Sidekiq::JobUtil

      ENDPOINT_KEY = "outbox_endpoint"

      def initialize(pool: nil, config: nil)
        @config = config || Sidekiq.default_configuration
        # The pool is accepted for interface compatibility; the client never
        # talks to Redis. The relay owns delivery.
        @redis_pool = pool
      end

      def batching?
        Thread.current[:sidekiq_batch]
      end

      # Sidekiq::Batch relies on immediate Redis writes and cannot be deferred.
      # Fall back to the classic client inside a batch.
      def push(item)
        return direct_client.push(item) if batching?

        payload = normalize(item)
        target = payload.delete(ENDPOINT_KEY)
        Entry.create_for_job!(payload, target: target, available_at: scheduled_for(payload))
        payload["jid"]
      end

      # Each job becomes its own outbox row. Rows are inserted in slices with
      # +insert_all+ so very large bulk enqueues do not build thousands of
      # ActiveRecord objects, and they still ride the caller's transaction.
      def push_bulk(items)
        return direct_client.push_bulk(items) if batching?

        args = items["args"]
        at = items.delete("at") || items.delete(:at)
        raise ArgumentError, "Job 'at' must be a Numeric or an Array of Numeric timestamps" if at && (Array(at).empty? || !Array(at).all? { |entry| entry.is_a?(Numeric) })
        raise ArgumentError, "Job 'at' Array must have same size as 'args' Array" if at.is_a?(Array) && at.size != args.size

        target = items.delete(ENDPOINT_KEY) || items.delete(ENDPOINT_KEY.to_sym)
        normed = normalize_item(items)
        now = Time.now

        rows = args.each_with_index.map do |job_args, index|
          raise ArgumentError, "Bulk arguments must be an Array of Arrays: [[1], [2]]" unless job_args.is_a?(Array)

          payload = normed.merge("args" => job_args, "jid" => SecureRandom.hex(12))
          payload["at"] = at.is_a?(Array) ? at[index] : at if at
          payload = run_middleware(payload)
          verify_json(payload)
          build_row(payload, target, now)
        end

        rows.each_slice(Entry.respond_to?(:insert_all) ? 1000 : rows.length) do |slice|
          Entry.insert_all(slice)
        end
        rows.map { |row| row[:jid] }
      end

      private

      def normalize(item)
        item["jid"] ||= SecureRandom.hex(12)
        payload = normalize_item(item)
        run_middleware(payload).tap { |final| verify_json(final) }
      end

      def run_middleware(payload)
        chain = @config.client_middleware
        chain.invoke(payload["class"], payload, payload["queue"], @redis_pool) { payload } || payload
      end

      def scheduled_for(payload)
        timestamp = payload["at"]
        timestamp && timestamp > Time.now.to_f ? Time.at(timestamp) : Time.now
      end

      def build_row(payload, target, now)
        {
          jid: payload.fetch("jid"),
          job_class: payload.fetch("class").to_s,
          queue: payload.fetch("queue").to_s,
          payload: Sidekiq.dump_json(payload),
          status: Entry::PENDING,
          attempts: 0,
          endpoint: target,
          available_at: scheduled_for(payload),
          created_at: now,
          updated_at: now
        }
      end

      def direct_client
        Sidekiq::Client.new(pool: @redis_pool, config: @config)
      end
    end
  end
end
