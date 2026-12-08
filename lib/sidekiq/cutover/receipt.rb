# frozen_string_literal: true

module Sidekiq
  module Cutover
    # A single position in a batch submission.
    #
    # Positions are always the index of the job in the caller's input array.
    # When client middleware filters a job, its slot is represented by a
    # filtered receipt (and by +nil+ in {BatchReceipt#jids}); the slot is
    # never removed or compacted away. That invariant is what keeps returned
    # job IDs aligned with the records actually written to Redis.
    class Receipt
      ENQUEUED = :enqueued
      FILTERED = :filtered

      attr_reader :position, :status, :jid, :backend, :queue, :batch_id, :reason, :attempts

      def initialize(position:, status:, jid: nil, backend: nil, queue: nil,
                     batch_id: nil, reason: nil, attempts: 1)
        @position = position
        @status = status.to_sym
        @jid = jid
        @backend = backend&.to_sym
        @queue = queue
        @batch_id = batch_id
        @reason = reason
        @attempts = attempts
      end

      def enqueued?
        status == ENQUEUED
      end

      def filtered?
        status == FILTERED
      end

      def to_h
        {
          position: position,
          status: status,
          jid: jid,
          backend: backend,
          queue: queue,
          batch_id: batch_id,
          reason: reason,
          attempts: attempts
        }
      end

      def as_json(*)
        to_h
      end
    end

    # The positional receipt for one logical batch. +jids+ has exactly one
    # entry per submitted argument (the Sidekiq-compatible shape where filtered
    # positions are +nil+). Rich {Receipt} objects are materialized on demand via
    # {#receipts}/{#receipt_at}; high-throughput callers that only need the ID
    # alignment can use +jids+ directly without allocating one object per row.
    class BatchReceipt
      attr_reader :batch_id, :queue, :jids, :backend, :attempts, :timed_out,
                  :duration_ms, :mode, :deliveries, :timing

      def initialize(batch_id:, queue:, jids:, backend:, attempts:, timed_out:,
                     duration_ms:, mode:, deliveries:, timing: {})
        @batch_id = batch_id
        @queue = queue
        @jids = jids
        @backend = backend&.to_sym
        @attempts = attempts
        @timed_out = !!timed_out
        @duration_ms = duration_ms
        @mode = mode&.to_sym
        @deliveries = deliveries
        @timing = timing
        @receipts = nil
      end

      def size
        jids.size
      end
      alias_method :length, :size

      def each(&block)
        receipts.each(&block)
      end

      # One {Receipt} per input position, built lazily and memoized.
      def receipts
        @receipts ||= jids.each_with_index.map do |jid, position|
          if jid.nil?
            Receipt.new(
              position: position, status: Receipt::FILTERED,
              backend: backend, queue: queue, batch_id: batch_id, attempts: attempts
            )
          else
            Receipt.new(
              position: position, status: Receipt::ENQUEUED, jid: jid,
              backend: backend, queue: queue, batch_id: batch_id, attempts: attempts
            )
          end
        end
      end

      def enqueued
        receipts.select(&:enqueued?)
      end

      def filtered
        receipts.select(&:filtered?)
      end

      def enqueued_count
        jids.compact.size
      end

      def filtered_count
        size - enqueued_count
      end

      def receipt_at(position)
        receipts[position]
      end

      def receipt_for_jid(jid)
        receipts.find { |receipt| receipt.enqueued? && receipt.jid == jid }
      end

      def to_h
        {
          batch_id: batch_id,
          queue: queue,
          mode: mode,
          backend: backend,
          attempts: attempts,
          timed_out: timed_out,
          duration_ms: duration_ms,
          size: size,
          enqueued_count: enqueued_count,
          filtered_count: filtered_count,
          jids: jids,
          receipts: receipts.map(&:to_h)
        }
      end

      def as_json(*)
        to_h
      end
    end
  end
end
