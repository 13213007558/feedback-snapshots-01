# frozen_string_literal: true

module Faktory
  module Deadline
    ##
    # Application-facing entry point for artifact deadlines.
    #
    #   deadline = Faktory::Deadline.client(ledger: Faktory::Deadline.file_ledger("/data/deadlines.json"))
    #   plan = deadline.plan("catalog-0007:page-1", at: deadline_time)
    #   old_client.push(plan.stamp(payload, broker_tag: "old"))
    #   new_client.push(plan.stamp(payload, broker_tag: "new"))
    #
    #   deadline.record("catalog-0007:page-1", status: "succeeded", payload: artifact)
    #   deadline.receipts.each { |receipt| ... }
    #
    # This is a thin façade over the ledger so callers do not have to carry
    # tokens around; the worker path uses {Context} directly.
    class API
      attr_reader :ledger

      def initialize(ledger: Deadline.ledger)
        @ledger = ledger
      end

      # Fix the deadline for +key+ and return a stamping plan. Re-planning an
      # admitted artifact keeps the original deadline.
      def plan(key, at: nil, deadline: nil, **opts)
        value = deadline || at
        raise ArgumentError, "a deadline is required" if value.nil?
        Plan.new(key: key, deadline_at: value, ledger: @ledger)
      end

      # Read the fixed deadline; nil when the artifact was never admitted.
      def deadline_at(key)
        record = @ledger.record(key)
        record && record["deadline_at"]
      end

      def expired?(key)
        value = deadline_at(key)
        !value.nil? && Deadline.expired?(value)
      end

      # Commit a result synchronously from application code (outside a worker
      # middleware). The stored record must already hold a granted claim; the
      # caller may pass its claim token explicitly.
      def record(key, status: "succeeded", payload: nil, token: nil)
        record = @ledger.record(key)
        raise Error, "artifact #{key.inspect} was never admitted" if record.nil?
        holder = record["claim"] && record["claim"]["token"]
        token ||= holder
        raise Error, "artifact #{key.inspect} has no granted claim" if token.nil?

        @ledger.commit(key, token: token, status: status, payload: payload)
      end

      def result(key)
        Result.from_record(@ledger.record(key))
      end

      def receipt(key)
        record = @ledger.record(key)
        Receipt.new(record) if record
      end

      def receipts
        @ledger.all_records.map { |record| Receipt.new(record) }
      end
    end
  end
end
