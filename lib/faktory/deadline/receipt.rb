# frozen_string_literal: true

require "digest"
require "json"

module Faktory
  module Deadline
    ##
    # Immutable summary of one artifact's deadline outcome.
    #
    # Receipts are what an operator reconciles a cutover with: for each
    # artifact identity they state which absolute deadline applied, whether the
    # artifact was ever admitted, and whether one result was committed. They
    # are built from the ledger, so two brokers or a rollback cannot change
    # them.
    class Receipt
      SCHEMA = "faktory-deadline-receipt/1"

      attr_reader :key, :deadline_at, :state, :status, :payload, :committed_at

      def initialize(record)
        @key = record["key"]
        @deadline_at = record["deadline_at"]
        commit = record["commit"] || {}
        @state = record["state"]
        @status = commit["status"]
        @payload = commit["payload"]
        @committed_at = commit["committed_at"]
      end

      def committed?
        !@status.nil?
      end

      def expired?
        Deadline.expired?(@deadline_at)
      end

      def result
        return nil unless committed?
        {"status" => @status, "payload" => @payload, "committed_at" => @committed_at}
      end

      def to_h
        {
          "schema" => SCHEMA,
          "key" => @key,
          "deadline_at" => @deadline_at,
          "state" => @state,
          "status" => @status,
          "payload" => @payload,
          "committed_at" => @committed_at
        }
      end

      def checksum
        Digest::SHA256.hexdigest(JSON.generate(to_h))
      end
    end
  end
end
