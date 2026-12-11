# frozen_string_literal: true

require "json"

module Faktory
  module Deadline
    ##
    # A committed result as returned by the ledger.
    class Result
      attr_reader :key, :status, :payload, :detail, :token, :committed_at

      def initialize(hash)
        @key = hash["key"]
        commit = hash["commit"] || {}
        @status = commit["status"]
        @payload = commit["payload"]
        @detail = commit["detail"]
        @token = commit["token"]
        @committed_at = commit["committed_at"]
      end

      def succeeded?
        @status == "succeeded"
      end

      def failed?
        @status == "failed"
      end

      def to_h
        {
          key: @key,
          status: @status,
          payload: @payload,
          detail: @detail,
          token: @token,
          committed_at: @committed_at
        }
      end

      def self.from_record(record)
        return nil if record.nil? || record["commit"].nil?
        new(record)
      end
    end
  end
end
