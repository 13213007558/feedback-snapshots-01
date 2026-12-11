# frozen_string_literal: true

require "securerandom"

module Faktory
  module Deadline
    ##
    # The per-job deadline context used by application code.
    #
    # A worker middleware creates one for every job that carries a deadline and
    # exposes it as +Faktory::Deadline.current+. All decisions go through the
    # shared ledger, so the worker that happens to run a copy of the artifact
    # cannot grant itself a later deadline or overwrite an already committed
    # result.
    #
    # Typical job:
    #
    #   class ArchivePageJob
    #     include Faktory::Job
    #     include Faktory::Deadline::Job
    #
    #     def perform(catalog, page)
    #       with_result_deadline(catalog["id"]) do |ctx|
    #         artifact = produce(page)
    #         ctx.commit("succeeded", payload: artifact)
    #         artifact
    #       end
    #     end
    #   end
    class Context
      attr_reader :key, :deadline_at, :token

      def initialize(key:, deadline_at:, ledger:, token: SecureRandom.hex(16), claim_lease: 30)
        @key = key
        @deadline_at = Deadline.iso8601(deadline_at)
        @ledger = ledger
        @token = token
        @claim_lease = claim_lease
      end

      def expired?
        @ledger.expired?(@deadline_at)
      end

      def remaining
        Deadline.remaining(@deadline_at, at: @ledger.now)
      end

      # Take the single worker claim. Returns the ledger decision.
      def claim!
        @ledger.claim(@key, token: @token, claim_lease: @claim_lease)
      end

      def claimed?
        record = @ledger.record(@key)
        claim = record && record["claim"]
        !claim.nil? && claim["token"] == @token
      end

      # Commit the one result. Returns the ledger decision.
      def commit(status = "succeeded", payload: nil, detail: nil)
        @ledger.commit(@key, token: @token, status: status, payload: payload, detail: detail)
      end

      def withdraw(force: false)
        @ledger.withdraw(@key, force: force)
      end

      def release
        @ledger.release(@key, token: @token)
      end

      def result
        Result.from_record(@ledger.record(@key))
      end

      # Run the block only when this attempt legitimately holds the claim.
      # The result is committed exactly once for the identity.
      def run
        decision = claim!
        unless decision.claimable?
          raise AlreadyRunning, @key if decision.already_running?
          return nil
        end

        payload = yield self
        commit("succeeded", payload: payload)
        payload
      end

      def to_h
        {key: @key, deadline_at: @deadline_at, token: @token}
      end
    end

  end
end
