# frozen_string_literal: true

require "securerandom"

module Faktory
  module Deadline
    ##
    # ResultPlan prepares the two payloads of one business artifact for a
    # dual-write cutover.
    #
    # The plan fixes the absolute deadline once (in the shared ledger) and
    # stamps the identical instant plus the identical artifact key onto both
    # copies, regardless of which broker or client version pushes them.
    # Re-planning an already admitted artifact returns the original deadline,
    # so a short artifact that expired cannot get a fresh countdown from the
    # newer worker group.
    class Plan
      attr_reader :key, :deadline_at, :decision

      def initialize(key:, deadline_at:, ledger: Deadline.ledger)
        @ledger = ledger
        decision = ledger.admit(key, deadline_at)
        if decision.expired?
          raise Expired.new(key, Deadline.epoch(deadline_at))
        end

        # An artifact that is already admitted keeps its original deadline.
        # If that deadline has since passed, planning it again is refused:
        # this is exactly the "short artifact gets re-timed" bug.
        @key = key.to_s
        @deadline_at = decision.record["deadline_at"]
        if @ledger.expired?(@deadline_at)
          raise Expired.new(@key, @deadline_at)
        end

        @decision = decision
      end

      # Copy one payload with the fixed deadline and artifact key applied.
      # +broker_tag+ is informational only (e.g. "old"/"new"); it must never
      # influence the deadline or the key.
      def stamp(payload, broker_tag: nil)
        copy = JSON.parse(JSON.generate(payload))
        copy["deadline_at"] = @deadline_at
        copy["custom"] ||= {}
        copy["custom"]["deadline_at"] = @deadline_at
        copy["custom"]["result_key"] = @key
        copy["custom"]["deadline_broker"] = broker_tag.to_s if broker_tag
        copy
      end
    end
  end
end
