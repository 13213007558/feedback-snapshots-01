# frozen_string_literal: true

module Faktory
  module Deadline
    ##
    # The outcome of one ledger operation.
    #
    # Statuses are deliberately distinct so a caller can tell "the result is
    # stored once" from "the deadline refused it" without parsing messages.
    #
    #   :admitted      first admission, deadline recorded
    #   :existing      artifact already admitted; the original deadline is kept
    #   :claimed       a worker acquired the artifact before its deadline
    #   :grandfathered a claim granted before the deadline; finishing late is ok
    #   :already_running another live claim owns the artifact; do not run
    #   :accepted      a new result was stored (exactly once)
    #   :duplicate     an identical result already existed; it was kept
    #   :expired       the absolute deadline passed before work began
    #   :kept          a committed result cannot be withdrawn or replaced
    #   :in_flight     a live claim prevents withdrawal
    #   :not_expired   withdrawal was premature; the deadline is still valid
    #   :withdrawn     an uncommitted artifact was withdrawn
    #   :not_found     no such artifact
    class Decision
      attr_reader :status, :record, :detail

      def initialize(status, record: nil, detail: nil)
        @status = status.to_sym
        @record = record
        @detail = detail
      end

      def expired?
        @status == :expired
      end

      def accepted?
        @status == :accepted
      end

      def duplicate?
        @status == :duplicate
      end

      def admitted?
        %i[admitted existing].include?(@status)
      end

      def claimable?
        %i[claimed grandfathered].include?(@status)
      end

      def already_running?
        @status == :already_running
      end

      def kept?
        @status == :kept
      end

      def in_flight?
        @status == :in_flight
      end

      def not_expired?
        @status == :not_expired
      end

      def withdrawn?
        @status == :withdrawn
      end

      def success?
        %i[admitted existing claimed grandfathered accepted duplicate kept
          withdrawn].include?(@status)
      end

      def to_h
        {status: @status, detail: @detail, record: @record}
      end

      def inspect
        "#<Faktory::Deadline::Decision #{@status}#{@detail ? " (#{@detail})" : ""}>"
      end
    end
  end
end
