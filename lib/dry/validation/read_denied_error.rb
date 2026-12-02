# frozen_string_literal: true

module Dry
  module Validation
    # Raised when a rule performs a field read that its per-rule grant list
    # does not cover.
    #
    # The error carries the structured {ReadEvent} for the exact rejected read
    # (rule, access method, spec, normalized path and call site) together with
    # the owning call's {ReadLedger}, so callers can attribute the rejection
    # without re-running anything.
    #
    # @api public
    class ReadDeniedError < ::StandardError
      # @!attribute [r] event
      #   @return [ReadEvent] The rejected read
      #   @api public
      attr_reader :event

      # @!attribute [r] ledger
      #   @return [ReadLedger] The audit trail of the owning contract call
      #   @api public
      attr_reader :ledger

      # @api private
      def initialize(event, ledger: nil)
        @event = event
        @ledger = ledger
        super(build_message)
      end

      # @return [Integer]
      #
      # @api public
      def rule_index
        event.rule_index
      end

      # @return [Array]
      #
      # @api public
      def path
        event.path
      end

      # @return [Symbol]
      #
      # @api public
      def method
        event.method
      end

      # @return [String]
      #
      # @api public
      def location
        event.location
      end

      # @return [Array<Array>, nil]
      #
      # @api public
      def granted_paths
        event.granted_paths
      end

      private

      def build_message
        grants = Array(event.granted_paths).map { |path| path.inspect }.join(", ")
        grants = "none" if grants.empty?

        "Field read denied for rule ##{event.rule_index} " \
          "(declared keys=#{event.rule_keys.inspect}): " \
          "path #{event.path.inspect} requested via Values##{event.method} " \
          "(spec=#{event.spec.inspect}) at #{event.location} is not covered " \
          "by the rule's read grants [#{grants}]"
      end
    end
  end
end
