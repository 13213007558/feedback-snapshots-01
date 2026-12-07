# frozen_string_literal: true

module Dry
  module Monads
    # Public, non-reconstructable summary of a {Result::Failure} produced by the restricted JSON
    # coder.
    #
    # It carries only the fields an application registered as safe to share, so a support team can
    # read the status and the container structure without ever receiving the business object the
    # original Failure held. It is deliberately not a {Result}: nothing can turn it back into the
    # Failure it summarizes, and it never responds to result-specific constructors.
    #
    # @api public
    class RestrictedFailure
      include ::Dry::Equalizer(:payload_class, :public_fields, :redacted?)

      # Class name of the original Failure payload, retained for readability even when no field
      # could be shared.
      #
      # @return [String]
      attr_reader :payload_class

      # Fields explicitly registered as public for the payload class.
      #
      # @return [Hash{String => Object}]
      attr_reader :public_fields

      # @param payload_class [String, nil] class name of the original Failure payload
      # @param public_fields [Hash{String => Object}] registered fields safe to share
      # @param redacted [Boolean] whether fields were withheld
      def initialize(payload_class, public_fields = {}, redacted = true)
        @payload_class = payload_class
        @public_fields = public_fields
        @redacted = redacted
        freeze
      end

      # Always true: this value stands in for a Failure.
      #
      # @return [Boolean]
      def failure? = true

      # Always false: a redacted summary can never be a Success.
      #
      # @return [Boolean]
      def success? = false

      # True when at least one field of the original payload was withheld.
      #
      # @return [Boolean]
      def redacted? = @redacted

      # @return [String]
      def to_s
        "RestrictedFailure(#{@payload_class.inspect}, #{@public_fields.inspect})"
      end
      alias_method :inspect, :to_s
    end
  end
end
