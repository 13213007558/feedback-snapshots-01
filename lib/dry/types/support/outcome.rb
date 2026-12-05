# frozen_string_literal: true

module Dry
  module Types
    module Support
      # Shared result of a redacted conversion.
      #
      # An outcome wraps the dry-types {Dry::Types::Result} while exposing a
      # value-free, serializable view through {#tickets} and {#to_h}. The
      # original input/output stays available in-process through {#value} and
      # {#input} but is never emitted by the serializers.
      #
      # @api public
      class Outcome
        # @return [Dry::Types::Result, nil] the underlying library result when
        #   the conversion could be expressed as one
        #
        # @api public
        attr_reader :result

        # @return [Array<Ticket>]
        #
        # @api public
        attr_reader :tickets

        # @param result [Dry::Types::Result, nil]
        # @param input [Object] the original value passed to the converter
        # @param tickets [Array<Ticket>]
        #
        # @api private
        def initialize(input:, result: nil, tickets: EMPTY_ARRAY)
          @input = input
          @result = result
          @tickets = tickets.dup.freeze
          freeze
        end

        # @return [Boolean]
        #
        # @api public
        def success? = tickets.empty?

        # @return [Boolean]
        #
        # @api public
        def failure? = !success?

        # The coerced value, only available on a successful outcome.
        #
        # @return [Object]
        #
        # @raise [Dry::Types::CoercionError] when the outcome is a failure
        #
        # @api public
        def value
          if failure?
            raise(@result.error) if @result
            raise CoercionError, "conversion failed, see #tickets for details"
          end

          @result.input
        end

        # The original input captured at the service boundary. It stays on the
        # object for in-process diagnostics but is excluded from serialization.
        #
        # @return [Object]
        #
        # @api public
        def input = @input

        # Serializable, value-free representation.
        #
        # @return [Hash{Symbol => Object}]
        #
        # @api public
        def to_h
          {
            success: success?,
            tickets: tickets.map(&:to_h)
          }
        end

        # @return [String]
        #
        # @api public
        def to_json(...) = ::JSON.generate(to_h, ...)

        # @return [String]
        #
        # @api public
        def inspect
          "#<#{self.class.name} success=#{success?} tickets=#{tickets.length}>"
        end
      end
    end
  end
end
