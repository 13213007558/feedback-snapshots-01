# frozen_string_literal: true

require "json"

module Dry
  module Types
    module Support
      # Entry point for redacted, ticket-producing conversions.
      #
      # The converter wraps any dry-types type (typically a schema) and offers
      # two ways to run it:
      #
      # * {#convert} never raises and returns an {Outcome}. On failure the
      #   outcome carries one or more redacted {Ticket}s while the original
      #   input remains available in-process only.
      # * {#call} preserves the existing dry-types contract and raises the same
      #   error the wrapped type would have raised, so existing rescue clauses
      #   keep working.
      #
      # @api public
      class Converter
        # @return [Dry::Types::Type]
        #
        # @api public
        attr_reader :type

        # @param type [Dry::Types::Type]
        #
        # @api public
        def initialize(type)
          @type = type
        end

        # Run a conversion and return a shared, serializable outcome.
        #
        # @param input [Object]
        #
        # @return [Outcome]
        #
        # @api public
        def convert(input)
          result = try_conversion(input)

          if result.success?
            Outcome.new(input: input, result: result, tickets: EMPTY_ARRAY)
          else
            Outcome.new(
              input: input,
              result: result,
              tickets: Inspector.inspect(type, input)
            )
          end
        rescue ::StandardError => exception
          # Custom constructors can raise non-CoercionError exceptions that
          # escape Type#try. Attribute them structurally, without ever calling
          # the constructor again or touching the original value. The captured
          # exception is only used for its class name, never its message (which
          # may embed the raw value).
          tickets = Inspector.inspect(type, input, raised_error: exception)
          tickets = [fallback_ticket(exception)] if tickets.empty?

          Outcome.new(input: input, result: nil, tickets: tickets)
        end

        # Apply the wrapped type using its original raising contract.
        #
        # @param input [Object]
        #
        # @return [Object] the coerced value
        #
        # @raise [Dry::Types::CoercionError]
        # @raise [StandardError] any error raised by a custom constructor
        #
        # @api public
        def call(input)
          type.call(input)
        end

        private

        # Use Type#try so schema failures keep their per-key metadata. A
        # constructor that raises a non-CoercionError still escapes and is
        # caught by the rescue clause in {#convert}.
        #
        # @return [Dry::Types::Result]
        def try_conversion(input)
          type.try(input)
        end

        def fallback_ticket(exception)
          Ticket.new(
            stage: :constructor,
            error_class: exception.class,
            details: {unhandled: true, raised_error: exception.class.name}
          )
        end
      end
    end
  end
end
