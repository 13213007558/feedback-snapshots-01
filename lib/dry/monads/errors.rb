# frozen_string_literal: true

module Dry
  module Monads
    # An unsuccessful result of extracting a value from a monad.
    class UnwrapError < ::StandardError
      attr_reader :receiver

      def initialize(receiver)
        @receiver = receiver
        super("value! was called on #{receiver.inspect}")
      end
    end

    # An error thrown on returning a Failure of unknown type.
    class InvalidFailureTypeError < ::StandardError
      # @return [Object] the value that failed the constraint
      attr_reader :failure

      # @return [String, nil] location where the offending Failure was
      #   constructed (typically the combinator call site, e.g. an
      #   `alt_map` line), when available
      attr_reader :location

      # @return [Dry::Monads::Result::Failure, nil] the terminal Failure
      #   object that violated the boundary contract, when the error was
      #   raised by {Dry::Monads::Result::Contract}
      attr_reader :failure_object

      # @param failure [Object] the rejected failure value
      # @param location [String, nil] caller location of the rejected Failure
      # @param failure_object [Dry::Monads::Result::Failure, nil] the
      #   rejected terminal Failure object, when available
      def initialize(failure, location = nil, failure_object = nil)
        @failure = failure
        @location = location
        @failure_object = failure_object
        super("Cannot create Failure from #{inspect_failure(failure)}, it doesn't meet the constraints")
      end

      private

      def inspect_failure(failure)
        failure.inspect
      rescue NoMethodError
        "#<uninspectable failure object __id__=0x#{failure.__id__.to_s(16)}>"
      end
    end

    # Improper use of None
    class ConstructorNotAppliedError < ::NoMethodError
      def initialize(method_name, constructor_name)
        super(
          "For calling .#{method_name} on #{constructor_name}() build a value " \
          "by appending parens: #{constructor_name}()"
        )
      end
    end
  end
end
