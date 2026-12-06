# frozen_string_literal: true

require "dry/monads/constants"

module Dry
  module Monads
    class Result
      # @see Monads#Result
      # @private
      class Fixed < ::Module
        def self.[](error, **options) = new(error, **options)

        def initialize(error, **)
          super()

          @error = error

          @mod = ::Module.new do
            define_method(:Failure) do |value|
              if error === value
                Failure.new(value, RightBiased::Left.trace_caller)
              else
                # per https://github.com/dry-rb/dry-monads/pull/142
                raise InvalidFailureTypeError.new(value)
              end
            end

            def Success(value = Undefined, &block)
              v = Undefined.default(value, block || Unit)
              Success.new(v)
            end
          end
        end

        private

        def included(base)
          super

          base.include(@mod)

          # Exposes the constraint registered at this call site so that
          # {Dry::Monads::Result::Contract::Boundary} can enforce the same
          # contract on the terminal Result produced by a composition.
          constraint = @error
          base.define_singleton_method(:result_failure_constraint) { constraint }
        end
      end
    end
  end
end
