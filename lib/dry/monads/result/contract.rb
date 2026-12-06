# frozen_string_literal: true

module Dry
  module Monads
    class Result
      # Optional type contract enforced at the *outer* boundary of a service
      # composition.
      #
      # {Dry::Monads::Result(error)} fixes the failure type of a service by
      # validating values passed to the service's own `Failure` constructor.
      # Combinators such as {Failure#bind}, {Failure#or} and
      # {Failure#alt_map}, as well as generic constructors
      # (`Dry::Monads::Failure`, `Result::Failure.new`), build or propagate
      # `Result::Failure` objects directly and therefore bypass that
      # constructor-level check.
      #
      # `Contract.enforce!` closes the gap at the call site: it inspects the
      # result that the composition actually hands to the caller. A
      # {Success} always passes, even when the chain propagated an
      # intermediate Failure that was later recovered through `bind`/`or`.
      # A terminal {Failure} is returned as the very same object when its
      # value matches the constraint registered with
      # `Dry::Monads::Result(error)`; otherwise {InvalidFailureTypeError} is
      # raised with a location anchored at the offending Failure's construction
      # site (for example the `alt_map` call that produced it).
      #
      # The contract is opt-in: results produced by services that never
      # register a constraint are never inspected.
      #
      # @api public
      module Contract
        # Validates a terminal result against a registered failure constraint.
        #
        # @param result [Result] the result returned by a service call
        # @param constraint [#===] the allowed failure type registered at the
        #   call site, e.g. an error class or a `Dry::Types` constraint
        # @return [Result] `result` itself when the contract holds
        # @raise [InvalidFailureTypeError] when a terminal Failure violates
        #   the constraint
        # @raise [TypeError] when `result` is not a `Dry::Monads::Result`
        def self.enforce!(result, constraint)
          case result
          when Success
            result
          when Failure
            if constraint === result.failure
              result
            else
              violate!(result)
            end
          else
            raise ::TypeError,
                  "Dry::Monads::Result::Contract can only enforce a " \
                  "Dry::Monads::Result, got #{result.inspect}"
          end
        end

        # Mixin for the common base class of contract-checked services.
        #
        # Including `Boundary` installs a `call` wrapper on the base and on
        # every subclass (through `inherited`). The wrapper runs the service
        # `#call` and then checks its terminal result against the constraint
        # registered by that concrete class with
        # `include Dry::Monads::Result(error)`. Classes without a registered
        # constraint keep the legacy, unchecked behaviour.
        #
        # @example
        #   class BaseService
        #     include Dry::Monads::Result::Contract::Boundary
        #   end
        #
        #   class UserService < BaseService
        #     UserError = Class.new(StandardError)
        #     include Dry::Monads::Result(UserError)
        #
        #     def call(id)
        #       Failure(UserError.new("missing"))
        #     end
        #   end
        #
        #   UserService.new.call(1) # => Failure(UserError)
        #
        # @api public
        module Boundary
          # @private
          module CallWrapper
            # @return [Result] the validated terminal result
            def call(...)
              result = super

              if self.class.respond_to?(:result_failure_constraint)
                constraint = self.class.result_failure_constraint
                return result if constraint.nil?

                Contract.enforce!(result, constraint)
              else
                result
              end
            end
          end

          # @private
          module ClassMethods
            def inherited(subclass)
              subclass.prepend(CallWrapper)
              super
            end
          end

          # @private
          def self.included(base)
            super
            base.extend(ClassMethods)
            base.prepend(CallWrapper)
          end
        end

        # @private
        def self.violate!(failure)
          error = InvalidFailureTypeError.new(failure.failure, failure.trace, failure)

          if failure.trace
            error.set_backtrace([failure.trace.to_s] + ::Kernel.caller(2))
          end

          raise error
        end
      end
    end
  end
end
