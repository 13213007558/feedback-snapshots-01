# frozen_string_literal: true

module Dry
  module Types
    # Sum type
    #
    # Sum types try each constituent type from left to right and return the result
    # from the first successful type. If all types fail, the error from the rightmost
    # (last attempted) type is raised, not necessarily the most "relevant" error.
    #
    # By default every failure attempts the next branch, preserving historical
    # behavior. Call {#branch_policy} with :halt to opt into stopping at an
    # already recognized branch. Under :halt a branch constructor should raise
    # {NotApplicableError} when the input does not belong to it at all; any other
    # failure is treated as a recognized value that failed validation and is
    # returned without trying the next branch.
    #
    # @example
    #   # Given: FixedAmount | Percentage
    #   # Input: { type: "fixed", value: -1.1 }
    #   # FixedAmount fails on value constraint, Percentage fails on type mismatch
    #   # Error raised will be from Percentage (rightmost), not FixedAmount
    #
    # @example Halting on a recognized failure
    #   legacy = Dry::Types["nominal.string"].constructor do |input|
    #     raise Dry::Types::NotApplicableError unless input.start_with?("L:")
    #     raise Dry::Types::CoercionError, "invalid legacy field" unless input.end_with?(":42")
    #
    #     "record:42"
    #   end
    #
    #   modern = Dry::Types["nominal.string"].constructor do |input|
    #     raise Dry::Types::NotApplicableError unless input.start_with?("N:")
    #
    #     "record:42"
    #   end
    #
    #   records = legacy | modern
    #
    #   # Try the next branch when the first branch is not applicable
    #   records.branch_policy(:halt).call("N:42") # => "record:42"
    #
    #   # Keep the failure from the recognized legacy branch
    #   records.branch_policy(:halt).try("L:broken") # => Failure
    #
    # @api public
    class Sum
      include Composition

      # Historical behavior: any failure moves on to the next branch.
      FALLBACK = :fallback
      # Opt-in behavior: only NotApplicableError failures move on to the next
      # branch. Other failures belong to an already recognized branch.
      HALT = :halt

      BRANCH_POLICIES = [FALLBACK, HALT].freeze

      def self.operator = :|

      # @param [Hash] options
      #
      # @api private
      def initialize(left, right, **options)
        policy = options.fetch(:branch_policy, FALLBACK)

        unless BRANCH_POLICIES.include?(policy)
          raise ::ArgumentError, "Unknown branch policy #{policy.inspect}"
        end

        super
      end

      # Read or change the branch-selection policy.
      #
      # With the default :fallback policy a failed branch is followed by the
      # next branch, preserving historical Sum behavior. With :halt a branch
      # can stop the search by raising {NotApplicableError}; any other failure
      # is returned as the result of an already recognized branch.
      #
      # @overload branch_policy
      #   @return [Symbol]
      #
      # @overload branch_policy(policy)
      #   @param [Symbol] policy :fallback or :halt
      #   @return [Sum]
      #
      # @api public
      def branch_policy(policy = Undefined)
        if Undefined.equal?(policy)
          options[:branch_policy] || FALLBACK
        else
          apply_branch_policy(policy)
        end
      end

      # Select the explicit :fallback policy for this Sum and nested branches.
      #
      # @return [Sum]
      #
      # @api public
      def fallback_on_failure = apply_branch_policy(FALLBACK)
      alias_method :continue_on_failure, :fallback_on_failure

      # Select the explicit :halt policy for this Sum and nested branches.
      #
      # @return [Sum]
      #
      # @api public
      def halt_on_failure = apply_branch_policy(HALT)
      alias_method :stop_on_failure, :halt_on_failure

      # @return [Boolean]
      #
      # @api private
      def halt_on_failure? = branch_policy.equal?(HALT)

      # @return [Boolean]
      #
      # @api private
      def optional? = primitive?(nil)

      # @param [Object] input
      #
      # @return [Object]
      #
      # @note In the historical :fallback mode tries left type first, then right
      #   type and raises the error from the right (last attempted) type for
      #   performance reasons. In :halt mode a recognized failure is raised
      #   immediately.
      #
      # @api private
      def call_unsafe(input)
        if halt_on_failure?
          result = try(input)
          raise result.error unless result.success?

          result.input
        else
          tried_right = false

          begin
            left.call_safe(input) do
              tried_right = true
              right.call_unsafe(input)
            end
          rescue NotApplicableError
            raise if tried_right

            right.call_unsafe(input)
          end
        end
      end

      # @param [Object] input
      #
      # @return [Object]
      #
      # @api private
      def call_safe(input, &block)
        if halt_on_failure?
          result = try(input)

          if result.success?
            result.input
          elsif block_given?
            block.call(result.input)
          else
            result.input
          end
        else
          tried_right = false

          begin
            left.call_safe(input) do
              tried_right = true
              right.call_safe(input, &block)
            end
          rescue NotApplicableError
            raise if tried_right

            right.call_safe(input, &block)
          end
        end
      end

      # @param [Object] input
      # @param [#call,nil] block
      #
      # @return [Result]
      # @return [Object] if block given and try fails
      #
      # @api public
      def try(input, &block)
        policy = self.branch_policy
        nested_policy = options.key?(:branch_policy) ? policy : nil

        if policy.equal?(HALT)
          left_result = try_branch(left, input, nested_policy)

          if left_result.success?
            left_result
          elsif not_applicable?(left_result)
            try_branch(right, input, nested_policy, &block)
          elsif block_given?
            yield(left_result)
          else
            left_result
          end
        else
          try_branch(left, input, nested_policy) do
            try_branch(right, input, nested_policy) do |failure|
              block_given? ? yield(failure) : failure
            end
          end
        end
      end

      # @param [Object] value
      #
      # @return [Boolean]
      #
      # @api private
      def primitive?(value)
        left.primitive?(value) || right.primitive?(value)
      end

      # Manage metadata to the type. If the type is an optional, #meta delegates
      # to the right branch
      #
      # @see [Meta#meta]
      #
      # @api public
      def meta(data = Undefined)
        if Undefined.equal?(data)
          optional? ? right.meta : super
        elsif optional?
          self.class.new(left, right.meta(data), **options)
        else
          super
        end
      end

      # @param [Hash] options
      #
      # @return [Constrained,Sum]
      #
      # @see Builder#constrained
      #
      # @api public
      def constrained(...)
        if optional?
          right.constrained(...).optional
        else
          super
        end
      end

      private

      # @param [Result] result
      #
      # @return [Boolean]
      #
      # @api private
      def not_applicable?(result)
        result.is_a?(Result::Failure) &&
          result.error.is_a?(NotApplicableError)
      end

      # @param [Type] branch
      # @param [Object] input
      # @param [Symbol] policy
      # @param [#call,nil] block
      #
      # @return [Result]
      # @return [Object] if block given and try fails
      #
      # @api private
      def try_branch(branch, input, policy, &block)
        if branch.is_a?(Sum) && !policy.nil?
          branch.branch_policy(policy).try(input, &block)
        else
          branch.try(input, &block)
        end
      end

      # @param [Symbol] policy
      #
      # @return [Sum]
      #
      # @api private
      def apply_branch_policy(policy)
        unless BRANCH_POLICIES.include?(policy)
          raise ::ArgumentError, "Unknown branch policy #{policy.inspect}"
        end

        self.class.new(
          branch_with(left, policy),
          branch_with(right, policy),
          **options.merge(branch_policy: policy),
          meta: meta
        )
      end

      # @param [Type] branch
      # @param [Symbol] policy
      #
      # @return [Type]
      #
      # @api private
      def branch_with(branch, policy)
        branch.is_a?(Sum) ? branch.branch_policy(policy) : branch
      end

      # Preserve an explicitly selected policy when this Sum is composed with
      # another type.
      #
      # @param [Type] other
      # @param [Class] composition_class
      #
      # @return [Type]
      #
      # @api private
      def compose(other, composition_class)
        composition = super

        if composition.is_a?(Sum) && options.key?(:branch_policy)
          composition.branch_policy(options[:branch_policy])
        else
          composition
        end
      end
    end
  end
end
