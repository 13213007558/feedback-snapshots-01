# frozen_string_literal: true

require "dry/validation/constants"

module Dry
  module Validation
    # Captures what happened to a single rule during a contract call
    #
    # Every rule produces one record per call, regardless of whether it ran,
    # so that callers can tell apart the different ways a rule may not have
    # contributed any error:
    #
    # * +:executed+            - the rule block was evaluated
    # * +:skipped_for_stage+   - the rule does not belong to the selected stage
    # * +:skipped_for_dependency+ - a key the rule depends on failed the schema
    # * +:error+               - the rule block raised an unexpected error
    #
    # @api public
    class ExecutionRecord
      include ::Dry::Equalizer(:name, :keys, :stages, :outcome, :stage, :error_paths, :exception)

      # @!attribute [r] name
      #   @return [Symbol, nil] Optional identifier given through +rule(name: ...)+
      #   @api public
      attr_reader :name

      # @!attribute [r] keys
      #   @return [Array] Key paths the rule depends on
      #   @api public
      attr_reader :keys

      # @!attribute [r] stages
      #   @return [Array<Symbol>] Stages the rule is registered for (empty = any)
      #   @api public
      attr_reader :stages

      # @!attribute [r] outcome
      #   @return [Symbol] One of the outcomes listed on the class
      #   @api public
      attr_reader :outcome

      # @!attribute [r] stage
      #   @return [Symbol, nil] The stage selected for the owning call
      #   @api public
      attr_reader :stage

      # @!attribute [r] error_paths
      #   @return [Array<Array>] Field paths of the errors produced by an executed rule
      #   @api public
      attr_reader :error_paths

      # @!attribute [r] exception
      #   @return [Exception, nil] The error raised by the rule block, when any
      #   @api public
      attr_reader :exception

      # @api private
      def initialize(name:, keys:, stages:, outcome:, stage:, error_paths: EMPTY_ARRAY, exception: nil)
        @name = name
        @keys = keys
        @stages = stages
        @outcome = outcome
        @stage = stage
        @error_paths = error_paths
        @exception = exception
        freeze
      end

      # @return [Boolean]
      #
      # @api public
      def executed?
        outcome.equal?(:executed)
      end

      # @return [Boolean]
      #
      # @api public
      def skipped?
        skipped_for_stage? || skipped_for_dependency?
      end

      # @return [Boolean]
      #
      # @api public
      def skipped_for_stage?
        outcome.equal?(:skipped_for_stage)
      end

      # @return [Boolean]
      #
      # @api public
      def skipped_for_dependency?
        outcome.equal?(:skipped_for_dependency)
      end

      # @return [Boolean]
      #
      # @api public
      def error?
        outcome.equal?(:error)
      end

      # Return a concise representation suitable for execution logs
      #
      # @return [Hash]
      #
      # @api public
      def to_h
        {
          name: name,
          keys: keys,
          stages: stages,
          outcome: outcome,
          stage: stage,
          error_paths: error_paths,
          exception: exception
        }
      end

      # @return [String]
      #
      # @api public
      def inspect
        "#<#{self.class} name=#{name.inspect} keys=#{keys.inspect} " \
          "outcome=#{outcome.inspect} error_paths=#{error_paths.inspect}>"
      end
    end
  end
end
