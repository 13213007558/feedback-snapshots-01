# frozen_string_literal: true

require "concurrent/map"

require "dry/initializer"
require "dry/validation/constants"
require "dry/validation/schema_ext"

module Dry
  module Validation
    # Contract objects apply rules to input
    #
    # A contract consists of a schema and rules. The schema is applied to the
    # input before rules are applied, this way you can be sure that your rules
    # won't be applied to values that didn't pass schema checks.
    #
    # It's up to you how exactly you're going to separate schema checks from
    # your rules.
    #
    # @example
    #   class NewUserContract < Dry::Validation::Contract
    #     params do
    #       required(:email).filled(:string)
    #       required(:age).filled(:integer)
    #       optional(:login).maybe(:string, :filled?)
    #       optional(:password).maybe(:string, min_size?: 10)
    #       optional(:password_confirmation).maybe(:string)
    #     end
    #
    #     rule(:password) do
    #       key.failure('is required') if values[:login] && !values[:password]
    #     end
    #
    #     rule(:age) do
    #       key.failure('must be greater or equal 18') if values[:age] < 18
    #     end
    #   end
    #
    #   new_user_contract = NewUserContract.new
    #   new_user_contract.call(email: 'jane@doe.org', age: 21)
    #
    # @api public
    class Contract
      include ::Dry::Equalizer(:schema, :rules, :messages, inspect: false)

      extend ::Dry::Initializer
      extend ClassInterface

      config.messages.top_namespace = DEFAULT_ERRORS_NAMESPACE
      config.messages.load_paths << DEFAULT_ERRORS_PATH

      # @!attribute [r] config
      #   @return [Config] Contract's configuration object
      #   @api public
      option :config, default: -> { self.class.config }

      # @!attribute [r] macros
      #   @return [Macros::Container] Configured macros
      #   @see Macros::Container#register
      #   @api public
      option :macros, default: -> { config.macros }

      # @!attribute [r] default_context
      #   @return [Hash] Default context for rules
      #   @api public
      option :default_context, default: -> { EMPTY_HASH }

      # @!attribute [r] schema
      #   @return [Dry::Schema::Params, Dry::Schema::JSON, Dry::Schema::Processor]
      #   @api private
      option :schema, default: -> { self.class.__schema__ || raise(SchemaMissingError, self.class) }

      # @!attribute [r] rules
      #   @return [Hash]
      #   @api private
      option :rules, default: -> { self.class.rules }

      # @!attribute [r] message_resolver
      #   @return [Messages::Resolver]
      #   @api private
      option :message_resolver, default: -> { Messages::Resolver.new(messages) }

      # Apply the contract to an input
      #
      # @param [Hash] input The input to validate
      # @param [Hash] context Initial context for rules. Pass +stage: name+
      #   here to select a contract stage; rules registered for other stages
      #   are skipped and recorded accordingly. The +:stage+ key is consumed
      #   by the contract and never exposed to rule blocks.
      #
      # @return [Result]
      #
      # @api public
      # rubocop: disable Metrics/AbcSize
      # rubocop: disable Metrics/MethodLength
      def call(input, context = EMPTY_HASH)
        validate_input_type(input)

        stage = context[:stage]
        rule_context = context.except(:stage)

        context_map = ::Concurrent::Map.new.tap do |map|
          default_context.each { |key, value| map[key] = value }
          rule_context.each { |key, value| map[key] = value }
        end

        schema_result = schema.(input)
        execution_log = []

        result = Result.new(schema_result, context_map, rule_executions: execution_log) do |built|
          rules.each do |rule|
            execution_log << apply_rule(rule, built, stage)
          end
        end
        execution_log.freeze

        result
      end
      # rubocop: enable Metrics/MethodLength
      # rubocop: enable Metrics/AbcSize

      # Return a nice string representation
      #
      # @return [String]
      #
      # @api public
      def inspect
        %(#<#{self.class} schema=#{schema.inspect} rules=#{rules.inspect}>)
      end

      private

      # Run a single rule, or record why it was skipped, and return the record
      #
      # @return [ExecutionRecord]
      #
      # @api private
      # rubocop: disable Metrics/AbcSize
      def apply_rule(rule, result, stage)
        base_record = {
          name: rule.name, keys: rule.root_keys, stages: rule.stages.dup, stage: stage
        }

        unless rule.applies_to_stage?(stage)
          return ExecutionRecord.new(**base_record, outcome: :skipped_for_stage)
        end

        # `each` rules carry an empty working key set and decide per-item whether
        # a schema error skips the block, so only gate the other rules here.
        if !rule.keys.empty? && rule.keys.any? { |key| error?(result, key) }
          return ExecutionRecord.new(**base_record, outcome: :skipped_for_dependency)
        end

        errors_before = result.errors.to_a.size

        begin
          rule_result = rule.(self, result)
        rescue ::StandardError => exception
          return ExecutionRecord.new(**base_record, outcome: :error, exception: exception)
        end

        rule_result.failures.each do |failure|
          result.add_error(message_resolver.(**failure))
        end

        error_paths = result.errors.to_a[errors_before..].map(&:path)

        ExecutionRecord.new(**base_record, outcome: :executed, error_paths: error_paths)
      end
      # rubocop: enable Metrics/AbcSize

      # @api private
      def error?(result, spec)
        path = Schema::Path[spec]

        if path.multi_value?
          return path.expand.any? { |nested_path| error?(result, nested_path) }
        end

        return true if result.schema_error?(path)

        path
          .to_a[0..-2]
          .each_with_index
          .any? { |_key, index|
            curr_path = Schema::Path[path.keys[0..index]]

            return false unless result.schema_error?(curr_path)

            result.errors.any? { |err|
              (other = Schema::Path[err.path]).same_root?(curr_path) && other == curr_path
            }
          }
      end

      # Get a registered macro
      #
      # @return [Proc,#to_proc]
      #
      # @api private
      def macro(name, *args)
        (macros.key?(name) ? macros[name] : Macros[name]).with(args)
      end

      # Return configured messages backend
      #
      # @return [Dry::Schema::Messages::YAML, Dry::Schema::Messages::I18n]
      #
      # @api private
      def messages
        self.class.messages
      end

      def validate_input_type(input)
        return if input.is_a?(::Hash)

        raise ::ArgumentError, "Input must be a Hash. #{input.class} was given."
      end
    end
  end
end
