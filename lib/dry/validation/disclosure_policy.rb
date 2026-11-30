# frozen_string_literal: true

require "dry/core/equalizer"
require "dry/validation/constants"

module Dry
  module Validation
    # Controls which parts of an error may be published outside the application
    #
    # A policy is intentionally small and data-oriented. It can be configured on
    # a contract (see {Config}) or supplied to a view directly:
    #
    #   policy = Dry::Validation::DisclosurePolicy.new(
    #     visible_tokens: %i[limit],
    #     public_tokens: {limit: 5},
    #     public_rules: {taken: "already_taken"},
    #     withheld_meta: %i[rule_id internal_code],
    #     replacement: "[withheld]"
    #   )
    #
    # The policy is applied when a public error view is requested. The regular
    # `Result#errors` set (and the support view) keep the original values.
    #
    # @api public
    class DisclosurePolicy
      include ::Dry::Equalizer(
        :visible_tokens,
        :withheld_tokens,
        :visible_meta,
        :withheld_meta,
        :visible_rules,
        :withheld_rules,
        :public_tokens,
        :public_meta,
        :public_rules,
        :withheld_values,
        :replacement,
        inspect: false
      )

      # Meta keys that are considered internal by default
      #
      # @api public
      DEFAULT_WITHHELD_META = %i[
        rule
        rule_id
        internal
        internal_id
        internal_code
        internal_ref
        internal_reference
        internal_rule
        internal_rule_id
        predicate
        tokens
        params
        secret
        confidential
      ].freeze

      # Default value used in place of a withheld token
      #
      # @api public
      DEFAULT_REPLACEMENT = "[redacted]"

      # @!attribute [r] visible_tokens
      #   @return [Array<Symbol>, nil] Only these tokens may be published
      #   @api public
      attr_reader :visible_tokens

      # @!attribute [r] withheld_tokens
      #   @return [Array<Symbol>, :all, nil] These tokens are withheld
      #   @api public
      attr_reader :withheld_tokens

      # @!attribute [r] visible_meta
      #   @return [Array<Symbol>, nil] Only these meta keys may be published
      #   @api public
      attr_reader :visible_meta

      # @!attribute [r] withheld_meta
      #   @return [Array<Symbol>] These meta keys are withheld
      #   @api public
      attr_reader :withheld_meta

      # @!attribute [r] visible_rules
      #   @return [Array<Symbol>, nil] Only these rule identifiers may be published
      #   @api public
      attr_reader :visible_rules

      # @!attribute [r] withheld_rules
      #   @return [Array<Symbol>, :all, nil] These rule identifiers are withheld
      #   @api public
      attr_reader :withheld_rules

      # @!attribute [r] public_tokens
      #   @return [Hash{Symbol => Object, Proc}]
      #     Public display values for tokens, keyed by token name
      #   @api public
      attr_reader :public_tokens

      # @!attribute [r] public_meta
      #   @return [Hash{Symbol => Object, Proc}]
      #     Public replacement values for meta keys
      #   @api public
      attr_reader :public_meta

      # @!attribute [r] public_rules
      #   @return [Hash{Symbol => Object, Proc}]
      #     Public replacement values for rule identifiers
      #   @api public
      attr_reader :public_rules

      # @!attribute [r] withheld_values
      #   @return [Array<Object>] Values that must be scrubbed from public text
      #   @api public
      attr_reader :withheld_values

      # @!attribute [r] replacement
      #   @return [String]
      #   @api public
      attr_reader :replacement

      # Build a policy from a policy object, a hash or +nil+
      #
      # @param [DisclosurePolicy, Hash, nil] value
      # @param [String] replacement
      #
      # @return [DisclosurePolicy]
      #
      # @api private
      def self.build(value, replacement: DEFAULT_REPLACEMENT)
        case value
        when DisclosurePolicy
          value
        when Hash
          new(replacement: replacement, **value)
        when nil
          new(replacement: replacement)
        else
          if value.respond_to?(:to_h)
            new(replacement: replacement, **value.to_h)
          else
            raise ArgumentError, <<~STR
              +disclosure_policy+ must be a DisclosurePolicy, a Hash or nil (#{value.inspect} given)
            STR
          end
        end
      end

      # @api private
      def initialize(
        visible_tokens: nil,
        withheld_tokens: :all,
        visible_meta: nil,
        withheld_meta: nil,
        visible_rules: nil,
        withheld_rules: :all,
        public_tokens: EMPTY_HASH,
        public_meta: EMPTY_HASH,
        public_rules: EMPTY_HASH,
        withheld_values: EMPTY_ARRAY,
        replacement: DEFAULT_REPLACEMENT
      )
        @visible_tokens = normalize_names(visible_tokens)
        @withheld_tokens = normalize_tokens(withheld_tokens)
        @visible_meta = normalize_names(visible_meta)
        @withheld_meta = (DEFAULT_WITHHELD_META + normalize_names(withheld_meta, default: EMPTY_ARRAY)).uniq
        @visible_rules = normalize_names(visible_rules)
        @withheld_rules = normalize_tokens(withheld_rules)
        @public_tokens = symbolize_keys(public_tokens)
        @public_meta = symbolize_keys(public_meta)
        @public_rules = symbolize_keys(public_rules)
        @withheld_values = withheld_values.dup.freeze
        @replacement = replacement.to_s.freeze
        freeze
      end

      # Whether a token may be published
      #
      # By default every token is withheld. Use +visible_tokens+ or
      # +public_tokens+ when a particular interpolation value is safe to show.
      #
      # @param [Symbol, String] name
      #
      # @return [Boolean]
      #
      # @api public
      def token_visible?(name)
        name = normalize_name(name)
        return true if public_tokens.key?(name)
        return visible_tokens.include?(name) if visible_tokens

        case withheld_tokens
        when :all then false
        else !withheld_tokens.include?(name)
        end
      end

      # Return the value that may appear instead of a token value
      #
      # @param [Symbol, String] name
      # @param [Object] value
      #
      # @return [Object]
      #
      # @api public
      def public_token_value(name, value)
        name = normalize_name(name)

        if public_tokens.key?(name)
          resolve_value(public_tokens[name], value)
        elsif token_visible?(name)
          value
        else
          replacement
        end
      end

      # Whether a meta key may be published
      #
      # @param [Symbol, String] key
      #
      # @return [Boolean]
      #
      # @api public
      def meta_visible?(key)
        key = normalize_name(key)
        return visible_meta.include?(key) if visible_meta

        !withheld_meta.include?(key)
      end

      # Return a sanitized copy of a meta hash
      #
      # @param [Hash] meta
      #
      # @return [Hash]
      #
      # @api public
      def public_meta_hash(meta)
        return EMPTY_HASH if meta.nil? || meta.empty?

        public_meta_hash_for(meta, allowed: public_meta)
      end

      # Whether a rule identifier may be published
      #
      # Rule identifiers are internal by default.
      #
      # @param [Symbol, String, nil] rule
      #
      # @return [Boolean]
      #
      # @api public
      def rule_visible?(rule)
        return false if rule.nil?

        name = normalize_name(rule)
        return true if public_rules.key?(name)
        return visible_rules.include?(name) if visible_rules

        case withheld_rules
        when :all then false
        else !withheld_rules.include?(name)
        end
      end

      # Return the rule identifier that may be published
      #
      # @param [Symbol, String, nil] rule
      #
      # @return [Symbol, String, nil]
      #
      # @api public
      def public_rule(rule)
        return nil if rule.nil?

        name = normalize_name(rule)

        if public_rules.key?(name)
          resolve_value(public_rules[name], rule)
        elsif rule_visible?(name)
          rule
        else
          replacement
        end
      end

      # Return sanitized params for a public message
      #
      # @param [Hash] params
      #
      # @return [Hash]
      #
      # @api public
      def public_params(params)
        return EMPTY_HASH if params.nil? || params.empty?

        params.each_with_object({}) do |(key, value), result|
          name = normalize_name(key)
          next unless token_visible?(name) || public_tokens.key?(name)

          result[key] = sanitize_public_value(public_token_value(name, value))
        end
      end

      # Replace values that must not be published in free-form text
      #
      # @param [String] text
      # @param [Hash] params
      # @param [Hash] meta
      #
      # @return [String]
      #
      # @api public
      def public_text(text, params: EMPTY_HASH, meta: EMPTY_HASH, rule: nil)
        return text unless text.is_a?(::String)

        replacements = text_replacements(params, meta, rule)
        replacements.reduce(text) do |result, (from, to)|
          from.empty? ? result : result.gsub(from, to)
        end
      end

      # String representation without values
      #
      # @return [String]
      #
      # @api public
      def inspect
        "#<#{self.class} visible_tokens=#{visible_tokens.inspect} " \
          "withheld_tokens=#{withheld_tokens.inspect} " \
          "visible_meta=#{visible_meta.inspect} withheld_meta=#{withheld_meta.inspect} " \
          "visible_rules=#{visible_rules.inspect} withheld_rules=#{withheld_rules.inspect}>"
      end

      private

      # Build a list of [from, to] replacements, longest first so that
      # overlapping values are replaced deterministically.
      #
      # @api private
      def text_replacements(params, meta, rule)
        pairs = []

        (params || EMPTY_HASH).each do |key, value|
          name = normalize_name(key)

          if public_tokens.key?(name)
            public_value = resolve_value(public_tokens[name], value)
            pairs << formatted_pair(value, public_value) unless public_value == value
          elsif !token_visible?(name)
            pairs << formatted_pair(value, replacement)
          end
        end

        (meta || EMPTY_HASH).each do |key, value|
          name = normalize_name(key)

          if public_meta.key?(name)
            public_value = resolve_value(public_meta[name], value)
            pairs << formatted_pair(value, public_value) unless public_value == value
          elsif !meta_visible?(name) && !key.equal?(:rule)
            pairs << formatted_pair(value, replacement)
          end
        end

        if !rule.nil? && !rule_visible?(rule)
          pairs << formatted_pair(rule, replacement)
        end

        withheld_values.each do |value|
          pairs << formatted_pair(value, replacement)
        end

        pairs.filter_map { |(from, to)|
          next if from.nil? || from.empty?

          [from, to.is_a?(::String) ? to : to.to_s]
        }.uniq { |(from, _)| from }.sort_by { |(from, _)| -from.length }
      end

      # @api private
      def formatted_pair(value, public_value)
        [format_token(value), public_value]
      end

      # Mirrors the formatting used by Messages::Resolver for array tokens.
      #
      # @api private
      def format_token(value)
        case value
        when ::Array
          value.join(", ")
        when ::Range
          value.to_s
        when nil
          nil
        else
          value.to_s
        end
      end

      # @api private
      def sanitize_public_value(value)
        case value
        when ::Hash
          public_meta_hash_for(value)
        when ::Array
          value.map { |item| sanitize_public_value(item) }.freeze
        else
          value
        end
      end

      # Filter and sanitize a metadata hash
      #
      # Nested hashes use the default meta keys, never unrelated top-level
      # +public_meta+ entries.
      #
      # @api private
      def public_meta_hash_for(meta, allowed: nil)
        meta.each_with_object({}) do |(key, value), result|
          name = normalize_name(key)

          if allowed&.key?(name)
            result[key] = sanitize_public_value(resolve_value(allowed[name], value))
          elsif meta_visible?(name)
            result[key] = sanitize_public_value(value)
          end
        end
      end

      # @api private
      def resolve_value(value, original)
        value.respond_to?(:call) ? value.call(original) : value
      end

      # @api private
      def normalize_name(name)
        name.to_sym
      end

      # @api private
      def normalize_names(names, default: nil)
        return default if names.nil?
        return names.dup.freeze if names == :all

        Array(names).map { |name| normalize_name(name) }.freeze
      end

      # @api private
      def normalize_tokens(tokens)
        return EMPTY_ARRAY.dup.freeze if tokens.nil?
        return :all if tokens == :all

        normalize_names(tokens)
      end

      # @api private
      def symbolize_keys(hash)
        (hash || EMPTY_HASH).each_with_object({}) do |(key, value), result|
          result[normalize_name(key)] = value
        end.freeze
      end
    end
  end
end
