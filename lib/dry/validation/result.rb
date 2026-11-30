# frozen_string_literal: true

require "concurrent/map"

require "dry/validation/constants"

module Dry
  module Validation
    # Result objects are returned by contracts
    #
    # @api public
    class Result
      include ::Dry::Equalizer(:schema_result, :context, :errors, inspect: false)

      # Build a new result
      #
      # @param [Dry::Schema::Result] schema_result
      #
      # @api private
      def self.new(schema_result, context = ::Concurrent::Map.new, options = EMPTY_HASH)
        result = super
        yield(result) if block_given?
        result.freeze
      end

      # Context that's shared between rules
      #
      # @return [Concurrent::Map]
      #
      # @api public
      attr_reader :context

      # Result from contract's schema
      #
      # @return [Dry::Schema::Result]
      #
      # @api private
      attr_reader :schema_result

      # Result options
      #
      # @return [Hash]
      #
      # @api private
      attr_reader :options

      # Initialize a new result
      #
      # @api private
      def initialize(schema_result, context, options)
        @schema_result = schema_result
        @context = context
        @options = options
        @errors = initialize_errors
      end

      # Return values wrapper with the input processed by schema
      #
      # @return [Values]
      #
      # @api public
      def values
        @values ||= Values.new(schema_result.to_h)
      end

      # Get error set
      #
      # @!macro errors-options
      #   @param [Hash] new_options
      #   @option new_options [Symbol] :locale Set locale for messages
      #   @option new_options [Boolean] :hints Enable/disable hints
      #   @option new_options [Boolean] :full Get messages that include key names
      #
      # @return [MessageSet]
      #
      # @api public
      def errors(new_options = EMPTY_HASH)
        new_options.empty? ? @errors : @errors.with(schema_errors(new_options), new_options)
      end

      # Return the user-facing error view
      #
      # The view is independent from {#errors}: it contains public copies of the
      # same messages (same order, paths and list indices), with the configured
      # disclosure policy applied to message text, interpolation values, rule
      # identifiers and metadata. The original result is never modified.
      #
      # A policy can be given as +:policy+ (or +:disclosure_policy+). When it
      # is omitted, +config.disclosure_policy+ is used. Policy options may also
      # be passed directly, which makes ad-hoc views convenient:
      #
      #   result.public_errors(
      #     locale: :pl,
      #     visible_tokens: %i[limit],
      #     public_tokens: {limit: 5},
      #     withheld_meta: %i[rule_id]
      #   )
      #
      # @param [Hash] new_options
      # @option new_options [Symbol] :locale Locale for the view
      # @option new_options [Boolean] :full Include key names in the text
      # @option new_options [DisclosurePolicy, Hash] :policy Disclosure policy
      #
      # @return [MessageSet]
      #
      # @api public
      def public_errors(new_options = EMPTY_HASH)
        view_options = new_options.dup
        policy = build_disclosure_policy(view_options)
        locale_options = {locale_fallbacks: effective_locale_fallbacks}.merge(view_options)

        messages = public_messages_for_view(locale_options, policy)

        MessageSet.new(messages, source: messages.dup, policy: policy).freeze
      end
      alias_method :user_errors, :public_errors

      # Return the internal support error view
      #
      # This view keeps the complete information: original interpolation
      # parameters, rule identifiers and metadata. It is meant for support and
      # debugging and must not be handed to external consumers.
      #
      # @param [Hash] new_options
      # @option new_options [Symbol] :locale Locale for the view
      # @option new_options [Boolean] :full Include key names in the text
      #
      # @return [MessageSet]
      #
      # @api public
      def support_errors(new_options = EMPTY_HASH)
        errors({locale_fallbacks: effective_locale_fallbacks}.merge(new_options))
      end
      alias_method :internal_errors, :support_errors

      # Return an error view by name
      #
      # @param [Symbol] view +:public+, +:user+, +:support+ or +:internal+
      # @param [Hash] new_options
      #
      # @return [MessageSet]
      #
      # @api public
      def errors_for(view, new_options = EMPTY_HASH)
        case view
        when :public, :user
          public_errors(new_options)
        when :support, :internal
          support_errors(new_options)
        else
          raise ArgumentError, "Unknown error view: #{view.inspect}"
        end
      end

      # Check if result is successful
      #
      # @return [Bool]
      #
      # @api public
      def success?
        @errors.empty?
      end

      # Check if result is not successful
      #
      # @return [Bool]
      #
      # @api public
      def failure?
        !success?
      end

      # Check if values include an error for the provided key
      #
      # @api public
      def error?(key)
        errors.any? { |msg| Schema::Path[msg.path].include?(Schema::Path[key]) }
      end

      # Check if the base schema (without rules) includes an error for the provided key
      #
      # @api private
      def schema_error?(key)
        schema_result.error?(key)
      end

      # Check if the rules includes an error for the provided key
      #
      # @api private
      def rule_error?(key)
        !schema_error?(key) && error?(key)
      end

      # Check if the result contains any base rule errors
      #
      # @api private
      def base_rule_error?
        !errors.filter(:base?).empty?
      end

      # Check if there's any error for the provided key
      #
      # This does not consider errors from the nested values
      #
      # @api private
      def base_error?(key)
        schema_result.errors.any? { |error|
          key_path = Schema::Path[key]
          err_path = Schema::Path[error.path]

          next unless key_path.same_root?(err_path)

          key_path == err_path
        }
      end

      # Add a new error for the provided key
      #
      # @api private
      def add_error(error)
        @errors.add(error)
        self
      end

      # Read a value under provided key
      #
      # @param [Symbol] key
      #
      # @return [Object]
      #
      # @api public
      def [](key)
        values[key]
      end

      # Check if a key was set
      #
      # @param [Symbol] key
      #
      # @return [Bool]
      #
      # @api public
      def key?(key)
        values.key?(key)
      end

      # Coerce to a hash
      #
      # @api public
      def to_h
        values.to_h
      end

      # Return a string representation
      #
      # @api public
      def inspect
        if context.empty?
          "#<#{self.class}#{to_h} errors=#{errors.to_h}>"
        else
          "#<#{self.class}#{to_h} errors=#{errors.to_h} context=#{context.each.to_h}>"
        end
      end

      # Freeze result and its error set
      #
      # @api private
      def freeze
        values.freeze
        errors.freeze
        super
      end

      # Pattern matching
      #
      # @api private
      def deconstruct_keys(keys)
        values.deconstruct_keys(keys)
      end

      # Pattern matching
      #
      # @api private
      def deconstruct
        [values, context.each.to_h]
      end

      private

      # Policy keys accepted directly by {#public_errors}
      #
      # @api private
      POLICY_OPTION_KEYS = %i[
        policy disclosure_policy
        visible_tokens withheld_tokens
        visible_meta withheld_meta
        visible_rules withheld_rules
        public_tokens public_meta public_rules
        withheld_values replacement
      ].freeze

      # @api private
      def initialize_errors(options = self.options)
        MessageSet.new(schema_errors(options), options)
      end

      # Build the disclosure policy for a public view
      #
      # @api private
      def build_disclosure_policy(view_options)
        explicit = view_options.delete(:policy) || view_options.delete(:disclosure_policy)
        inline = view_options.select { |key, _| POLICY_OPTION_KEYS.include?(key) }
        view_options.reject! { |key, _| POLICY_OPTION_KEYS.include?(key) }

        configured = explicit || options[:disclosure_policy]

        if inline.empty?
          DisclosurePolicy.build(configured)
        else
          base = DisclosurePolicy.build(configured)
          base_options = {
            visible_tokens: adjust_visible_names(base.visible_tokens, inline),
            withheld_tokens: base.withheld_tokens,
            visible_meta: base.visible_meta,
            withheld_meta: base.withheld_meta - DisclosurePolicy::DEFAULT_WITHHELD_META,
            public_tokens: base.public_tokens,
            public_meta: base.public_meta,
            public_rules: base.public_rules.except(*inline.keys),
            visible_rules: adjust_visible_names(base.visible_rules, inline),
            withheld_rules: base.withheld_rules,
            withheld_values: base.withheld_values,
            replacement: base.replacement
          }
          merged = base_options.merge(inline)

          %i[public_tokens public_meta public_rules].each do |key|
            merged[key] = base_options[key].merge(inline[key]) if inline.key?(key)
          end

          if inline.key?(:withheld_values)
            merged[:withheld_values] = (base.withheld_values + Array(inline[:withheld_values])).uniq
          end

          DisclosurePolicy.new(**merged)
        end
      end

      # Remove names overridden by an inline policy from an allow-list
      #
      # @api private
      def adjust_visible_names(names, inline)
        return names unless names

        names - inline.keys
      end

      # Build public messages for a view
      #
      # When a template is missing, the schema message set falls back through
      # the configured locales. Rule messages are already resolved with the
      # contract's locale fallbacks.
      #
      # @api private
      def public_messages_for_view(view_options, policy)
        messages_for_view(view_options).map { |message|
          public_message(message, policy, schema_message: !message.is_a?(Message))
        }
      end

      # Return the messages for a view, recovering from incomplete message
      # translations in the requested locale.
      #
      # A missing translation in a requested locale should not prevent an
      # error view from being rendered: the first configured fallback locale
      # is used instead.
      #
      # @api private
      def messages_for_view(view_options)
        errors(view_options).to_a
      rescue ::Dry::Schema::MissingMessageError
        fallback = locale_fallbacks_for(view_options).first
        raise unless fallback

        errors(view_options.merge(locale: fallback, locale_fallbacks: [])).to_a
      end

      # Locale fallbacks used by views
      #
      # @api private
      def effective_locale_fallbacks
        Array(options[:locale_fallbacks]).compact
      end

      # Wrap a message into a public, sanitized copy
      #
      # Schema messages keep their standard library text: their predicate
      # arguments are structural (for example a minimum size) rather than
      # application interpolation values. Rule failures are scrubbed with the
      # original tokens tracked by the resolver.
      #
      # @api private
      def public_message(message, policy, schema_message: false)
        text = message.text
        params = schema_message ? EMPTY_HASH : message.params
        meta = message.respond_to?(:meta) ? message.meta : EMPTY_HASH
        rule = schema_message ? nil : message.rule

        public_text = policy.public_text(text, params: params, meta: meta, rule: rule)
        public_meta = scrub_meta(policy.public_meta_hash(meta), policy, params, meta, rule)

        Message.new(
          public_text,
          path: message.path,
          meta: public_meta,
          params: policy.public_params(params),
          rule: policy.public_rule(rule)
        )
      end

      # Remove withheld values from free-form strings inside public metadata
      #
      # @api private
      def scrub_meta(value, policy, params, meta, rule)
        case value
        when ::Hash
          value.each_with_object({}) do |(key, item), result|
            result[key] = scrub_meta(item, policy, params, meta, rule)
          end.freeze
        when ::Array
          value.map { |item| scrub_meta(item, policy, params, meta, rule) }.freeze
        when ::String
          policy.public_text(value, params: params, meta: meta, rule: rule).freeze
        else
          value
        end
      end

      # @api private
      def schema_errors(options)
        schema_options = options.reject { |key, _|
          key == :locale_fallbacks || POLICY_OPTION_KEYS.include?(key)
        }
        fallbacks = locale_fallbacks_for(options)

        primary = compile_schema_errors(schema_options)

        return primary if fallbacks.empty?
        return primary unless primary.any? { |message| missing_translation?(message.text) }

        merge_fallback_schema_errors(primary, schema_options, fallbacks)
      rescue ::Dry::Schema::MissingMessageError
        return compile_schema_errors(schema_options) if fallbacks.empty?

        fallback_schema_errors(schema_options, fallbacks)
      end

      # @api private
      def locale_fallbacks_for(options)
        value = options.fetch(:locale_fallbacks) { self.options[:locale_fallbacks] }
        Array(value).compact
      end

      # @api private
      def compile_schema_errors(schema_options)
        schema_result.message_set(schema_options).to_a
      end

      # Replace messages that only contain a missing-translation marker with a
      # translation from the configured fallback locales.
      #
      # @api private
      def merge_fallback_schema_errors(primary, schema_options, fallbacks)
        fallback_sets = fallbacks.filter_map do |fallback|
          compile_schema_errors(schema_options.merge(locale: fallback))
        rescue ::Dry::Schema::MissingMessageError
          nil
        end

        return primary if fallback_sets.empty?

        primary.map do |message|
          if missing_translation?(message.text)
            fallback = fallback_message_for(message, fallback_sets)
            fallback || message
          else
            message
          end
        end
      end

      # Use the first fallback locale that can compile the schema errors
      #
      # @api private
      def fallback_schema_errors(schema_options, fallbacks)
        fallbacks.each do |fallback|
          begin
            return compile_schema_errors(schema_options.merge(locale: fallback))
          rescue ::Dry::Schema::MissingMessageError
            next
          end
        end

        raise
      end

      # @api private
      def fallback_message_for(message, fallback_sets)
        fallback_sets.each do |messages|
          candidate = messages.find { |other|
            other.path == message.path && other.respond_to?(:predicate) &&
              (!message.respond_to?(:predicate) || other.predicate == message.predicate)
          }

          return candidate if candidate
        end

        nil
      end

      # @api private
      def missing_translation?(text)
        text.is_a?(::String) && text.start_with?("Translation missing:")
      end
    end
  end
end
