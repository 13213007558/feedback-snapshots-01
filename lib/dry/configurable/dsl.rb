# frozen_string_literal: true

module Dry
  module Configurable
    # Setting DSL used by the class API.
    #
    # Each DSL instance builds one {Settings} table. Nested groups that are
    # declared again in a subclass start from the parent's version of that group,
    # so a group can be extended or migrated without becoming two independent
    # settings tables.
    #
    # @api private
    class DSL
      VALID_NAME = /\A[a-z_]\w*\z/i

      # Method names defined on `Data` (and its ancestors) that cannot be used as setting
      # names because `Data.define` would reject them, which would break {Config#to_data}.
      DATA_RESERVED_NAMES = ::Data.instance_methods.to_set.freeze

      attr_reader :compiler

      attr_reader :ast

      attr_reader :options

      # @api private
      attr_reader :settings

      def initialize(previous: nil, **options, &block)
        @compiler = Compiler.new
        @ast = []
        @options = options
        @previous = previous
        @settings = Settings.new(previous || EMPTY_ARRAY)
        instance_exec(&block) if block
      end

      # Registers a new setting node and compiles it into a setting object.
      #
      # When a nested group is declared again, its children build on the previous
      # generation of that group. This lets a subclass rename a group member while
      # keeping the inherited declarations, defaults and aliases.
      #
      # @see ClassMethods.setting
      # @api private
      # @return Setting
      def setting(name, **options, &block)
        validate_name(name)
        validate_aliases(name, options)

        ensure_valid_options(options)

        options = {default: default, config_class: config_class, **options}

        if block
          children = DSL.new(
            previous: previous_children_for(name),
            **@options,
            &block
          ).settings
          node = [:nested, [name.to_sym, options, children]]
        else
          children = EMPTY_ARRAY
          node = [:setting, [name.to_sym, options]]
        end

        ast << node

        compile(node, children)
      end

      # Registers `alias_name` as another name for an existing setting.
      #
      # @api private
      def alias_setting(alias_name, canonical_name)
        validate_name(alias_name)
        @settings.add_alias(alias_name, canonical_name)
        @settings[canonical_name]
      end

      # Renames a setting, keeping its previous name as an alias.
      #
      # @api private
      def rename_setting(old_name, new_name, *aliases)
        validate_name(new_name)
        aliases.each { |alias_name| validate_name(alias_name) }

        @settings.rename(old_name, new_name, *aliases)
      end

      def config_class
        options[:config_class]
      end

      def default
        options[:default_undefined] ? Undefined : nil
      end

      # Settings declared so far, in declaration order.
      #
      # @api private
      def to_a
        @settings.settings.values
      end

      private

      def compile(node, children)
        setting = compiler.visit(node)
        setting = setting.with_children(children) if children.is_a?(Settings)
        @settings.add(setting)
        setting
      end

      def previous_children_for(name)
        return unless @previous

        setting = @previous[name]
        setting.children if setting&.children.is_a?(Settings)
      end

      # Validates a canonical or alias name using the same rules.
      def validate_name(name)
        unless VALID_NAME.match?(name.to_s)
          raise ArgumentError, "#{name} is not a valid setting name"
        end

        if DATA_RESERVED_NAMES.include?(name.to_sym)
          raise ArgumentError,
            "#{name.inspect} is not a valid setting name: it conflicts with a Data " \
            "instance method, which would break Config#to_data"
        end
      end

      # Validates every alias name, rejecting the canonical name itself and
      # duplicates within one declaration.
      def validate_aliases(name, options)
        names = []
        names.concat(Array(options[:aliases])) if options.key?(:aliases)
        names.concat(Array(options[:alias])) if options.key?(:alias)
        names.concat(Array(options[:renamed_from])) if options.key?(:renamed_from)

        names.map!(&:to_sym)

        names.each { |alias_name| validate_name(alias_name) }

        if names.include?(name.to_sym)
          raise ArgumentError, "#{name.inspect} cannot be an alias of itself"
        end

        duplicate = names.tally.find { |_, count| count > 1 }

        if duplicate
          raise ArgumentError, "duplicate alias: #{duplicate.first.inspect}"
        end
      end

      def ensure_valid_options(options)
        return if options.none?

        invalid_keys = options.keys - Setting::OPTIONS

        raise ArgumentError, "Invalid options: #{invalid_keys.inspect}" unless invalid_keys.empty?
      end

      # Returns a tuple of valid and invalid options hashes derived from the options hash
      # given to the setting
      def valid_and_invalid_options(options)
        options.partition { |k, _| Setting::OPTIONS.include?(k) }.map(&:to_h)
      end
    end
  end
end
