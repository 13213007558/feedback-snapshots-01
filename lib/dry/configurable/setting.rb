# frozen_string_literal: true

module Dry
  module Configurable
    # A defined setting.
    #
    # @api public
    class Setting
      include Dry::Equalizer(
        :name, :default, :constructor, :children, :options, :aliases, inspect: false
      )

      OPTIONS = %i[
        default reader constructor mutable cloneable settings config_class
        aliases alias renamed_from
      ].freeze

      ALIAS_OPTIONS = %i[aliases alias renamed_from former_names].freeze

      DEFAULT_CONSTRUCTOR = -> v { v }.freeze

      MUTABLE_VALUE_TYPES = [Array, Hash, Set, Config].freeze

      VALID_NAME = /\A[a-z_]\w*\z/i

      # @api public
      attr_reader :name

      # @api public
      attr_reader :default

      # @api public
      attr_reader :mutable

      # @api public
      attr_reader :constructor

      # @api public
      attr_reader :children

      # Alternative names for this setting. Aliases are resolved to the same
      # {Setting} instance, so they never hold a separate value.
      #
      # @api public
      attr_reader :aliases

      # Names this setting was explicitly migrated from (via `renamed_from:` or
      # {#renamed}). Unlike a plain alias, declaring one takes over an inherited
      # setting of that name in the current settings table.
      #
      # @api public
      attr_reader :former_names

      # @api public
      attr_reader :options

      # @api private
      def self.mutable_value?(value)
        MUTABLE_VALUE_TYPES.any? { |type| value.is_a?(type) }
      end

      # @api private
      def initialize(
        name,
        default:,
        constructor: DEFAULT_CONSTRUCTOR,
        children: EMPTY_ARRAY,
        **options
      )
        @name = name
        @default = default
        @mutable = children.any? || options.fetch(:mutable) {
          # Allow `cloneable` as an option alias for `mutable`
          options.fetch(:cloneable) { Setting.mutable_value?(default) }
        }
        @constructor = constructor
        @children = children
        @aliases = collect_aliases(options).freeze
        @former_names = collect_former_names(options).freeze
        @options = options.reject { |key, _| ALIAS_OPTIONS.include?(key) }
      end

      # @api private
      def reader?
        options[:reader].equal?(true)
      end

      # @api public
      def mutable?
        mutable
      end
      alias_method :cloneable?, :mutable?

      # Returns true when `name` is the setting's canonical name or one of its
      # aliases.
      #
      # @api public
      def matches_name?(name)
        name = name.to_sym
        self.name == name || aliases.include?(name)
      end

      # Returns a copy of this setting with additional aliases.
      #
      # @api private
      def with_aliases(*names)
        self.class.new(
          name,
          default: default,
          constructor: constructor,
          children: children,
          aliases: aliases + names.flatten,
          former_names: former_names,
          **options
        )
      end

      # Returns a copy of this setting under a new canonical name. The previous
      # name becomes an alias.
      #
      # @api private
      def renamed(new_name, *names)
        self.class.new(
          new_name,
          default: default,
          constructor: constructor,
          children: children,
          aliases: aliases + [name] + names.flatten,
          former_names: former_names + [name],
          **options
        )
      end

      # Returns a copy of this setting with the same identity but new children.
      #
      # @api private
      def with_children(children)
        self.class.new(
          name,
          default: default,
          constructor: constructor,
          children: children,
          aliases: aliases,
          former_names: former_names,
          **options
        )
      end

      # @api private
      def initialize_copy(source)
        super
        @aliases = @aliases.dup
        @former_names = @former_names.dup
        @children = @children.is_a?(Settings) ? @children.deep_dup : @children
        @options = @options.dup
      end

      # @api private
      def to_value
        if children.any?
          (options[:config_class] || Config).new(children)
        else
          value = default
          value = constructor.(value) unless value.eql?(Undefined)

          mutable? ? value.dup : value
        end
      end

      private

      def collect_former_names(options)
        Array(options[:former_names] || options[:renamed_from]).map(&:to_sym).uniq
      end

      # Collects alias names from the supported option spellings, validating each
      # one the same way as a canonical setting name.
      def collect_aliases(options)
        names = []
        names.concat(Array(options[:aliases])) if options.key?(:aliases)
        names.concat(Array(options[:alias])) if options.key?(:alias)
        names.concat(Array(options[:renamed_from])) if options.key?(:renamed_from)

        names = names.map(&:to_sym).uniq

        names.each do |alias_name|
          unless VALID_NAME.match?(alias_name.to_s)
            raise ArgumentError, "#{alias_name} is not a valid setting name"
          end
        end

        names
      end
    end
  end
end
