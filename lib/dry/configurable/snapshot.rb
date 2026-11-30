# frozen_string_literal: true

module Dry
  module Configurable
    # An independent, redacted view of a config, intended for exposing settings
    # to external tools (support diagnostics, telemetry, dry-run exports, etc.).
    #
    # A snapshot never triggers lazy defaults or providers. Only values already
    # resolved by a previous read are visible; unresolved public settings are
    # reported as {PENDING} instead.
    #
    # Every visible value is deep-copied (and the copies frozen), so later
    # changes to the source config, including in-place mutation of collections,
    # cannot be observed through an existing snapshot. Creating a fresh snapshot
    # after a read reflects the newly-resolved public values.
    #
    # Private settings, and any settings below them, are omitted at every level.
    # A group whose visible contents are entirely private is omitted as well.
    #
    # Nested groups are represented by nested {Snapshot} instances. The snapshot
    # also behaves like a small hash (`#[]`, `#keys`, `#values`, `#each`, ...).
    #
    # @api public
    class Snapshot
      include Enumerable

      # Marker value used for public settings whose value has not yet been
      # resolved. It is a plain frozen object so it can be compared and
      # inspected safely.
      #
      # @api public
      class Pending
        # @api private
        def initialize
          freeze
        end

        # @api public
        def pending?
          true
        end

        # @api public
        def inspect
          "#<Dry::Configurable::Snapshot::Pending>"
        end
        alias_method :to_s, :inspect

        # @api public
        def ==(other)
          other.is_a?(Pending)
        end
        alias_method :eql?, :==

        # @api public
        def hash
          Pending.hash
        end
      end

      # @api public
      PENDING = Pending.new

      # @api private
      EMPTY_HASH = {}.freeze

      # Builds a snapshot for the given config.
      #
      # @api private
      def self.build(config, approved: nil)
        new(config, approved: normalize_approval(approved))
      end

      # Normalizes approval descriptions into hashes whose values are either
      # `nil` (no restriction below that key) or another normalized hash.
      #
      # `nil`/`true` means "approve every public key at every level", while an
      # empty collection means "approve nothing".
      #
      # @api private
      def self.normalize_approval(keys)
        case keys
        when nil, true
          nil
        when Hash
          keys.each_with_object({}) { |(key, value), hsh|
            hsh[key.to_sym] = normalize_approval(value)
          }
        when Array, Set
          keys.each_with_object({}) { |key, hsh| hsh[key.to_sym] = nil }
        else
          raise ArgumentError, "invalid approved keys: #{keys.inspect}"
        end
      end

      # @api private
      def initialize(config, approved:)
        @approved = approved
        @values = build_values(config)
        # Do not retain a reference to the live config once the snapshot has
        # been built: the snapshot is fully self-contained from here on.
        @config = nil
        freeze
      end

      # Returns the visible values for this level. Nested groups are represented
      # by nested {Snapshot} instances.
      #
      # @return [Hash{Symbol => Object}]
      #
      # @api public
      def values
        @values
      end

      # Returns the visible keys at this level.
      #
      # @return [Array<Symbol>]
      #
      # @api public
      def keys
        @values.keys
      end

      # Iterates over the visible key/value pairs at this level.
      #
      # @api public
      def each(&block)
        return enum_for(:each) unless block

        @values.each(&block)
      end

      # Returns the visible value for the given key, raising when the key is not
      # visible at this level.
      #
      # @param [String, Symbol] name
      #
      # @raise [ArgumentError]
      #
      # @api public
      def [](name)
        name = name.to_sym

        return @values[name] if @values.key?(name)

        raise ArgumentError, "+#{name}+ is not a visible setting name"
      end

      # Returns the visible value for the given key, or a default when the key
      # is not visible.
      #
      # @api public
      def fetch(name, *default, &block)
        name = name.to_sym
        return @values.fetch(name) if @values.key?(name)

        return yield(name) if block

        return default.first unless default.empty?

        raise ArgumentError, "+#{name}+ is not a visible setting name"
      end

      # Returns true if the given key is visible at this level.
      #
      # @api public
      def key?(name)
        @values.key?(name.to_sym)
      end
      alias_method :include?, :key?
      alias_method :has_key?, :key?
      alias_method :member?, :key?

      # Returns the number of visible keys at this level.
      #
      # @api public
      def size
        @values.size
      end
      alias_method :length, :size

      # @api public
      def empty?
        @values.empty?
      end

      # The keys visible at this level, matching {#keys}.
      #
      # @api public
      def members
        keys
      end

      # Returns values as a plain hash, recursively. Nested {Snapshot} objects
      # are converted to hashes, while other values are the independent copies
      # captured when this snapshot was built.
      #
      # @return [Hash{Symbol => Object}]
      #
      # @api public
      def to_h
        @values.transform_values { |value|
          value.is_a?(Snapshot) ? value.to_h : value
        }
      end
      alias_method :to_hash, :to_h

      # @api public
      def ==(other)
        case other
        when Snapshot
          to_h == other.to_h
        when Hash
          to_h == other
        else
          false
        end
      end
      alias_method :eql?, :==

      # @api public
      def hash
        to_h.hash
      end

      # @api private
      def inspect
        "#<Dry::Configurable::Snapshot #{to_h.inspect}>"
      end

      # Returns true when the value at the given key is pending evaluation.
      #
      # @api public
      def pending?(name)
        value = fetch(name)
        value.equal?(PENDING)
      end

      # @api private
      def self.copy_value(value)
        case value
        when Snapshot
          value
        when Config
          # Never hand out a full config object: build a nested snapshot instead,
          # which keeps unresolved settings pending and redacts private ones.
          build(value, approved: nil)
        when Hash
          value.each_with_object({}) { |(key, val), hsh|
            hsh[copy_key(key)] = copy_value(val)
          }.freeze
        when Array
          value.map { |val| copy_value(val) }.freeze
        when Set
          value.each_with_object(Set.new) { |val, set| set << copy_value(val) }.freeze
        when String
          value.dup.freeze
        else
          value
        end
      end

      # String hash keys are duplicated so they cannot be mutated through the
      # snapshot to affect the source object.
      #
      # @api private
      def self.copy_key(key)
        key.is_a?(String) ? key.dup.freeze : key
      end

      private

      def build_values(config)
        settings = config._settings
        resolved = config._values

        settings.each_with_object({}) do |setting, values|
          name = setting.name

          next unless approved?(name)
          next if setting.private?

          if setting.children.any?
            nested = self.class.build(
              nested_config(config, setting),
              approved: approval_for(name)
            )

            # A group whose visible contents are entirely private is omitted
            # rather than exposed as an empty scaffold.
            values[name] = nested unless nested.empty?
          elsif resolved.key?(name)
            values[name] = Snapshot.copy_value(resolved[name])
          else
            values[name] = PENDING
          end
        end.freeze
      end

      # Builds a config for the nested settings without resolving anything, so
      # no lazy defaults or providers are triggered.
      def nested_config(config, setting)
        config_class = setting.options[:config_class] || Config
        resolved = config._values[setting.name]

        nested_values =
          if resolved.is_a?(Config)
            resolved._values.select { |key, _| setting.children.key?(key) }
          else
            EMPTY_HASH
          end

        config_class.new(setting.children, values: nested_values)
      end

      def approved?(name)
        @approved.nil? || @approved.key?(name)
      end

      def approval_for(name)
        @approved.nil? ? nil : @approved[name]
      end
    end
  end
end
