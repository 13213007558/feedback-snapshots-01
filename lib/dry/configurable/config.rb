# frozen_string_literal: true

module Dry
  module Configurable
    # Config exposes setting values through a convenient API
    #
    # @api public
    class Config
      include Dry::Equalizer(:values)

      # @api private
      attr_reader :_settings

      # @api private
      attr_reader :_values

      # @api private
      attr_reader :_configured
      protected :_configured

      # @api private
      def initialize(settings, values: {})
        @_settings = settings
        @_values = values
        @_configured = Set.new
      end

      # @api private
      private def initialize_copy(source)
        super
        @_values = source.__send__(:dup_values)
        @_configured = source._configured.dup
      end

      # @api private
      def dup_for_settings(settings)
        dup.tap { |config| config.rebind_settings(settings) }
      end

      # Rebinds this config (and its nested configs) to a settings table. Nested
      # configs are attached to the current children of their setting.
      #
      # @api private
      def rebind_settings(settings)
        @_values = _values.each_with_object({}) { |(key, value), hsh|
          new_key = settings.resolve_name(key)
          setting = settings[new_key]
          next unless setting

          hsh[new_key] = if value.is_a?(self.class) && setting.children.is_a?(Settings)
            value.dup_for_settings(setting.children)
          elsif !value.is_a?(self.class) && !setting.children.is_a?(Settings)
            value
          end
        }

        @_configured = _configured.each_with_object(Set.new) { |key, set|
          new_key = settings.resolve_name(key)
          set.add(new_key) if settings.key?(new_key)
        }

        @_settings = settings
        self
      end

      # Get config value by a key
      #
      # Alias names resolve to the canonical setting, so both spellings always
      # return the same value.
      #
      # @param [String,Symbol] name
      #
      # @return Config value
      def [](name)
        name = name.to_sym
        setting, name = setting_for(name)

        _values.fetch(name) {
          # Mutable settings may be configured after read
          _configured.add(name) if setting.cloneable?

          setting.to_value.tap { |value|
            _values[name] = value
          }
        }
      end

      # Set config value.
      # Note that finalized configs cannot be changed.
      #
      # Values are stored only under the canonical setting name, even when the
      # alias spelling is used.
      #
      # @param [String,Symbol] name
      # @param [Object] value
      def []=(name, value)
        raise FrozenConfigError, "Cannot modify frozen config" if frozen?

        name = name.to_sym
        setting, name = setting_for(name)

        converted = setting.constructor.(value)

        _configured.add(name)
        _values[name] = converted
      end

      # Update config with new values
      #
      # The complete input is vetted before any value is written: unknown keys
      # are rejected, and an input that supplies both an alias and the canonical
      # name with conflicting values is rejected regardless of key order.
      #
      # Nested groups are normalized and checked recursively before any write,
      # so a conflict inside a group also leaves the config untouched.
      #
      # @param values [Hash, #to_hash] A hash with new values
      #
      # @return [Config]
      #
      # @api public
      def update(values)
        raise FrozenConfigError, "Cannot modify frozen config" if frozen?

        apply_plan(plan_update(values))
        self
      end

      # Returns true if the value for the given key has been set on this config.
      #
      # For simple values, this returns true if the value has been explicitly assigned.
      #
      # For cloneable (mutable) values, since these are captured on read, returns true if the value
      # does not compare equally to its corresdponing default value. This relies on these objects
      # having functioning `#==` checks.
      #
      # @return [Bool]
      #
      # @api public
      def configured?(key)
        key = _settings.resolve_name(key).to_sym

        return false unless (setting = _settings[key])

        if _configured.include?(key) && setting.cloneable?
          return _values[key] != setting.to_value
        end

        _configured.include?(key)
      end

      # Returns the current config values.
      #
      # Nested configs remain in their {Config} instances.
      #
      # @return [Hash]
      #
      # @api public
      def values
        # Ensure all settings are represented in values
        _settings.each { |setting| self[setting.name] unless _values.key?(setting.name) }

        _values
      end

      # Returns config values as a hash, with nested values also converted from {Config} instances
      # into hashes.
      #
      # @return [Hash]
      #
      # @api public
      def to_h
        values.transform_values { |value| value.is_a?(self.class) ? value.to_h : value }
      end

      # @api private
      alias_method :_dry_equalizer_hash, :hash

      # @api public
      def hash
        return @__hash__ if instance_variable_defined?(:@__hash__)

        _dry_equalizer_hash
      end

      # Returns a frozen {Data} representation of the config's resolved values.
      #
      # The Data exposes each setting as a real method, sidestepping the {method_missing}
      # dispatch on the read path. Intended for performance-sensitive code that reads the same
      # config repeatedly (e.g. per-request render hot paths). A new object is returned per call,
      # so consumers should memoize the result.
      #
      # Only available on a finalized config. Nested configs are converted recursively to nested
      # Data instances. Values are captured by reference, so in-place mutation of a captured
      # value remains visible through the Data; finalize with `freeze_values: true` if you want
      # to prevent that.
      #
      # The returned Data uses Ruby's default structural `==`/`eql?`/`hash`. If you want to use
      # it as an identity-based cache key (e.g. to skip walking N members on every lookup),
      # memoize the reference yourself and either:
      #
      #   1. key it by `object_id` directly:
      #
      #        @cached = view_class.config.to_data
      #        cache[@cached.object_id] = ...
      #
      #   2. use a `compare_by_identity` cache:
      #
      #        cache = {}.compare_by_identity
      #        cache[@cached] = ...
      #
      # Either avoids the contract-breaking `hash = object_id` override and keeps Data's
      # structural equality available for general use.
      #
      # @return [Data]
      #
      # @raise [FrozenConfigError] if the config is not yet finalized
      #
      # @api public
      def to_data
        unless frozen?
          raise FrozenConfigError, "config must be finalized before #to_data can be called"
        end

        _settings.data_class.new(**to_data_attrs)
      end

      # @api public
      def finalize!(freeze_values: false)
        return self if frozen?

        values.each_value do |value|
          if value.is_a?(self.class)
            value.finalize!(freeze_values: freeze_values)
          elsif freeze_values
            value.freeze
          end
        end

        # Memoize the hash for the object when finalizing (regardless of whether values themselves
        # are to be frozen; the intention of finalization is that no further changes should be
        # made). The benefit of freezing the hash at this point is that it saves repeated expensive
        # computation (through Dry::Equalizer's hash implementation) if that hash is to be used
        # later in performance-sensitive situations, such as when serving as a cache key or similar.
        @__hash__ = _dry_equalizer_hash

        freeze
      end

      # @api private
      def pristine
        self.class.new(_settings)
      end

      private

      def to_data_attrs
        values.each_with_object({}) do |(name, value), hsh|
          hsh[name] = value.is_a?(self.class) ? value.to_data : value
        end
      end

      def method_missing(name, *args)
        setting_name = setting_name_from_method(name)
        setting = _settings[setting_name]

        super unless setting

        if name.end_with?("=")
          self[setting_name] = args[0]
        else
          self[setting_name]
        end
      end

      def respond_to_missing?(meth, include_private = false)
        _settings.key?(setting_name_from_method(meth)) || super
      end

      def setting_name_from_method(method_name)
        method_name.to_s.tr("=", "").to_sym
      end

      # Resolves the given name to a setting and its canonical name, raising the
      # usual error for unknown names.
      def setting_for(name)
        canonical = _settings.resolve_name(name)

        unless (setting = _settings[canonical])
          raise ArgumentError, "+#{name}+ is not a setting name"
        end

        [setting, canonical]
      end

      # Builds the list of writes for an update without touching any values.
      #
      # Every accepted value is converted here, before anything is written, so
      # a conversion failure cannot leave a partially applied batch. Nested
      # groups are planned recursively and yield their own converted leaf values.
      #
      # Two spellings that point at the same setting with different values are
      # rejected up front, so the outcome never depends on hash ordering.
      def plan_update(values)
        unless values.respond_to?(:to_hash)
          raise ArgumentError, "#{values.inspect} is not a valid setting value"
        end

        grouped = {}

        values.to_hash.each do |key, raw|
          key = key.to_sym
          canonical = _settings.resolve_name(key)

          unless _settings[canonical]
            raise ArgumentError, "+#{key}+ is not a setting name"
          end

          (grouped[canonical] ||= []) << [key, raw]
        end

        grouped.each_with_object({}) do |(canonical, entries), planned|
          setting = _settings[canonical]

          raw_values = entries.map(&:last)

          # Identical inputs (including the same spelling given twice) are
          # compared as-is and converted at most once.
          if raw_values.uniq.length == 1
            converted = [convert_update_value(setting, canonical, raw_values.first)]
          else
            # Values that differ in spelling may normalize to the same result
            # (for example "1" and 1), in which case they are accepted.
            converted = entries.map do |_name, raw|
              convert_update_value(setting, canonical, raw)
            end
          end

          unless converted.all? { |value| value == converted.first }
            names = entries.map { |name, _| "+#{name}+" }.uniq.join(" and ")
            raise ArgumentError, "conflicting values for #{canonical}: #{names}"
          end

          planned[canonical] = converted.first
        end
      end

      def convert_update_value(setting, canonical, raw)
        if setting.children.is_a?(Settings)
          unless raw.respond_to?(:to_hash)
            raise ArgumentError, "#{raw.inspect} is not a valid setting value"
          end

          self[canonical].__send__(:plan_update, raw)
        else
          setting.constructor.(raw)
        end
      end

      # Writes a plan produced by {#plan_update}. All conversion already
      # happened during planning.
      def apply_plan(assignments)
        assignments.each do |name, value|
          setting = _settings[name]

          if setting.children.is_a?(Settings)
            self[name].__send__(:apply_plan, value)
          else
            _configured.add(name)
            _values[name] = value
          end
        end
      end

      def dup_values
        _values.each_with_object({}) { |(key, val), dup_hsh|
          dup_hsh[key] = _settings[key].cloneable? ? val.dup : val
        }
      end
    end
  end
end
