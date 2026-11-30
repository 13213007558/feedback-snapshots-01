# frozen_string_literal: true

module Dry
  module Configurable
    module ClassMethods
      include Methods

      # @api private
      def inherited(subclass)
        super

        subclass.instance_variable_set(:@__config_extension__, __config_extension__)

        # Settings are copied per class (including nested children), so later
        # declarations, aliases or renames in the subclass never mutate the
        # parent's definitions.
        new_settings = settings.dup
        subclass.instance_variable_set(:@__settings__, new_settings)

        # The subclass gets its own DSL, bound to the settings it just received,
        # so redefining a nested group builds on the parent's declarations.
        subclass.instance_variable_set(:@__config_dsl__, nil)

        # Only classes **extending** Dry::Configurable have class-level config. When
        # Dry::Configurable is **included**, the class-level config method is undefined because it
        # resides at the instance-level instead (see `Configurable.included`).
        if respond_to?(:config)
          subclass.instance_variable_set(:@__config__, config.dup_for_settings(new_settings))
        end
      end

      # Add a setting to the configuration
      #
      # @param [Mixed] name
      #   The accessor key for the configuration value
      # @param [Mixed] default
      #   Default value for the setting
      # @param [#call] constructor
      #   Transformation given value will go through
      # @param [Boolean] reader
      #   Whether a reader accessor must be created
      # @param [Array<Symbol>] aliases
      #   Additional names that resolve to this setting
      # @yield
      #   A block can be given to add nested settings.
      #
      # @return [Dry::Configurable::Config]
      #
      # @api public
      def setting(...)
        setting = __config_dsl__.setting(...)

        settings << setting

        __config_reader__.define(setting.name) if setting.reader?

        rebind_config(force: true)

        self
      end

      # Returns the defined settings for the class.
      #
      # @return [Settings]
      #
      # @api public
      def settings
        @__settings__ ||= Settings.new
      end

      # Registers an additional name for an existing setting.
      #
      # @param [Symbol,String] alias_name
      # @param [Symbol,String] canonical_name
      #
      # @return [Dry::Configurable::Setting]
      #
      # @api public
      def alias_setting(alias_name, canonical_name)
        setting = with_replaced_settings { |current| current.add_alias(alias_name, canonical_name) }

        __config_reader__.define(alias_name.to_sym)
        rebind_config(setting, force: true)

        self
      end

      # Renames a setting while keeping the previous name as an alias. The new
      # name becomes the canonical key used for stored values and exports.
      #
      # The setting may be top-level or nested inside a group: use
      # `rename_setting :db, :port, :listen_port` to rename a member of `db`.
      #
      # @api public
      def rename_setting(*names)
        if names.length >= 3 && settings[names[0]]&.children.is_a?(Settings)
          container, old_name, new_name, *aliases = names

          renamed = with_replaced_settings do |current|
            current.rename_in(container, old_name, new_name, *aliases)
          end
        else
          old_name, new_name, *aliases = names

          renamed = with_replaced_settings do |current|
            current.rename(old_name, new_name, *aliases)
          end
        end

        __config_reader__.define(renamed.name)

        rebind_config(renamed, force: true)

        self
      end

      # Return configuration
      #
      # @return [Config]
      #
      # @api public
      def config
        @__config__ ||= __config_build__
      end

      # @api private
      def __config_build__(settings = self.settings)
        __config_extension__.config_class.new(settings)
      end

      # @api private
      def __config_extension__
        @__config_extension__
      end

      # @api private
      def __config_dsl__
        @__config_dsl__ ||= DSL.new(
          previous: settings,
          config_class: __config_extension__.config_class,
          default_undefined: __config_extension__.default_undefined
        )
      end

      # @api private
      def __config_reader__
        @__config_reader__ ||=
          begin
            reader = Module.new do
              def self.define(name)
                define_method(name) do
                  config[name]
                end
              end
            end

            if included_modules.include?(InstanceMethods)
              include(reader)
            end

            extend(reader)

            reader
          end
      end

      # Rebinds the class config after a setting changes shape. Without this, a
      # config whose nested value was already materialized would keep pointing at
      # an older settings table.
      #
      # @api private
      def rebind_config(setting = nil, force: false)
        return unless instance_variable_defined?(:@__config__)
        return unless force || setting.nil? || setting.children.is_a?(Settings)

        current = @__config__

        if current.frozen?
          @__config__ = current.dup_for_settings(settings)
        else
          # Rebind in place so references to the class config keep working and
          # observe settings added or migrated after they were obtained.
          current.rebind_settings(settings)
        end

        # Instance-level configs are built at construction time from the class
        # settings, so only the class config needs rebinding here.
      end

      # Applies a settings-table change to a private copy, then swaps it in. A
      # config built before the change keeps its own table (and therefore keeps
      # serving the values it had), while the class and configs built afterwards
      # see the new names.
      #
      # @api private
      def with_replaced_settings
        previous = settings
        replacement = previous.dup

        result = yield(replacement)

        @__settings__ = replacement
        @__config_dsl__ = nil

        result
      end
    end
  end
end
