# frozen_string_literal: true

module Dry
  module Configurable
    # A collection of defined settings on a given class.
    #
    # Aliases are held in a separate table and always resolve to the same
    # {Setting} object as their canonical name, so they never become a second
    # setting or a second stored value.
    #
    # @api private
    class Settings
      include Dry::Equalizer(:settings)

      include Enumerable

      # @api private
      attr_reader :settings

      # @api private
      def initialize(settings = EMPTY_ARRAY)
        @settings = {}
        @aliases = {}

        settings.each { |setting| add(setting) }
      end

      # @api private
      private def initialize_copy(source)
        @settings = source.settings.each_with_object({}) { |(name, setting), hsh|
          hsh[name] = setting.dup
        }
        @aliases = source.__send__(:aliases).dup
        @data_class = nil
      end

      # @api private
      def <<(setting)
        add(setting)
        self
      end

      # Registers a setting. Aliases declared on the setting are recorded in the
      # alias table; an alias may not shadow an existing canonical setting.
      #
      # @api private
      def add(setting)
        @data_class = nil

        # A declaration with `renamed_from:` takes over the inherited setting of
        # that name: the old setting is removed from this table only, so the
        # parent class keeps its own definition.
        setting.former_names.each do |old_name|
          previous = @settings[old_name]
          next if previous.nil? || previous.name == setting.name

          @settings.delete(old_name)
        end

        # Redefining a setting keeps any aliases already attached to it (for
        # example after a rename), rather than silently dropping the old name.
        if (previous = @settings[setting.name]) && previous.aliases.any?
          setting = setting.with_aliases(previous.aliases)
        end

        setting.aliases.each do |alias_name|
          next if alias_name.equal?(setting.name)

          if (existing = @settings[alias_name]) && existing.name != setting.name
            raise ArgumentError, "+#{alias_name}+ is already a setting name"
          end
        end

        # A new declaration takes over any inherited setting under the same
        # name (a redefined group or a redefined leaf).
        @settings[setting.name] = setting
        rebuild_aliases!
        self
      end

      # Removes a setting and any aliases that pointed at it.
      #
      # @api private
      def delete(name)
        name = name.to_sym
        removed = @settings.delete(name)
        rebuild_aliases! if removed
        removed
      end

      # Registers `alias_name` as another name for `canonical_name`.
      #
      # @api private
      def add_alias(alias_name, canonical_name)
        alias_name = alias_name.to_sym
        canonical_name = canonical_name.to_sym

        setting = self[canonical_name]

        if setting.nil?
          # Also accept a member of a nested group by its leaf name.
          container, setting = find_nested(canonical_name)
        end

        unless setting
          raise ArgumentError, "+#{canonical_name}+ is not a setting name"
        end

        canonical_name = setting.name

        if (existing = self[alias_name]) && !existing.name.equal?(canonical_name)
          raise ArgumentError, "+#{alias_name}+ is already a setting name"
        end

        if container
          container.children.add_alias(alias_name, canonical_name)
          @settings[container.name] = container.with_children(container.children)
        else
          @settings[canonical_name] = setting.with_aliases(alias_name)
        end

        @data_class = nil
        rebuild_aliases!
        self
      end

      # Renames a setting, keeping the previous canonical name as an alias. Only
      # this settings table changes; a subclass may rename without changing its
      # parent class.
      #
      # @api private
      def rename(old_name, new_name, *aliases)
        old_name = old_name.to_sym
        new_name = new_name.to_sym

        setting = self[old_name]

        unless setting
          raise ArgumentError, "+#{old_name}+ is not a setting name"
        end

        if new_name != setting.name && (existing = self[new_name])
          unless existing.equal?(setting)
            raise ArgumentError, "+#{new_name}+ is already a setting name"
          end
        end

        renamed = setting.renamed(new_name, old_name, *aliases)

        @data_class = nil

        # Replace in place so declaration order (and therefore export order)
        # follows the setting's original position.
        @settings = @settings.transform_keys { |name| name == setting.name ? new_name : name }
        @settings[new_name] = renamed

        rebuild_aliases!
        renamed
      end

      # @api private
      def rename_in(container_name, old_name, new_name, *aliases)
        container = self[container_name]

        unless container&.children.is_a?(Settings)
          raise ArgumentError, "+#{container_name}+ is not a nested settings group"
        end

        renamed = container.children.rename(old_name, new_name, *aliases)

        @settings[container.name] = container.with_children(container.children)
        @data_class = nil
        rebuild_aliases!
        renamed
      end

      # Resolves a name to its canonical setting name, following aliases.
      #
      # @api private
      def resolve_name(name)
        name = name.to_sym
        return name if @settings.key?(name)

        @aliases.fetch(name, name)
      end

      # Canonical name for a setting, or nil if the name is unknown.
      #
      # @api private
      def canonical_name(name)
        name = resolve_name(name)
        @settings.key?(name) ? name : nil
      end

      # @api private
      def aliases_for(name)
        setting = self[name]
        setting ? setting.aliases : EMPTY_ARRAY
      end

      # Returns a {Data} class with one member per defined setting, memoized for the lifetime of
      # the schema. Invalidated when new settings are added.
      #
      # @return [Class]
      #
      # @api private
      def data_class
        @data_class ||= Data.define(*keys)
      end

      # Returns the setting for the given name, if found.
      #
      # @return [Setting, nil] the setting, or nil if not found
      #
      # @api public
      def [](name)
        name = name.to_sym
        return @settings[name] if @settings.key?(name)

        @settings[@aliases[name]]
      end

      # Returns true if a setting for the given name is defined.
      #
      # @return [Boolean]
      #
      # @api public
      def key?(name)
        name = name.to_sym
        return true if @settings.key?(name)

        canonical = @aliases[name]
        canonical ? @settings.key?(canonical) : false
      end

      # Returns the list of defined setting names.
      #
      # Aliases are not included: only the canonical name is listed.
      #
      # @return [Array<Symbol>]
      #
      # @api public
      def keys
        @settings.keys
      end

      # @api public
      def each(&)
        @settings.each_value(&)
      end

      # Returns a deep copy, including nested child settings, so that a subclass
      # may redefine a group without mutating its parent's definitions.
      #
      # @api private
      def deep_dup
        dup
      end

      private

      def aliases
        @aliases
      end

      # Finds the group whose children contain the given setting.
      def find_nested(name)
        @settings.each_value do |candidate|
          next unless candidate.children.is_a?(Settings)

          setting = candidate.children[name]
          return [candidate, setting] if setting
        end

        nil
      end

      def rebuild_aliases!
        @aliases = {}

        @settings.each_value do |setting|
          setting.aliases.each do |alias_name|
            next if @settings.key?(alias_name)

            @aliases[alias_name] = setting.name
          end
        end
      end
    end
  end
end
