# frozen_string_literal: true

module Dry
  module Configurable
    # Common API for both classes and instances
    #
    # @api public
    module Methods
      # Sentinel used to distinguish an omitted keyword from an explicit `nil`.
      #
      # @api private
      UNSET = Object.new.freeze
      private_constant :UNSET

      # @api public
      def configure(&block)
        raise FrozenConfigError, "Cannot modify frozen config" if config.frozen?

        yield(config) if block
        self
      end

      # Finalize and freeze configuration
      #
      # @return [Dry::Configurable::Config]
      #
      # @api public
      def finalize!(freeze_values: false)
        config.finalize!(freeze_values: freeze_values)
        self
      end

      # Returns an independent, redacted view of the config for external tools.
      #
      # Uses the keys approved with `.snapshot_keys`, unless explicit keys are
      # given. See {Config#snapshot} for details.
      #
      # @return [Dry::Configurable::Snapshot]
      #
      # @api public
      def snapshot(approved_keys: UNSET, expose_keys: UNSET)
        if !approved_keys.equal?(UNSET) && !expose_keys.equal?(UNSET)
          raise ArgumentError, "pass either approved_keys: or expose_keys:, not both"
        end

        if approved_keys.equal?(UNSET)
          approved_keys = expose_keys.equal?(UNSET) ? __snapshot_keys__ : expose_keys
        end

        config.snapshot(approved_keys: approved_keys)
      end
      alias_method :to_snapshot_view, :snapshot
    end
  end
end
