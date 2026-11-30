# frozen_string_literal: true

module Dry
  module Configurable
    # Common API for both classes and instances
    #
    # @api public
    module Methods
      # @api public
      def configure(&block)
        raise FrozenConfigError, "Cannot modify frozen config" if config.frozen?

        yield(config) if block
        self
      end

      # Build a candidate holding an isolated copy of the current config.
      #
      # The optional `values` hash is staged (running each setting's constructor) and/or a block
      # can be given to mutate the candidate's working copy directly. Nothing becomes visible
      # until {Candidate#commit!} succeeds.
      #
      # @param values [Hash] a nested hash of changes to stage
      #
      # @yieldparam config [Config] the detached working config
      #
      # @return [Candidate]
      #
      # @api public
      def candidate(*values, **options, &block)
        raise FrozenConfigError, "Cannot modify frozen config" if config.frozen?

        changes = __config_coerce_changes__(values, options)

        Candidate.new(
          self,
          config: config.dup,
          base_version: __config_version__
        ).tap do |pending|
          pending.stage(changes) if changes.any?
          block&.call(pending.config)
        end
      end

      # Stage and atomically publish a batch of changes in one step.
      #
      # @param values [Hash] a nested hash of changes to apply together
      # @param validator [#call, nil] optional whole-config validator; takes precedence over the
      #   owner's configured {ClassMethods.config_validator}
      #
      # @raise [StaleCandidateError, Error] see {Candidate#commit!}
      #
      # @return [Integer] the new config version
      #
      # @api public
      def publish(*values, validator: nil, **options, &block)
        candidate(*values, **options, &block).commit!(validator: validator)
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

      # @api private
      def __config_version__
        @__config_version__ ||= 0
      end

      # @api private
      def __config_validate__(config, override: nil)
        validator = override || __config_class_validator__
        validator&.call(config)
      end

      # @api private
      def __config_publish__(new_config)
        @__config__ = new_config
        @__config_version__ = __config_version__.next
      end

      # Resolves a validator registered through {ClassMethods#config_validator}. Class-level
      # configs read their own instance variable; instance-level configs delegate to their class.
      #
      # @api private
      def __config_class_validator__
        is_a?(::Class) ? @__config_validator__ : self.class.__config_validator__
      end

      # Accepts either a single positional hash or a set of keyword arguments, normalizing them
      # into the changes hash used to stage a candidate.
      #
      # @api private
      def __config_coerce_changes__(values, options)
        if values.empty?
          options
        elsif options.empty?
          values.length == 1 ? values[0] : values
        else
          raise ArgumentError, "provide either a positional hash or keyword arguments, not both"
        end
      end
    end
  end
end
