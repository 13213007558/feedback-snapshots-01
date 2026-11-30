# frozen_string_literal: true

module Dry
  module Configurable
    # A detached, in-flight configuration change.
    #
    # A candidate wraps a deep copy of the owner's current config. Changes are staged on this
    # isolated copy, so per-setting constructors and whole-config validation run without ever
    # exposing intermediate values. The candidate only becomes visible through an atomic
    # compare-and-swap against the version captured when it was created.
    #
    # @api public
    class Candidate
      # @return [Object] the class or instance that owns the published config
      #
      # @api private
      attr_reader :owner

      # @return [Config] the isolated working copy being staged
      #
      # @api public
      attr_reader :config

      # @return [Integer] the config version this candidate is based on
      #
      # @api public
      attr_reader :base_version

      # @api private
      def initialize(owner, config:, base_version:)
        @owner = owner
        @config = config
        @base_version = base_version
      end

      # Stage a hash of changes on the working copy.
      #
      # Per-setting constructors are applied here, and a failing constructor raises before the
      # candidate is published, leaving the live config untouched.
      #
      # @param values [Hash] nested hash of setting values to apply
      #
      # @return [Candidate] self
      #
      # @api public
      def stage(values)
        config.update(values)
        self
      end

      # Returns true when the owner's config has advanced past {#base_version}.
      #
      # @return [Boolean]
      #
      # @api public
      def stale?
        owner.__config_version__ != base_version
      end

      # Validate and atomically publish the working copy.
      #
      # Whole-config validation runs against the fully converted working copy first; only when it
      # passes is the owner's config reference replaced in a single step and the version advanced.
      #
      # @raise [StaleCandidateError] if another publish already advanced the config version
      # @raise [Error] if the given (or owner-defined) validator rejects the working copy
      #
      # @return [Integer] the new config version
      #
      # @api public
      def commit!(validator: nil)
        raise StaleCandidateError,
          "candidate is based on version #{base_version} but the config is now at " \
          "version #{owner.__config_version__}" if stale?

        owner.__config_validate__(config, override: validator)

        owner.__config_publish__(config)
      end
    end
  end
end
