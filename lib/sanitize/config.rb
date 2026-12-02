# frozen_string_literal: true

class Sanitize
  module Config
    # Deeply freezes and returns the given configuration Hash.
    def self.freeze_config(config)
      if Hash === config
        config.each_value { |c| freeze_config(c) }
      elsif Array === config || Set === config
        config.each { |c| freeze_config(c) }
      end

      config.freeze
    end

    # Returns a new Hash containing the result of deeply merging *other_config*
    # into *config*. Does not modify *config* or *other_config*.
    #
    # This is the safest way to use a built-in Sanitize config as the basis for
    # your own custom config.
    def self.merge(config, other_config = {})
      raise ArgumentError, "config must be a Hash" unless Hash === config
      raise ArgumentError, "other_config must be a Hash" unless Hash === other_config

      merged = {}
      keys = Set.new(config.keys + other_config.keys)

      keys.each do |key|
        oldval = config[key]

        if other_config.has_key?(key)
          newval = other_config[key]

          merged[key] = if Hash === oldval && Hash === newval
            oldval.empty? ? newval.dup : merge(oldval, newval)
          elsif Array === newval && key != :transformers
            Set.new(newval)
          else
            can_dupe?(newval) ? newval.dup : newval
          end
        else
          merged[key] = can_dupe?(oldval) ? oldval.dup : oldval
        end
      end

      merged
    end

    # Returns a new Hash containing the settings to use for the given named
    # publish _purpose_.
    #
    # The returned Hash is built by deeply merging the purpose's config (if
    # any) on top of _config_, so each purpose gets an isolated copy of every
    # setting rather than sharing mutable state with the base config or with
    # another purpose. When _purpose_ is `nil`, a copy of _config_ itself is
    # returned.
    #
    # Raises `Sanitize::Config::Error` if no such purpose is defined.
    def self.for_purpose(config, purpose = nil)
      return merge(config, {}) if purpose.nil?

      purposes = config[:purposes] || {}

      unless purposes.is_a?(Hash) && purposes.key?(purpose)
        raise Error, "Unknown Sanitize purpose: #{purpose.inspect}"
      end

      merge(config, purposes[purpose] || {}).tap do |merged|
        # The purpose map belongs to the base config, not to the resolved
        # config of an individual purpose.
        merged.delete(:purposes)
      end
    end

    # Returns `true` if _config_ defines a publish purpose with the given name.
    def self.purpose?(config, purpose)
      (config[:purposes] || {}).key?(purpose)
    end

    # Returns `true` if `dup` may be safely called on _value_, `false`
    # otherwise.
    def self.can_dupe?(value)
      !(value == true || value == false || value.nil? || Method === value || Numeric === value || Symbol === value)
    end
    private_class_method :can_dupe?

    # Raised when a config-related operation cannot be completed.
    class Error < StandardError; end
  end
end
