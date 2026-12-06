# frozen_string_literal: true

require "dry/system/constants"

module Dry
  module System
    class Provider
      # A progress event emitted during a provider's lifecycle.
      #
      # Events are delivered to an optional observer registered via
      # {Dry::System::Container.observe_providers} (or assigned directly to
      # {Provider#observer}). Every event carries the stable provider name and the
      # component keys that are actually resolvable from the target container at the
      # moment the event is emitted.
      #
      # @example
      #   App.observe_providers do |event|
      #     event.provider   # => :client
      #     event.status     # => :starting
      #     event.components # => ["client.config"]
      #   end
      #
      # @see Dry::System::Container.observe_providers
      #
      # @api public
      class Event
        # Lifecycle statuses that may be reported.
        #
        # - `:preparing` / `:prepared` - the `prepare` step is running / completed
        # - `:starting` / `:started` - the `start` step is running / completed
        # - `:stopping` / `:stopped` - the `stop` step is running / completed
        # - `:failed` - a lifecycle step raised, and its partial registrations were rolled back
        #
        # @api public
        STATUSES = %i[preparing prepared starting started stopping stopped failed].freeze

        # Returns the provider's stable name.
        #
        # @return [Symbol]
        #
        # @api public
        attr_reader :provider

        # Returns the lifecycle step the event relates to.
        #
        # @return [Symbol] `:prepare`, `:start` or `:stop`
        #
        # @api public
        attr_reader :step

        # Returns the reported lifecycle status.
        #
        # @return [Symbol]
        #
        # @see STATUSES
        #
        # @api public
        attr_reader :status

        # Returns the component keys that can be resolved from the target container
        # at the moment of this event.
        #
        # Partial registrations from a failed step are not included; they are rolled
        # back before the `:failed` event is emitted.
        #
        # @return [Array<String>]
        #
        # @api public
        attr_reader :components

        # Returns the exception that caused a `:failed` event, if any.
        #
        # @return [Exception, nil]
        #
        # @api public
        attr_reader :error

        # @api private
        def initialize(provider:, step:, status:, components: [], error: nil)
          @provider = provider
          @step = step
          @status = status
          @components = components.freeze
          @error = error
          freeze
        end

        # Returns true if the event reports a failed lifecycle step.
        #
        # @return [Boolean]
        #
        # @api public
        def failed?
          status.equal?(:failed)
        end

        # Returns a hash representation of the event.
        #
        # @return [Hash]
        #
        # @api public
        def to_h
          {provider: provider, step: step, status: status, components: components, error: error}
        end

        # @api public
        def ==(other)
          other.is_a?(Event) && to_h == other.to_h
        end
        alias_method :eql?, :==

        # @api public
        def hash
          to_h.hash
        end

        # @api public
        def inspect
          "#<#{self.class.name} provider=#{provider.inspect} step=#{step.inspect} " \
            "status=#{status.inspect} components=#{components.inspect}" \
            "#{" error=#{error.class}" if error}>"
        end
      end
    end
  end
end
