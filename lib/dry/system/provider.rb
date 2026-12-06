# frozen_string_literal: true

require "dry/system/constants"

module Dry
  module System
    # Providers can prepare and register one or more objects and typically work with third
    # party code. A typical provider might be for a database library, or an API client.
    #
    # The particular behavior for any provider is defined in a {Provider::Source}, which
    # is a subclass created when you run {Container.register_provider} or
    # {Dry::System.register_provider_source}. The Source provides this behavior through
    # methods for each of the steps in the provider lifecycle: `prepare`, `start`, and
    # `run`. These methods typically create and configure various objects, then register
    # them with the {#provider_container}.
    #
    # The Provider manages this lifecycle by implementing common behavior around the
    # lifecycle steps, such as running step callbacks, and only running steps when
    # appropriate for the current status of the lifecycle.
    #
    # Providers can be registered via {Container.register_provider}.
    #
    # @example Simple provider
    #   class App < Dry::System::Container
    #     register_provider(:logger) do
    #       prepare do
    #         require "logger"
    #       end
    #
    #       start do
    #         register(:logger, Logger.new($stdout))
    #       end
    #     end
    #   end
    #
    #   App[:logger] # returns configured logger
    #
    # @example Using an external Provider Source
    #   class App < Dry::System::Container
    #     register_provider(:logger, from: :some_external_provider_source) do
    #       configure do |config|
    #         config.log_level = :debug
    #       end
    #
    #       after :start do
    #         register(:my_extra_logger, resolve(:logger))
    #       end
    #     end
    #   end
    #
    #   App[:my_extra_logger] # returns the extra logger registered in the callback
    #
    # @api public
    class Provider
      # Returns the provider's unique name.
      #
      # @return [Symbol]
      #
      # @api public
      attr_reader :name

      # Returns the default namespace for the provider's container keys.
      #
      # @return [Symbol,String]
      #
      # @api public
      attr_reader :namespace

      # Returns an array of lifecycle steps that have been run.
      #
      # @return [Array<Symbol>]
      #
      # @example
      #   provider.statuses # => [:prepare, :start]
      #
      # @api public
      attr_reader :statuses

      # Returns the name of the currently running step, if any.
      #
      # @return [Symbol, nil]
      #
      # @api private
      attr_reader :step_running
      private :step_running

      # Returns the container for the provider.
      #
      # This is where the provider's source will register its components, which are then
      # later marged into the target container after the `prepare` and `start` lifecycle
      # steps.
      #
      # @return [Dry::Core::Container]
      #
      # @api public
      attr_reader :provider_container
      alias_method :container, :provider_container

      # Returns the target container for the provider.
      #
      # This is the container with which the provider is registered (via
      # {Dry::System::Container.register_provider}).
      #
      # Registered components from the provider's container will be merged into this
      # container after the `prepare` and `start` lifecycle steps.
      #
      # @return [Dry::System::Container]
      #
      # @api public
      attr_reader :target_container
      alias_method :target, :target_container

      # Returns the provider's source
      #
      # The source provides the specific behavior for the provider via methods
      # implementing the lifecycle steps.
      #
      # The provider's source is defined when registering a provider with the container,
      # or an external provider source.
      #
      # @see Dry::System::Container.register_provider
      # @see Dry::System.register_provider_source
      #
      # @return [Dry::System::Provider::Source]
      #
      # @api private
      attr_reader :source

      # Statuses announced when a lifecycle step begins.
      #
      # @api private
      BEGIN_STATUSES = {
        prepare: :preparing,
        start: :starting,
        stop: :stopping
      }.freeze

      # Statuses announced when a lifecycle step completes successfully.
      #
      # @api private
      END_STATUSES = {
        prepare: :prepared,
        start: :started,
        stop: :stopped
      }.freeze

      # Returns the observer receiving progress events for this provider, if any.
      #
      # The observer is called with a {Dry::System::Provider::Event} for each lifecycle
      # transition. It may be any object responding to `#call` (or `#update`).
      #
      # @see Dry::System::Container#observe_providers
      # @see Dry::System::Provider::Event
      #
      # @return [#call, #update, nil]
      #
      # @api public
      attr_reader :observer

      # Assigns the observer receiving progress events for this provider.
      #
      # @param observer [#call, #update, nil]
      #
      # @raise [ArgumentError] if the observer does not respond to `#call` or `#update`
      #
      # @return [#call, #update, nil]
      #
      # @api public
      def observer=(observer)
        ObserverScope.validate!(observer)
        @observer = observer
      end

      # Returns the registrar used to resolve a per-call observer scope, if any.
      #
      # @api private
      attr_reader :observer_scope
      private :observer_scope

      # @api private
      # rubocop:disable Style/KeywordParametersOrder
      def initialize(name:, namespace: nil, target_container:, source_class:, source_options: {}, observer_scope: nil, &)
        @name = name
        @namespace = namespace
        @target_container = target_container
        @observer = nil
        @observer_scope = observer_scope

        @provider_container = build_provider_container
        @statuses = []
        @step_running = nil
        @applied_keys = []

        @source = source_class.new(
          **source_options,
          provider_container: provider_container,
          target_container: target_container,
          &
        )
      end
      # rubocop:enable Style/KeywordParametersOrder

      # Runs the `prepare` lifecycle step.
      #
      # Also runs any callbacks for the step, and then merges any registered components
      # from the provider container into the target container.
      #
      # @return [self]
      #
      # @api public
      def prepare
        run_step(:prepare)
      end

      # Runs the `start` lifecycle step.
      #
      # Also runs any callbacks for the step, and then merges any registered components
      # from the provider container into the target container.
      #
      # @return [self]
      #
      # @api public
      def start
        run_step(:prepare)
        run_step(:start)
      end

      # Runs the `stop` lifecycle step.
      #
      # Also runs any callbacks for the step.
      #
      # @return [self]
      #
      # @api public
      def stop
        return self unless started?

        run_step(:stop)
      end

      # Returns true if the provider's `prepare` lifecycle step has run
      #
      # @api public
      def prepared?
        statuses.include?(:prepare)
      end

      # Returns true if the provider's `start` lifecycle step has run
      #
      # @api public
      def started?
        statuses.include?(:start)
      end

      # Returns true if the provider's `stop` lifecycle step has run
      #
      # @api public
      def stopped?
        statuses.include?(:stop)
      end

      private

      # @api private
      def build_provider_container
        container = Core::Container.new

        case namespace
        when String, Symbol
          container.namespace(namespace) { |c| return c }
        when true
          container.namespace(name) { |c| return c }
        when nil
          container
        else
          raise ArgumentError,
            "+namespace:+ must be true, string or symbol: #{namespace.inspect} given."
        end
      end

      # @api private
      def run_step(step_name)
        return self if step_running? || statuses.include?(step_name)

        @step_running = step_name

        provider_keys = provider_container.keys
        applied_keys = @applied_keys.dup

        notify(step_name, BEGIN_STATUSES.fetch(step_name))

        begin
          source.run_callback(:before, step_name)
          source.public_send(step_name)
          source.run_callback(:after, step_name)

          apply

          statuses << step_name

          notify(step_name, END_STATUSES.fetch(step_name))
        rescue Exception => exception # rubocop:disable Lint/RescueException
          rollback(provider_keys, applied_keys)
          notify(step_name, :failed, error: exception)
          raise
        ensure
          @step_running = nil
        end

        self
      end

      # Returns true if a step is currenly running.
      #
      # This is important for short-circuiting the invocation of {#run_step} and avoiding
      # infinite loops if a provider step happens to result in resolution of a component
      # with the same root key as the provider's own name (which ordinarily results in
      # that provider being started).
      #
      # @return [Boolean]
      #
      # @see {#run_step}
      #
      # @api private
      def step_running?
        !!step_running
      end

      # Registers any components from the provider's container in the main container.
      #
      # Called after each lifecycle step runs.
      #
      # @return [self]
      #
      # @api private
      def apply
        provider_container.each_key do |key|
          next if target_container.registered?(key)

          # Access the provider's container items directly so that we can preserve all
          # their options when we merge them with the target container (e.g. if a
          # component in the provider container was registered with a block, we want block
          # registration behavior to be exhibited when later resolving that component from
          # the target container). TODO: Make this part of dry-system's public API.
          item = provider_container._container[key]

          if item.callable?
            target_container.register(key, **item.options, &item.item)
          else
            target_container.register(key, item.item, **item.options)
          end

          applied_keys << key.to_s
        end

        self
      end

      # Returns the component keys registered by this provider that can actually be
      # resolved from the target container right now.
      #
      # Uses the raw container store so that checking reported components never triggers
      # component loading as a side effect.
      #
      # @return [Array<String>]
      #
      # @api private
      def resolvable_keys
        @applied_keys.select { |key| target_container._container.key?(key) }.sort
      end

      # @api private
      def applied_keys
        @applied_keys
      end

      # Removes registrations made while a failed lifecycle step was running, so that
      # a subsequent attempt can run the step afresh.
      #
      # Components applied by earlier, successful steps are preserved: they remain
      # resolvable from the target container and are reported as such in the failure
      # event.
      #
      # @api private
      def rollback(provider_keys, applied_keys_before)
        (provider_container.keys - provider_keys).each do |key|
          provider_container._container.delete(key)
        end

        (applied_keys - applied_keys_before).each do |key|
          target_container._container.delete(key)
        end

        applied_keys.replace(applied_keys_before)

        self
      end

      # Sends a progress event to each observer in effect.
      #
      # A per-call observer for this provider's registrar is notified in addition to the
      # provider's own observer, so an observer registered via
      # {Dry::System::Container.observe_providers} never misses events for a lifecycle
      # call that passes its own observer.
      #
      # Observer errors are contained so that they cannot affect the provider lifecycle
      # or mask an original step failure.
      #
      # @api private
      def notify(step_name, status, error: nil)
        observers = []
        scoped = ObserverScope.current(observer_scope)
        observers << scoped if scoped
        observers << self.observer if self.observer && !observers.include?(self.observer)
        return self if observers.empty?

        event = Event.new(
          provider: name,
          step: step_name,
          status: status,
          components: resolvable_keys,
          error: error
        )

        observers.each { |observer| deliver(observer, event) }

        self
      end

      # @api private
      def deliver(observer, event)
        if observer.respond_to?(:call)
          observer.call(event)
        elsif observer.respond_to?(:update)
          observer.update(event)
        else
          raise ArgumentError,
            "Provider observer must respond to #call or #update: #{observer.inspect}"
        end
      rescue StandardError
        nil
      end
    end
  end
end
