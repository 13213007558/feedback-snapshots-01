# frozen_string_literal: true

require "time"

module Dry
  module System
    # Disclosure-aware startup notifications for the provider lifecycle.
    #
    # The support/shared group subscribes with the `:public` audience and receives only
    # the provider registration name, the lifecycle stage and the settings fields that
    # have been explicitly exposed as public. Failures are disclosed as a stable,
    # coarse reason category, never as raw exception messages or backtraces.
    #
    # Internal diagnostics subscribe with the `:internal` audience and receive a
    # complete, independent record: every settings field (including private ones) and
    # the original exception class, message and backtrace.
    #
    # Every subscription gets its own projected, snapshotted record. Subscribers never
    # share a mutable event object, and notifications are projected per subscription at
    # delivery time, so reversing registration order cannot change what either audience
    # is allowed to see. The same disclosure decision is applied on the success and
    # failure paths.
    #
    # The bus is dependency-free (it does not require `dry-monitor`) and is wired into
    # {Dry::System::Provider}'s lifecycle via
    # {Dry::System::Container#startup_notifications}.
    #
    # @example Two in-memory subscribers with reversed registration order
    #   app = Class.new(Dry::System::Container)
    #   support = MemorySubscriber.new(audience: :public,
    #                                 public_settings: %i[service_name region])
    #   internal = MemorySubscriber.new(audience: :internal)
    #
    #   app.startup_notifications.subscribe(support, audience: :public,
    #                                      name: :support,
    #                                      public_settings: %i[service_name region])
    #   app.startup_notifications.subscribe(internal, audience: :internal,
    #                                      name: :internal)
    #
    #   app.register_provider(:billing, notification_settings: settings) do
    #     start { register(:client, client) }
    #   end
    #   app.start(:billing)
    #
    # @api public
    module StartupNotifications
      # Audience that sees only the registration name, stage, public settings and a
      # coarse failure category.
      PUBLIC_AUDIENCE = :public

      # Audience that sees the complete settings snapshot and full failure details.
      INTERNAL_AUDIENCE = :internal

      # Classifies an exception into a stable, disclosure-safe failure category.
      #
      # Providers may declare their own category by responding to
      # `#notification_failure_category`. Known dry-system errors and common Ruby
      # errors are mapped to coarse categories; everything else defaults to
      # `:provider_step_failed`.
      #
      # @param error [Exception, nil] the raised exception
      #
      # @return [Symbol, nil] the failure category, or `nil` when there is no error
      #
      # @api public
      def self.category_for(error)
        return nil if error.nil?

        if error.respond_to?(:notification_failure_category)
          category = error.notification_failure_category
          return category.to_sym if category
        end

        case error
        when ArgumentError then :invalid_arguments
        when KeyError then :missing_component
        when TypeError then :invalid_type
        when LoadError then :dependency_unavailable
        else
          class_name = error.class.name.to_s

          return :configuration_error if class_name.end_with?("InvalidSettingsError")
          return :provider_not_found if class_name.end_with?("ProviderNotFoundError")
          return :provider_already_registered if class_name.end_with?("ProviderAlreadyRegisteredError")

          :provider_step_failed
        end
      rescue StandardError
        :provider_step_failed
      end

      # Returns a deep copy of a settings snapshot so emitted events and delivered
      # records never share mutable nested values with the provider's live settings.
      #
      # @param value [Object]
      #
      # @return [Object]
      #
      # @api private
      def self.deep_copy(value)
        case value
        when Hash
          value.each_with_object({}) { |(key, item), copy| copy[key] = deep_copy(item) }
        when Array
          value.map { |item| deep_copy(item) }
        else
          value
        end
      end

      # A complete, immutable-at-construction snapshot of one lifecycle transition.
      #
      # This full record is built by {Dry::System::Provider} and is never handed
      # directly to a subscriber; {Subscription} projects it through the audience's
      # disclosure policy into an independent delivery record.
      #
      # @api public
      class Event
        # @return [Symbol] the provider's registered name
        attr_reader :name

        # @return [Symbol] the lifecycle stage transition (`:preparing`, `:prepared`,
        #   `:starting`, `:started`, `:stopping`, `:stopped`, `:failed`)
        attr_reader :stage

        # @return [Symbol, nil] the lifecycle step (`:prepare`, `:start`, `:stop`)
        attr_reader :step

        # @return [Hash] the complete settings snapshot captured at emission time
        attr_reader :settings

        # @return [Symbol, nil] the stable failure reason category
        attr_reader :failure_category

        # @return [Exception, nil] the original exception for a failed transition
        attr_reader :error

        # @return [Time] when the event was created
        attr_reader :occurred_at

        # @param name [Symbol, String] provider registration name
        # @param stage [Symbol, String] lifecycle stage
        # @param settings [Hash, nil] full settings snapshot
        # @param step [Symbol, String, nil] lifecycle step
        # @param error [Exception, nil] raised error, if the transition failed
        # @param occurred_at [Time] emission timestamp
        def initialize(name:, stage:, settings: nil, step: nil, error: nil,
                       occurred_at: Time.now.utc)
          @name = name.to_sym
          @stage = stage.to_sym
          @step = step&.to_sym
          @settings = StartupNotifications.deep_copy(settings || {})
          @error = error
          @failure_category = StartupNotifications.category_for(error)
          @occurred_at = occurred_at
        end

        # @return [Boolean] whether this transition failed
        def failed?
          !@error.nil?
        end

        # Returns the full, JSON-friendly representation, including failure details.
        #
        # @return [Hash]
        def to_h
          {
            name: @name,
            stage: @stage,
            step: @step,
            settings: StartupNotifications.deep_copy(@settings),
            failure_category: @failure_category,
            error_class: @error&.class&.name,
            message: @error&.message,
            backtrace: @error&.backtrace&.dup,
            occurred_at: @occurred_at.iso8601
          }
        end
      end

      # The record delivered to a `:public` (support/shared) subscription.
      #
      # It exposes exactly the registration name, the stage, the whitelisted public
      # settings fields and a coarse failure category. Private settings values, the
      # raw exception message, exception class and backtrace are not reachable from
      # this object.
      #
      # @api public
      class PublicNotification
        # @return [Symbol] provider registration name
        attr_reader :name
        alias_method :provider, :name

        # @return [Symbol] lifecycle stage
        attr_reader :stage
        alias_method :status, :stage

        # @return [Hash] only the settings fields listed as public for the subscription
        attr_reader :settings

        # @return [Symbol, nil] coarse failure reason category
        attr_reader :failure_category

        # @param event [Event] the full lifecycle event
        # @param public_keys [Array<String, Symbol>] settings keys visible publicly
        def initialize(event, public_keys)
          @name = event.name
          @stage = event.stage
          @settings = slice_public_settings(event.settings, public_keys)
          @failure_category = event.failure_category
        end

        # @return [Boolean] whether the reported transition failed
        def failed?
          !@failure_category.nil?
        end

        # Returns the disclosed fields as a plain hash.
        #
        # @return [Hash]
        def to_h
          {
            name: @name,
            stage: @stage,
            settings: StartupNotifications.deep_copy(@settings),
            failure_category: @failure_category
          }
        end

        # @param key [Symbol, String]
        #
        # @return [Object]
        def [](key)
          to_h[key.to_sym]
        end

        # @return [Array<Symbol>]
        def keys
          to_h.keys
        end

        # @return [String]
        def inspect
          "#<#{self.class.name} name=#{@name.inspect} stage=#{@stage.inspect} " \
            "settings=#{@settings.inspect} failure_category=#{@failure_category.inspect}>"
        end

        # @param other [Object]
        #
        # @return [Boolean]
        def ==(other)
          other.is_a?(PublicNotification) && to_h == other.to_h
        end
        alias_method :eql?, :==

        private

        def slice_public_settings(settings, public_keys)
          allowed_keys = Array(public_keys).map { |key| key.to_s }

          settings.each_with_object({}) do |(key, value), sliced|
            next unless allowed_keys.include?(key.to_s)

            sliced[key] = StartupNotifications.deep_copy(value)
          end
        end
      end

      # The record delivered to an `:internal` diagnostics subscription.
      #
      # It carries the complete settings snapshot and the original exception details
      # required for troubleshooting. Each delivery owns its copies, so records from
      # different subscriptions or events never share mutable nested state.
      #
      # @api public
      class InternalNotification
        # @return [Symbol] provider registration name
        attr_reader :name
        alias_method :provider, :name

        # @return [Symbol] lifecycle stage
        attr_reader :stage
        alias_method :status, :stage

        # @return [Symbol, nil] lifecycle step
        attr_reader :step

        # @return [Hash] complete settings snapshot
        attr_reader :settings

        # @return [Symbol, nil] failure reason category
        attr_reader :failure_category

        # @return [Exception, nil] original exception
        attr_reader :error

        # @return [String, nil] exception class name
        attr_reader :error_class

        # @return [String, nil] exception message
        attr_reader :message

        # @return [Array<String>, nil] exception backtrace
        attr_reader :backtrace

        # @return [Time] emission timestamp
        attr_reader :occurred_at

        # @param event [Event] the full lifecycle event
        def initialize(event)
          @name = event.name
          @stage = event.stage
          @step = event.step
          @settings = StartupNotifications.deep_copy(event.settings)
          @failure_category = event.failure_category
          @error = event.error
          @error_class = event.error&.class&.name
          @message = event.error&.message
          @backtrace = event.error&.backtrace&.dup
          @occurred_at = event.occurred_at
        end

        # @return [Boolean] whether the reported transition failed
        def failed?
          !@error.nil?
        end

        # Returns the complete record as a JSON-friendly hash.
        #
        # @return [Hash]
        def to_h
          {
            name: @name,
            stage: @stage,
            step: @step,
            settings: StartupNotifications.deep_copy(@settings),
            failure_category: @failure_category,
            error_class: @error_class,
            message: @message,
            backtrace: @backtrace,
            occurred_at: @occurred_at.iso8601
          }
        end

        # @param key [Symbol, String]
        #
        # @return [Object]
        def [](key)
          to_h[key.to_sym]
        end

        # @return [Array<Symbol>]
        def keys
          to_h.keys
        end

        # @return [String]
        def inspect
          "#<#{self.class.name} name=#{@name.inspect} stage=#{@stage.inspect} " \
            "settings_keys=#{@settings.keys.inspect} " \
            "failure_category=#{@failure_category.inspect} error_class=#{@error_class.inspect}>"
        end

        # @param other [Object]
        #
        # @return [Boolean]
        def ==(other)
          other.is_a?(InternalNotification) && to_h == other.to_h
        end
        alias_method :eql?, :==
      end

      # A registered interest in startup notifications with a fixed disclosure policy.
      #
      # @api public
      class Subscription
        # @return [Symbol] stable subscription label
        attr_reader :name

        # @return [Symbol] `:public` or `:internal`
        attr_reader :audience

        # @return [Array<String>] setting keys exposed to a public subscription
        attr_reader :public_settings

        # @return [Object, Proc] the sink receiving projected notifications
        attr_reader :sink

        # @return [StandardError, nil] last error raised by the sink, if delivery failed
        attr_reader :last_error

        # @param sink [#call, #update, Proc, nil] in-memory subscriber
        # @param audience [Symbol] disclosure audience
        # @param name [Symbol, String, nil] subscription label
        # @param public_settings [Array<Symbol, String>, nil] public setting keys
        # @param block [Proc] block sink
        def initialize(sink = nil, audience: INTERNAL_AUDIENCE, name: nil,
                       public_settings: nil, &block)
          @audience = audience.to_sym

          unless [PUBLIC_AUDIENCE, INTERNAL_AUDIENCE].include?(@audience)
            raise ArgumentError,
                  "Unknown startup notification audience #{audience.inspect}; " \
                  "expected :public or :internal"
          end

          @name = (name || @audience).to_sym
          @public_settings = Array(public_settings).map(&:to_s).freeze
          @sink = block || sink
          @last_error = nil

          validate_sink!
        end

        # Projects the full event for this subscription's audience and delivers the
        # independent record to its sink.
        #
        # Sink errors are contained so one misbehaving subscriber cannot interrupt
        # delivery to the others or the provider lifecycle.
        #
        # @param event [Event]
        #
        # @return [PublicNotification, InternalNotification, nil]
        #
        # @api private
        def deliver(event)
          notification = project(event)
          invoke_sink(notification)
          notification
        rescue StandardError => error
          @last_error = error
          nil
        end

        # @param event [Event]
        #
        # @return [PublicNotification, InternalNotification]
        #
        # @api private
        def project(event)
          case @audience
          when PUBLIC_AUDIENCE
            PublicNotification.new(event, @public_settings)
          else
            InternalNotification.new(event)
          end
        end

        private

        def validate_sink!
          return if @sink.respond_to?(:call) || @sink.respond_to?(:update)

          raise ArgumentError,
                "Startup notification subscription requires a block or a sink " \
                "responding to #call or #update"
        end

        def invoke_sink(notification)
          if @sink.respond_to?(:call)
            @sink.call(notification)
          else
            @sink.update(notification)
          end
        end
      end

      # In-memory registry of startup notification subscriptions.
      #
      # The hub is attached to a {Dry::System::Container} and published by
      # {Dry::System::Provider} at each lifecycle transition. Subscriptions are notified
      # in registration order, but each receives an independent, audience-projected
      # record, so registration order never changes what a given audience may see and
      # subscribers cannot mutate each other's output.
      #
      # @api public
      class Hub
        # @return [Array<Subscription>] subscriptions in registration order
        attr_reader :subscriptions

        def initialize
          @subscriptions = []
        end

        # Registers a subscription.
        #
        # @param sink [#call, #update, Proc, nil] in-memory subscriber object or block
        # @param audience [Symbol] `:public` for the support/shared group or
        #   `:internal` for full diagnostics
        # @param name [Symbol, String, nil] stable subscription label
        # @param public_settings [Array<Symbol, String>, nil] setting keys exposed to a
        #   public subscription
        # @param block [Proc] optional block sink
        #
        # @return [Subscription]
        #
        # @api public
        def subscribe(sink = nil, audience: INTERNAL_AUDIENCE, name: nil,
                      public_settings: nil, &block)
          subscription = Subscription.new(
            sink,
            audience: audience,
            name: name,
            public_settings: public_settings,
            &block
          )

          @subscriptions << subscription
          subscription
        end

        # Publishes a full lifecycle event to every subscription in registration order.
        #
        # @param event [Event]
        #
        # @return [self]
        #
        # @api private
        def publish(event)
          @subscriptions.each { |subscription| subscription.deliver(event) }
          self
        end

        # @return [Integer] number of registered subscriptions
        def size
          @subscriptions.size
        end

        # Removes all subscriptions. Primarily useful in tests.
        #
        # @return [self]
        #
        # @api public
        def clear!
          @subscriptions.clear
          self
        end
      end
    end
  end
end
