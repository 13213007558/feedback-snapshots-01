# frozen_string_literal: true

require "securerandom"

module OAuth2
  # Restricted out-of-band channel for token-exchange failures.
  #
  # A token exchange can fail before the request is sent, with a standard
  # rejection from the token endpoint, or while parsing an otherwise delivered
  # response. The application still needs the original exception to decide
  # whether to retry; this module only forwards a small, stable, non-sensitive
  # descriptor to an external support collector.
  #
  # The contract is deliberately narrow. An {Event} carries exactly:
  #
  # - a per-exchange +correlation_id+ to join a report back to the caller,
  # - the +policy+ label the collector should apply,
  # - the +failure_stage+ at which the exchange terminated,
  # - a stable +failure_category+ for grouping/alerting.
  #
  # Response bodies, full URLs, client credentials, and tokens are never part of
  # an {Event} and are therefore never handed to a subscriber. An {Exchange}
  # delivers at most one terminal event, and any exception raised by a
  # subscriber is swallowed so reporting can never alter or replace the
  # exception the calling application receives.
  module FailureReporter
    # Points in a token exchange at which it can terminate.
    STAGES = %i[request token_response response_parsing].freeze

    # Stable, transport-independent failure categories.
    CATEGORIES = %i[local_failure endpoint_rejected unparseable_response unexpected_failure].freeze

    # The policy label applied when registration does not supply one.
    DEFAULT_POLICY = "default".freeze

    # The single, immutable descriptor delivered to a subscriber.
    #
    # Instances expose only the four permitted attributes and no other state, so
    # nothing sensitive can reach an external collector through this object.
    class Event
      # @return [String] opaque per-exchange correlation identifier
      attr_reader :correlation_id
      # @return [String] collector policy label supplied at registration
      attr_reader :policy
      # @return [Symbol] one of {FailureReporter::STAGES}
      attr_reader :failure_stage
      # @return [Symbol] one of {FailureReporter::CATEGORIES}
      attr_reader :failure_category

      # @param correlation_id [String] opaque per-exchange correlation identifier
      # @param policy [String] collector policy label
      # @param failure_stage [Symbol] one of {FailureReporter::STAGES}
      # @param failure_category [Symbol] one of {FailureReporter::CATEGORIES}
      def initialize(correlation_id:, policy:, failure_stage:, failure_category:)
        @correlation_id = correlation_id.to_s
        @policy = policy.to_s
        @failure_stage = failure_stage.to_sym
        @failure_category = failure_category.to_sym
        freeze
      end

      # @return [Hash] a stable representation containing only the four fields
      def to_h
        {
          correlation_id: correlation_id,
          policy: policy,
          failure_stage: failure_stage,
          failure_category: failure_category,
        }
      end
    end

    # A single token exchange's reporting handle.
    #
    # Created once per {OAuth2::Client#get_token} call. The first terminal
    # failure is delivered to every subscriber; every later attempt is ignored,
    # guaranteeing at most one terminal event per exchange.
    class Exchange
      # @return [String] the opaque correlation identifier shared with the caller
      attr_reader :correlation_id

      # @param provider_code [String] provider code the client was configured with
      # @param policy [String] collector policy label to stamp on the event
      # @param subscribers [Array<#call>] objects that receive each {Event}
      def initialize(provider_code:, policy:, subscribers:)
        @correlation_id = SecureRandom.uuid
        @provider_code = provider_code.to_s
        @policy = policy.to_s
        @subscribers = Array(subscribers).dup.freeze
        @delivered = false
        @mutex = Mutex.new
      end

      # Deliver the terminal event for this exchange.
      #
      # Only the four permitted descriptors are passed; the original exception
      # is never forwarded. Subscriber failures are contained and never bubble
      # up to the calling application.
      #
      # @param failure_stage [Symbol] one of {FailureReporter::STAGES}
      # @param failure_category [Symbol] one of {FailureReporter::CATEGORIES}
      #
      # @return [Boolean] true when this call delivered the event, false when a
      #   terminal event had already been delivered for the exchange
      def report(failure_stage, failure_category)
        event = nil
        @mutex.synchronize do
          return false if @delivered

          @delivered = true
          event = Event.new(
            correlation_id: correlation_id,
            policy: @policy,
            failure_stage: failure_stage,
            failure_category: failure_category
          )
        end

        dispatch(event)
        true
      end

      # @return [Boolean] whether a terminal event has already been delivered
      def delivered?
        @mutex.synchronize { @delivered }
      end

      private

      # Isolate each subscriber so one failing integration cannot prevent the
      # others from running, and cannot change what the application receives.
      def dispatch(event)
        @subscribers.each do |subscriber|
          begin
            subscriber.call(event)
          rescue StandardError
            # Reporting is best-effort and must never mask the real failure.
          end
        end
      end
    end

    # Internal pairing of a policy with the subscribers registered for a provider.
    #
    # @api private
    Provider = Struct.new(:code, :policy, :subscribers) do
      def initialize(code:, policy:, subscribers:)
        super(code.to_s, policy.to_s, Array(subscribers).dup.freeze)
      end

      # @return [Exchange] a fresh exchange handle for one token exchange
      def start_exchange
        Exchange.new(provider_code: code, policy: policy, subscribers: subscribers)
      end
    end

    class << self
      # Registry mutex; the registry itself is process-local and thread-safe.
      #
      # @return [Mutex]
      def registry_mutex
        @registry_mutex ||= Mutex.new
      end

      # @return [Hash{String => Provider}] the live provider registrations
      def registry
        @registry ||= {}
      end

      # Register an external collector for a provider code.
      #
      # Multiple subscribers may be registered for the same provider; every
      # subscriber receives the same restricted event. Registering a provider
      # again replaces its previous registration.
      #
      # @param provider_code [String, Symbol] code shared by the configured clients
      # @param policy [String, Symbol] collector policy label stamped on events
      # @param subscribers [Array<#call>] objects responding to #call(event)
      #
      # @return [Symbol] +:registered+
      def register(provider_code, policy: DEFAULT_POLICY, subscribers: [])
        listeners = Array(subscribers)
        raise ArgumentError, "at least one subscriber is required" if listeners.empty?

        provider = Provider.new(code: provider_code, policy: policy, subscribers: listeners)
        registry_mutex.synchronize { registry[provider.code] = provider }
        :registered
      end

      # Remove a provider registration.
      #
      # @param provider_code [String, Symbol]
      #
      # @return [Boolean] whether a registration was removed
      def unregister(provider_code)
        registry_mutex.synchronize { !registry.delete(provider_code.to_s).nil? }
      end

      # @param provider_code [String, Symbol]
      #
      # @return [Boolean] whether a collector is registered for the provider
      def registered?(provider_code)
        registry_mutex.synchronize { registry.key?(provider_code.to_s) }
      end

      # Drop every registration. Intended for test isolation and teardown.
      #
      # @return [void]
      def reset!
        registry_mutex.synchronize { registry.clear }
      end

      # Begin a reporting exchange for a configured client.
      #
      # Returns a null object when no collector is registered for the provider
      # code, so clients can report unconditionally without a nil check and a
      # client with no external collector behaves exactly as before.
      #
      # @param provider_code [String, Symbol, nil] the client's provider code
      #
      # @return [Exchange, NullExchange]
      def start_exchange(provider_code)
        code = provider_code.to_s
        provider = registry_mutex.synchronize { registry[code] }
        return NullExchange.new if provider.nil?

        provider.start_exchange
      end

      # Maps a raised exception to its stable failure stage and category.
      #
      # The mapping relies on exception classes only; messages and responses are
      # never inspected here, so sensitive content cannot influence the event.
      #
      # @param exception [StandardError]
      #
      # @return [Array(Symbol, Symbol)] the failure stage and category
      def classify(exception)
        case exception
        when OAuth2::ConnectionError, OAuth2::TimeoutError,
             Faraday::ConnectionFailed, Faraday::TimeoutError
          [:request, :local_failure]
        when OAuth2::Error
          [:token_response, :endpoint_rejected]
        else
          [:response_parsing, :unparseable_response]
        end
      end
    end

    # Exchange handle used when no collector is registered.
    #
    # Keeps the same minimal surface as {Exchange} while performing no work and
    # never delivering an event.
    class NullExchange
      # @return [nil] there is no correlation without a registered collector
      def correlation_id
        nil
      end

      # @return [Boolean] always false; nothing is ever delivered
      def report(*)
        false
      end

      # @return [Boolean] always false
      def delivered?
        false
      end
    end
  end
end
