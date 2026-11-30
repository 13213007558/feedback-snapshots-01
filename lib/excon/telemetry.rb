# frozen_string_literal: true

module Excon
  # Restricted, opt-in transport telemetry.
  #
  # Excon's regular instrumentor receives the full request datum, which is
  # useful locally but unsuitable for sharing with an outside team. Telemetry
  # subscribers instead get one immutable event per actual transport attempt
  # and one terminal result per logical call. Events carry identifiers and
  # routing metadata only: no headers, bodies, query strings, exception text,
  # request/response objects, or connection objects.
  module Telemetry
    CONTEXT_KEY = :__excon_telemetry_context
    PIPELINE_CONTEXT_KEY = :__excon_telemetry_pipeline_context

    # An immutable, sanitized transport event.
    #
    # +type+ is :send for an actual transport attempt or :result for the
    # logical call's single terminal event. +parent_id+ identifies the logical
    # call across retries and redirects. +send_id+ identifies the send that
    # produced the event (nil for a failure before anything was sent).
    # +hop+ starts at 0 for the original destination and increases for each
    # followed redirect; +attempt+ starts at 1 within each hop. +state+ is
    # :sent for sends and :success or :failure for results.
    #
    # Use Event.new(...) with keyword arguments.
    Event = Struct.new(
      :type,
      :parent_id,
      :send_id,
      :hop,
      :attempt,
      :http_method,
      :scheme,
      :host,
      :port,
      :path,
      :state,
      :http_status,
      keyword_init: true
    ) do
      def send_event?
        type == :send
      end

      def result?
        type == :result
      end

      def success?
        state == :success
      end

      def failure?
        state == :failure
      end

      # Events are snapshots; freeze them so a subscriber cannot change what
      # another subscriber sees. The stack excludes the request, response,
      # headers, body, query, exception and connection, so an event cannot
      # lead back to them.
      def self.build(**members)
        new(**members).freeze
      end
    end

    # Handle returned by Telemetry.subscribe.
    class Subscription
      def initialize(handler)
        @handler = handler
      end

      def unsubscribe
        Telemetry.unsubscribe(self)
      end

      def call(event)
        @handler.call(event)
      end
    end

    # State for one logical call. It lives in fiber-local storage so that
    # synchronous retries and redirects, which re-enter Connection#request,
    # continue the same call without leaking into another request.
    class Context
      attr_accessor :reentry, :hop, :attempt, :last_send
      attr_reader :parent_id, :initial

      def initialize(parent_id, initial)
        @parent_id = parent_id
        @initial = initial
        @reentry = 0
        @hop = 0
        @attempt = 0
        @last_send = nil
      end

      # One send within this call. Keeping the target with the send means a
      # result always describes the request that was actually sent, even when
      # a middleware (e.g. a redirect) rewrote host, path or method.
      SendRecord = Struct.new(:send_id, :hop, :attempt, :http_method, :scheme, :host, :port, :path)
    end

    @subscribers = [].freeze
    @subscribers_mutex = Mutex.new
    @ids_mutex = Mutex.new
    @next_id = 0

    class << self
      # Adds a restricted subscriber. The block (or callable) receives an
      # Excon::Telemetry::Event. Returns a Subscription whose #unsubscribe
      # stops delivery.
      def subscribe(callable = nil, &block)
        handler = callable || block
        raise ArgumentError, 'a subscriber block or callable is required' unless handler

        subscription = Subscription.new(handler)
        @subscribers_mutex.synchronize { @subscribers = (@subscribers + [subscription]).freeze }
        subscription
      end

      def unsubscribe(subscription)
        @subscribers_mutex.synchronize { @subscribers = (@subscribers - [subscription]).freeze }
        subscription
      end

      def enabled?
        # The subscriber list is replaced, never mutated, so this read is
        # safe without the mutex and costs nothing when nobody listens.
        !@subscribers.empty?
      end

      # Wraps one logical connection request. Internal re-entries (retries
      # and redirects) share the outer call's context; only the outermost
      # call emits the result event, so success or final failure appears
      # once. A request initiated from a callback or subscriber is a new
      # logical call and gets its own parent id.
      def trace_request(connection, params)
        return yield unless enabled?

        previous = Thread.current[CONTEXT_KEY]
        return yield if previous && previous.reentry > 0

        context = Context.new(next_id, initial_target(connection, params))
        Thread.current[CONTEXT_KEY] = context
        begin
          result = yield
          if pipelined_datum?(result)
            # The response is read later by Connection#requests; keep the
            # context with the datum so the result event is emitted then.
            result[PIPELINE_CONTEXT_KEY] = context
          else
            emit_result(context, result, nil)
          end
          result
        rescue Exception => error # rubocop:disable Lint/RescueException
          emit_result(context, nil, error)
          raise
        ensure
          Thread.current[CONTEXT_KEY] = previous
        end
      end

      # Emits the terminal event for a pipelined request once its response
      # has been read (or reading it failed). It is a no-op for a datum that
      # was not traced, and emits at most once.
      def finish_pipelined(datum, error = nil)
        return unless datum.is_a?(Hash)

        context = datum.delete(PIPELINE_CONTEXT_KEY)
        return unless context

        # Pass the datum, whose :response holds the status; error is nil for
        # a successful read.
        emit_result(context, error ? nil : datum[:response], error)
        nil
      end

      # Records one actual transport attempt. Called just before the request
      # is written to a connected socket, so mocked/stubbed responses do not
      # produce send events.
      def record_send(datum)
        return unless enabled?

        context = Thread.current[CONTEXT_KEY]
        return unless context

        context.attempt += 1
        send_id = next_id
        event = build_event(
          :send, context, send_id,
          target_from_datum(datum, context.hop, context.attempt),
          :sent, nil
        )
        context.last_send = Context::SendRecord.new(
          send_id, event.hop, event.attempt,
          event.http_method, event.scheme, event.host, event.port, event.path
        )
        dispatch(event)
        nil
      rescue StandardError
        # Telemetry must never change whether a request is sent or how it ends.
        nil
      end

      # Runs a retry in the same logical call.
      def with_retry
        with_reentry { yield }
      end

      # Runs a redirect's nested request on the next hop. Retry attempts in
      # the redirected request start at 1 again.
      def with_redirect_hop
        context = Thread.current[CONTEXT_KEY]
        return yield unless context

        previous_hop = context.hop
        previous_attempt = context.attempt
        context.reentry += 1
        begin
          context.hop += 1
          context.attempt = 0
          yield
        ensure
          context.hop = previous_hop
          context.attempt = previous_attempt
          context.reentry -= 1
        end
      end

      private

      def with_reentry
        context = Thread.current[CONTEXT_KEY]
        return yield unless context

        context.reentry += 1
        begin
          yield
        ensure
          context.reentry -= 1
        end
      end

      def next_id
        @ids_mutex.synchronize do
          @next_id += 1
          "#{Process.pid}-#{@next_id}"
        end
      end

      def initial_target(connection, params)
        data = connection.data
        {
          :http_method => params[:method] || data[:method] || :get,
          :scheme => params[:scheme] || data[:scheme],
          :host   => params[:host] || data[:host],
          :port   => params[:port] || data[:port],
          :path   => params[:path] || data[:path]
        }
      end

      def pipelined_datum?(result)
        result.is_a?(Hash) && result[:pipeline]
      end

      def target_from_datum(datum, hop, attempt)
        {
          :http_method => datum[:method],
          :scheme => datum[:scheme],
          :host   => datum[:host],
          :port   => datum[:port],
          :path   => datum[:path],
          :hop    => hop,
          :attempt => attempt
        }
      end

      def emit_result(context, result, error)
        last = context.last_send
        target = last ? send_record_target(last) : context.initial
        state = error ? :failure : :success
        status = error ? error_status(error) : response_status(result)

        event = build_event(
          :result, context,
          last ? last.send_id : nil,
          target,
          state, status
        )
        dispatch(event)
      rescue StandardError
        # As in record_send: a telemetry bug must not affect the request.
        nil
      end

      def send_record_target(record)
        {
          :http_method => record.http_method,
          :scheme      => record.scheme,
          :host        => record.host,
          :port        => record.port,
          :path        => record.path,
          :hop         => record.hop,
          :attempt     => record.attempt
        }
      end

      def build_event(type, context, send_id, target, state, http_status)
        Event.build(
          :type        => type,
          :parent_id   => context.parent_id,
          :send_id     => send_id,
          :hop         => target[:hop] || 0,
          :attempt     => target[:attempt] || 0,
          :http_method => normalize_method(target[:http_method] || target[:method]),
          :scheme      => safe_string(target[:scheme]),
          :host        => safe_host(target[:host]),
          :port        => target[:port],
          :path        => safe_path(target[:path]),
          :state       => state,
          :http_status => http_status
        )
      end

      def normalize_method(method)
        method.nil? ? nil : method.to_s.downcase.to_sym
      end

      def safe_string(value)
        value.nil? ? nil : value.to_s.dup.freeze
      end

      # A host must not carry userinfo into a shared event.
      def safe_host(value)
        return nil if value.nil?

        value.to_s.split('@').last.to_s.dup.freeze
      end

      # Query strings and fragments stay in the local debug channels.
      def safe_path(value)
        return nil if value.nil?

        value.to_s.split(/[?#]/, 2).first.to_s.dup.freeze
      end

      def response_status(result)
        if result.is_a?(Excon::Response)
          result.status
        elsif result.is_a?(Hash) && result.key?(:response)
          response = result[:response]
          response[:status] if response.is_a?(Hash)
        elsif result.is_a?(Hash)
          result[:status]
        end
      rescue StandardError
        nil
      end

      def error_status(error)
        return nil unless error.respond_to?(:response)

        response_status(error.response)
      rescue StandardError
        nil
      end

      def dispatch(event)
        subscribers = @subscribers
        subscribers.each { |subscription| deliver(subscription, event) }
      end

      # Subscriber failures stay out of band: they must not change the
      # request's result or stop delivery to the other subscribers.
      def deliver(subscription, event)
        subscription.call(event)
      rescue StandardError
        nil
      end
    end
  end
end
