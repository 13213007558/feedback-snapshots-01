# frozen_string_literal: true

require "set"

require "bunny/exceptions"

module Bunny
  # Publishes every message to two independent RabbitMQ endpoints, for
  # example an old cluster and a new one during a migration.
  #
  # Each endpoint has its own connection, channel, publisher confirm
  # window and worker threads. A slow or retiring endpoint therefore
  # cannot fill up the confirm window of the healthy endpoint.
  #
  # The endpoint the caller waits on is the preferred endpoint. The other
  # endpoint receives an asynchronous copy through a bounded buffer
  # (256 messages by default). When the preferred endpoint is near its
  # configured capacity, {#cutover!} can be used to move new publishes to
  # the peer without stopping producers.
  #
  # Confirmed messages can be fetched exactly once by business ID using
  # {#fetch}. Messages confirmed before an endpoint is retired remain
  # queryable through {#retired_inflight} until their confirmations
  # arrive or they are fetched.
  #
  # @example
  #   publisher = Bunny::DualPublisher.new(
  #     primary:   { host: "old.rabbit", user: "app", password: "secret" },
  #     secondary: { host: "new.rabbit", user: "app", password: "secret" },
  #     queue: "billing.events",
  #     primary_max_length: 10_000
  #   )
  #   publisher.start
  #
  #   receipt = publisher.publish(payload, business_id: "invoice-42")
  #   message = publisher.fetch("invoice-42")
  #
  #   publisher.cutover!(to: :secondary)
  #   publisher.retired_inflight(:primary)
  #   publisher.close
  class DualPublisher
    DEFAULT_BUFFER_CAPACITY          = 256
    DEFAULT_REGISTRY_CAPACITY        = 100_000
    DEFAULT_RECORD_TTL               = 3_600.0
    DEFAULT_CONFIRM_TIMEOUT          = 10.0
    DEFAULT_SUBMIT_TIMEOUT           = 10.0
    DEFAULT_RECONCILE_INTERVAL       = 1.0
    DEFAULT_CAPACITY_CHECK_INTERVAL  = 0.25
    DEFAULT_FAST_FAIL_TIMEOUT        = 2.0
    DEFAULT_CAPACITY_THRESHOLD       = 0.9
    DEFAULT_WORKER_COUNT             = 4
    DEFAULT_RETIRED_TTL              = 3_600.0
    BACKFILL_ATTEMPTS                = 8

    # Base class for dual publisher errors.
    class Error < Bunny::Exception; end
    # Raised when the same business ID is published twice.
    class DuplicateBusinessId < Error; end
    # Raised when the confirmed-message registry cannot accept a record.
    class RegistryFull < Error; end
    # Raised when no endpoint accepted a message.
    class PublishFailed < Error
      attr_reader :business_id

      def initialize(message, business_id = nil)
        super(message)
        @business_id = business_id
      end
    end
    # Raised when the publisher is used before {#start} or after {#close}.
    class NotRunning < Error; end

    # A message returned by {DualPublisher#fetch}.
    Message = Struct.new(:business_id, :payload, :properties, keyword_init: true)

    # Result of a successful {DualPublisher#publish}.
    Receipt = Struct.new(:business_id, :endpoint, :sequence, :attempts, :confirmed_at, keyword_init: true) do
      def to_h
        { business_id: business_id, endpoint: endpoint, sequence: sequence,
          attempts: attempts, confirmed_at: confirmed_at }
      end
    end

    # State kept per published message.
    # @private
    class Record
      attr_reader :business_id, :payload, :properties, :created_at, :created_at_wall
      attr_accessor :fetched, :delivered

      def initialize(business_id, payload, properties)
        @business_id = business_id
        @payload = payload
        @properties = properties.freeze
        @created_at = Process.clock_gettime(Process::CLOCK_MONOTONIC)
        @created_at_wall = Time.now.to_i
        @fetched = false
        @delivered = false
        @states = {}
        @confirmed_on = Set.new
        @nacked_on = Set.new
        @lost_on = Set.new
        @present_on = Set.new
        @attempts = Hash.new(0)
        @sequences = {}
        @mutex = Mutex.new
        @condition = ConditionVariable.new
      end

      def begin_attempt(name)
        @mutex.synchronize do
          @attempts[name] += 1
          @states[name] = :pending unless @states[name] == :ack
        end
      end

      def set_sequence(name, sequence)
        @mutex.synchronize { @sequences[name] = sequence }
      end

      def sequence_for(name)
        @mutex.synchronize { @sequences[name] }
      end

      def state_for(name)
        @mutex.synchronize { @states[name] }
      end

      def confirmed_on?(name)
        @mutex.synchronize { @confirmed_on.include?(name) }
      end

      def present_on?(name)
        @mutex.synchronize { @present_on.include?(name) }
      end

      def confirmed_count
        @mutex.synchronize { @confirmed_on.size }
      end

      def confirmed_on
        @mutex.synchronize { @confirmed_on.to_a }
      end

      def present_on
        @mutex.synchronize { @present_on.to_a }
      end

      def attempts_for(name)
        @mutex.synchronize { @attempts[name] }
      end

      def pending_anywhere?
        @mutex.synchronize { @states.values.any? { |s| s == :pending } }
      end

      def confirm!(name)
        @mutex.synchronize do
          already = @states[name] == :ack
          @states[name] = :ack
          @confirmed_on << name
          @present_on << name
          @condition.broadcast
          !already
        end
      end

      def nack!(name)
        @mutex.synchronize do
          return false if @states[name] == :ack

          @states[name] = :nack
          @nacked_on << name
          @condition.broadcast
          true
        end
      end

      def lose!(name)
        @mutex.synchronize do
          return false if @states[name] == :ack

          @states[name] = :lost
          @lost_on << name
          @condition.broadcast
          true
        end
      end

      def reset_pending!(name)
        @mutex.synchronize do
          @states[name] = :pending
          @condition.broadcast
        end
      end

      def acked_on?(name)
        @mutex.synchronize { @states[name] == :ack }
      end

      def remove_present!(name)
        @mutex.synchronize { @present_on.delete(name) }
      end

      def mark_delivered!
        @mutex.synchronize do
          @fetched = true
          @delivered = true
        end
      end

      # Atomically marks this record fetched. Returns false when another
      # caller already fetched it.
      def claim_for_fetch!
        @mutex.synchronize do
          return false if @fetched || @confirmed_on.empty?

          @fetched = true
          true
        end
      end

      def release_fetch!
        @mutex.synchronize do
          @fetched = false unless @delivered
          true
        end
      end

      def wait_for(name, timeout)
        deadline = Process.clock_gettime(Process::CLOCK_MONOTONIC) + timeout
        @mutex.synchronize do
          loop do
            state = @states[name]
            return state if state == :ack || state == :nack || state == :lost

            remaining = deadline - Process.clock_gettime(Process::CLOCK_MONOTONIC)
            return :timeout if remaining <= 0

            @condition.wait(@mutex, remaining)
          end
        end
      end

    end

    # One RabbitMQ endpoint: its own session, confirm channel, queue and
    # bounded publish buffer.
    class Endpoint
      attr_reader :name, :queue_name, :max_length, :buffer_capacity,
                  :queue_arguments, :session
      # @private
      attr_accessor :max_length_attribute

      def initialize(name, connection_options, queue_name, queue_arguments,
                     max_length, buffer_capacity:, worker_count:,
                     confirm_timeout:, submit_timeout:, durable:, logger:,
                     max_length_attribute: Queue::XArgs::MAX_LENGTH)
        @name = name
        @connection_options = connection_options
        @queue_name = queue_name
        @queue_arguments = queue_arguments || {}
        @max_length_attribute = max_length_attribute
        @max_length = max_length || length_from(@queue_arguments)
        @buffer_capacity = buffer_capacity
        @worker_count = worker_count
        @confirm_timeout = confirm_timeout
        @submit_timeout = submit_timeout
        @durable = durable
        @logger = logger

        @jobs = ::Queue.new
        @stopping_workers = false
        @slots_mutex = Mutex.new
        @slots_condition = ConditionVariable.new
        @outstanding = 0
        @reserved = 0
        @peak_outstanding = 0
        @awaiting = {}
        @awaiting_mutex = Mutex.new
        @publish_mutex = Mutex.new
        @accepting = false
        @retired = false
        @depth = nil
        @consumers = nil
        @depth_refreshed_at = nil
        @published_since_refresh = 0
        @depth_mutex = Mutex.new
        @stop = false
        @workers = []
      end

      def start(writer)
        @writer = writer
        @session = Bunny.new(@connection_options)
        @session.start
        @session.after_recovery_completed { handle_recovery }
        @publish_channel = @session.create_channel
        @publish_channel.confirm_select(->(tag, _multiple, nack) { handle_confirm(tag, nack) })
        @control_channel = @session.create_channel
        @queue = @control_channel.queue(@queue_name, durable: @durable,
                                        arguments: @queue_arguments)
        @accepting = true
        @workers = Array.new(@worker_count) { Thread.new { worker_loop } }
        self
      end

      # Purely local check: no protocol round trip on the publish hot path.
      # A broker that went away is noticed when the write or the confirm
      # wait fails, and the publisher then falls back to the peer.
      def healthy?
        !!( @session && @session.open? && @publish_channel && @publish_channel.open? )
      rescue StandardError
        false
      end

      def accepting?
        @accepting
      end

      def retired?
        @retired
      end

      # Stops accepting new copies and drops queued peer copies so a nearly
      # full queue is not pushed over its retention limit. A job already
      # being published is allowed to finish; its confirmation stays
      # attributable.
      def retire!
        dropped = []
        @slots_mutex.synchronize do
          @accepting = false
          @retired = true
          begin
            while (record = @jobs.pop(true))
              dropped << record unless record.equal?(:stop)
            end
          rescue ThreadError
            # queue already empty
          end
          @outstanding -= dropped.size
          @reserved = 0
          @slots_condition.broadcast
        end
        dropped
      end

      def reactivate!
        raise PublishFailed.new("endpoint #{@name} is not healthy", nil) unless healthy?

        @slots_mutex.synchronize do
          @accepting = true
          @retired = false
          if @workers.empty? || @workers.none?(&:alive?)
            @stopping_workers = false
            # The work queue is closed at shutdown; a reopened endpoint
            # needs a fresh one.
            @jobs = ::Queue.new if @jobs.respond_to?(:closed?) && @jobs.closed?
            @workers = Array.new(@worker_count) { Thread.new { worker_loop } }
          end
          @slots_condition.broadcast
        end
        self
      end

      # Reserves one unit of the endpoint buffer for a copy that is waiting
      # for a free worker slot. Queued copies and reservations share one
      # hard limit so the endpoint never buffers more than buffer_capacity.
      def try_reserve_deferred
        @slots_mutex.synchronize do
          return false unless @accepting

          if @outstanding + @reserved < @buffer_capacity
            @reserved += 1
            true
          else
            false
          end
        end
      end

      def release_deferred_reservation
        @slots_mutex.synchronize do
          @reserved -= 1 if @reserved > 0
          @slots_condition.broadcast
        end
      end

      def reserved_count
        @slots_mutex.synchronize { @reserved }
      end

      def buffered_total
        @slots_mutex.synchronize { @outstanding + @reserved }
      end

      def submit(record, blocking: true, from_deferred: false)
        deadline = Process.clock_gettime(Process::CLOCK_MONOTONIC) + @submit_timeout
        @slots_mutex.synchronize do
          if from_deferred
            # convert the reservation into a normal slot
            @reserved -= 1 if @reserved > 0
          end

          loop do
            unless @accepting
              @reserved += 1 if from_deferred
              return :retired
            end
            # check transport freshness without a protocol round trip
            unless healthy?
              @reserved += 1 if from_deferred
              return :retired
            end

            if @outstanding + @reserved < @buffer_capacity
              @outstanding += 1
              @published_since_refresh += 1
              @peak_outstanding = @outstanding + @reserved if (@outstanding + @reserved) > @peak_outstanding
              @jobs << record
              return :queued
            end

            unless blocking
              @reserved += 1 if from_deferred
              return :full
            end

            remaining = deadline - Process.clock_gettime(Process::CLOCK_MONOTONIC)
            if remaining <= 0
              @reserved += 1 if from_deferred
              return :full
            end

            @slots_condition.wait(@slots_mutex, remaining)
          end
        end
      end

      def outstanding_count
        @slots_mutex.synchronize { @outstanding }
      end

      def queued_count
        @jobs.closed? ? 0 : @jobs.length
      end

      def peak_outstanding
        @slots_mutex.synchronize { @peak_outstanding }
      end

      def buffered_peak
        @slots_mutex.synchronize { @peak_outstanding }
      end

      def depth
        @depth_mutex.synchronize { @depth }
      end

      def consumer_count
        @depth_mutex.synchronize { @consumers }
      end

      def refresh_depth!(min_interval = 0.2)
        now = Process.clock_gettime(Process::CLOCK_MONOTONIC)
        @depth_mutex.synchronize do
          if @depth_refreshed_at && (now - @depth_refreshed_at) < min_interval
            return @depth
          end

          begin
            status = @control_channel.queue_declare(@queue_name, passive: true)
            @depth = status.message_count
            @consumers = status.consumer_count
            @published_since_refresh = 0
          rescue StandardError
            @depth = nil
            @consumers = nil
          ensure
            @depth_refreshed_at = now
          end
        end
      end

      # Uses the last observed depth plus publishes since that observation so
      # a fast producer cut over before the next depth refresh.
      def near_full?(threshold = DEFAULT_CAPACITY_THRESHOLD)
        limit = @max_length || length_from(@queue_arguments)
        return false if limit.nil? || limit <= 0

        current = @depth_mutex.synchronize { @depth }
        return false if current.nil?

        (current + @published_since_refresh) >= limit * threshold
      end

      def awaiting_count
        @awaiting_mutex.synchronize { @awaiting.size }
      end

      def sweep_awaiting!(older_than)
        now = Process.clock_gettime(Process::CLOCK_MONOTONIC)
        @awaiting_mutex.synchronize do
          @awaiting.delete_if do |_, record|
            record.state_for(@name) != :pending &&
              (now - record.created_at) > older_than
          end
        end
      end

      # Drops queued copies (bookkeeping is done by the writer before
      # calling this) and lets in-flight publishes finish or time out.
      def close
        @accepting = false
        @stopping_workers = true
        @slots_mutex.synchronize { @slots_condition.broadcast }
        @jobs.clear
        @worker_count.times { @jobs << :stop }
        @workers.each { |worker| worker.join(10) }
        @session.close if @session && !@session.closed?
      rescue StandardError => e
        @logger&.warn("failed to close endpoint #{@name}: #{e.message}")
      ensure
        @workers = []
      end

      # @private
      def self.message_properties(record)
        properties = record.properties.dup
        properties[:persistent] = true unless properties.key?(:persistent)
        properties[:message_id] = record.business_id
        properties[:timestamp] ||= record.created_at_wall
        properties
      end

      protected

      def worker_loop
        loop do
          record = @jobs.pop
          break if record.nil? || record.equal?(:stop)

          begin
            process(record)
          ensure
            release_slot
            @writer.endpoint_slot_released(@name) if @writer
            break if @stopping_workers
          end
        end
      end

      def process(record)
        sequence = nil
        outcome = begin
          record.begin_attempt(@name)
          sequence = publish_now(record)
          record.set_sequence(@name, sequence)
          record.wait_for(@name, @confirm_timeout)
        rescue StandardError => e
          @writer.endpoint_publish_error(@name, record, e)
          :error
        end

        case outcome
        when :ack
          @writer.endpoint_confirmed(@name, record)
        when :nack
          @writer.endpoint_nacked(@name, record)
        when :lost, :error
          @writer.endpoint_lost(@name, record)
        when :timeout
          @writer.endpoint_timeout(@name, record) unless record.acked_on?(@name)
        else
          @writer.endpoint_lost(@name, record)
        end
      ensure
        # A confirmation that arrives after the wait timed out is still
        # attributed through the awaiting map and shows up in the retired
        # ledger. Entries are swept by {#sweep_awaiting!}.
        if sequence && outcome != :timeout
          @awaiting_mutex.synchronize { @awaiting.delete(sequence) }
        end
      end

      def publish_now(record)
        @publish_mutex.synchronize do
          sequence = @publish_channel.next_publish_seq_no
          @awaiting_mutex.synchronize { @awaiting[sequence] = record }
          begin
            @publish_channel.basic_publish(record.payload, "", @queue_name,
                                           Endpoint.message_properties(record))
          rescue StandardError
            @awaiting_mutex.synchronize { @awaiting.delete(sequence) }
            raise
          end
          sequence
        end
      end

      def handle_confirm(tag, nack)
        record = @awaiting_mutex.synchronize { @awaiting.delete(tag) }
        return if record.nil?

        if nack
          @writer.endpoint_nacked(@name, record)
        else
          @writer.endpoint_confirmed(@name, record)
        end
      end

      def handle_recovery
        pending = @awaiting_mutex.synchronize do
          values = @awaiting.values
          @awaiting.clear
          values
        end
        pending.uniq.each { |record| @writer.endpoint_lost(@name, record) }
        @writer.endpoint_recovered(@name, pending)
      end

      def release_slot
        @slots_mutex.synchronize do
          @outstanding -= 1 if @outstanding > 0
          @slots_condition.broadcast
        end
      end

      def length_from(arguments)
        attribute = @max_length_attribute
        # Queue::XArgs::MAX_LENGTH is a one-element array in some Bunny
        # versions due to a trailing comma; accept either form.
        candidates = [attribute, *Array(attribute)].map { |a| [a, a.to_s] }.flatten
        candidates = [:'x-max-length', "x-max-length"] if candidates.empty?
        candidates.each do |key|
          value = arguments[key]
          return value unless value.nil?
        end
        nil
      end
    end

    attr_reader :queue_name

    # @param primary [Hash, #start] Connection options for the old endpoint,
    #   or an endpoint object (used by tests)
    # @param secondary [Hash, #start] Connection options for the new endpoint
    # @param queue [String] Queue name, declared identically on both endpoints
    # @param preferred_endpoint [Symbol] :primary or :secondary; the endpoint
    #   callers wait on for a confirm
    # @param primary_arguments [Hash] Queue arguments for the primary endpoint
    # @param secondary_arguments [Hash] Queue arguments for the secondary endpoint
    # @param primary_max_length [Integer] Retention limit for the primary endpoint.
    #   When omitted, `x-max-length` in the queue arguments is used.
    # @param secondary_max_length [Integer] Retention limit for the secondary endpoint
    # @param buffer_capacity [Integer] Maximum buffered copies per endpoint
    #   (queued jobs plus copies waiting for a free worker slot). Defaults to
    #   256 and is never exceeded.
    # @param worker_count [Integer] Publisher threads per endpoint
    # @param confirm_timeout [Float] Seconds to wait for a confirm on the peer
    # @param fast_fail_timeout [Float] Shorter wait applied to the preferred
    #   endpoint before trying the peer
    # @param max_length_attribute [String] Queue argument naming the retention
    #   limit; `x-max-length` by default
    # @param durable [Boolean] Whether the queue is declared durable
    # @param auto_cutover [Boolean] Move new publishes to the peer when the
    #   preferred endpoint reaches `capacity_threshold` of its maximum length
    # @param capacity_threshold [Float] Fraction of the maximum length that
    #   triggers an automatic cutover
    # @param retire_on_cutover [Boolean] Stop writing to the previous preferred
    #   endpoint after a cutover
    # @param on_eviction [Proc] Called with (endpoint name, business ID) when
    #   reconciliation detects a confirmed copy that is no longer in the queue
    def initialize(primary:, secondary:, queue:,
                   primary_arguments: {}, secondary_arguments: {},
                   primary_max_length: nil, secondary_max_length: nil,
                   preferred_endpoint: :primary,
                   buffer_capacity: DEFAULT_BUFFER_CAPACITY,
                   registry_capacity: DEFAULT_REGISTRY_CAPACITY,
                   record_ttl: DEFAULT_RECORD_TTL,
                   retired_ttl: DEFAULT_RETIRED_TTL,
                   confirm_timeout: DEFAULT_CONFIRM_TIMEOUT,
                   submit_timeout: DEFAULT_SUBMIT_TIMEOUT,
                   fast_fail_timeout: DEFAULT_FAST_FAIL_TIMEOUT,
                   reconcile_interval: DEFAULT_RECONCILE_INTERVAL,
                   capacity_check_interval: DEFAULT_CAPACITY_CHECK_INTERVAL,
                   capacity_threshold: DEFAULT_CAPACITY_THRESHOLD,
                   worker_count: DEFAULT_WORKER_COUNT,
                   max_length_attribute: Queue::XArgs::MAX_LENGTH,
                   durable: true,
                   auto_cutover: true,
                   retire_on_cutover: true,
                   background: true,
                   on_eviction: nil,
                   logger: nil)
      @queue_name = queue
      @buffer_capacity = buffer_capacity
      @registry_capacity = registry_capacity
      @record_ttl = record_ttl
      @retired_ttl = retired_ttl
      @confirm_timeout = confirm_timeout
      @submit_timeout = submit_timeout
      @fast_fail_timeout = fast_fail_timeout
      @reconcile_interval = reconcile_interval
      @capacity_check_interval = capacity_check_interval
      @capacity_threshold = capacity_threshold
      @worker_count = worker_count
      @durable = durable
      @max_length_attribute = max_length_attribute
      @auto_cutover = auto_cutover
      @retire_on_cutover = retire_on_cutover
      @background = background
      @on_eviction = on_eviction
      @logger = logger

      @endpoints = {
        primary: build_endpoint(primary, :primary, primary_arguments, primary_max_length),
        secondary: build_endpoint(secondary, :secondary, secondary_arguments, secondary_max_length)
      }
      self.preferred_endpoint = preferred_endpoint

      @records = {}
      @records_mutex = Mutex.new
      @deferred = {}
      @deferred_mutex = Mutex.new
      @flush_mutex = Mutex.new
      @retired = {}
      @retired_mutex = Mutex.new
      @latencies = {}
      @latency_mutex = Mutex.new
      @stats = {
        published: 0, receipts: 0, failed: 0, fetched: 0, acknowledged: 0,
        nacked: 0, publish_errors: 0, timeouts: 0, recovered: 0,
        evictions_detected: 0, republished: 0, cutovers: 0,
        buffer_discarded: 0, max_buffer_observed: 0,
        confirmed: { primary: 0, secondary: 0 }
      }
      @stats_mutex = Mutex.new
      @running = false
      @stop = false
      @backfill_threads = {}
      @backfill_mutex = Mutex.new
      @cutover_mutex = Mutex.new
    end

    def start
      started = []
      begin
        @endpoints.each_value do |endpoint|
          endpoint.start(self)
          started << endpoint
        end
      rescue StandardError
        started.each { |endpoint| endpoint.close rescue nil }
        raise
      end

      @running = true
      start_background if @background
      self
    end

    # Publishes a message to both endpoints.
    #
    # The call returns after the preferred endpoint confirmed the message.
    # The peer endpoint is written asynchronously through a bounded buffer.
    #
    # @param business_id [String] Unique business identifier carried as message ID
    # @return [Receipt]
    # @raise [DuplicateBusinessId] when the business ID was already published
    # @raise [PublishFailed] when no healthy endpoint confirmed the message
    def publish(payload, business_id:, **properties)
      raise NotRunning, "DualPublisher is not running" unless @running

      record = Record.new(business_id, payload, properties)
      register(record)
      bump { @stats[:published] += 1 }

      maybe_cut_over_before_publish
      begin
        preferred = deliver_to_preferred(record)
      rescue PublishFailed
        bump { @stats[:failed] += 1 }
        unregister(record) if record.confirmed_count.zero?
        raise
      end

      bump { @stats[:receipts] += 1 }
      enqueue_peer(record, peer_name(preferred.endpoint))
      preferred
    end

    # Publishes a batch of messages. Every message is registered and
    # confirmed individually, so a returned receipt always corresponds to a
    # broker confirmation on the endpoint it names.
    #
    # @param payloads [Array<String>] payloads in order
    # @param business_ids [Array<String>] business ID for each payload
    # @param properties [Hash] message properties applied to every message
    # @return [Array<Receipt>]
    def publish_batch(payloads, business_ids:, properties: {})
      unless payloads.size == business_ids.size
        raise ArgumentError, "payloads and business_ids must have the same size"
      end

      payloads.each_with_index.map do |payload, index|
        publish(payload, business_id: business_ids[index], **properties)
      end
    end

    # Fetches a confirmed message by business ID. Each business ID can be
    # fetched at most once; later calls and unknown IDs return nil.
    #
    # @return [Message, nil]
    def fetch(business_id)
      record = @records_mutex.synchronize { @records[business_id] }
      return nil if record.nil?
      return nil unless record.claim_for_fetch!

      bump { @stats[:fetched] += 1 }
      update_retired_states(record.business_id, :fetched)
      Message.new(business_id: record.business_id, payload: record.payload,
                  properties: record.properties)
    end

    # Waits until the business ID is confirmed on at least one endpoint.
    # Returns false for unknown IDs (for example a duplicate copy that was
    # already delivered).
    #
    # @return [Boolean]
    def wait_for_confirmation(business_id, timeout)
      deadline = Process.clock_gettime(Process::CLOCK_MONOTONIC) + timeout
      loop do
        record = @records_mutex.synchronize { @records[business_id] }
        return false if record.nil?
        return true if record.confirmed_count > 0
        return false if Process.clock_gettime(Process::CLOCK_MONOTONIC) >= deadline

        sleep 0.01
      end
    end

    # Returns a fetched-but-not-delivered message to the pending set so a
    # failed subscriber run can deliver it again.
    #
    # @return [Boolean]
    def release_fetch(business_id)
      record = @records_mutex.synchronize { @records[business_id] }
      return false if record.nil?

      released = record.release_fetch!
      update_retired_states(business_id, :inflight) if released
      released
    end

    # Marks a fetched message as delivered so reconciliation will not
    # republish it. Subscribers should call this after processing a message.
    #
    # @return [Boolean]
    def acknowledge(business_id)
      record = @records_mutex.synchronize { @records[business_id] }
      return false if record.nil? || !record.fetched

      record.mark_delivered!
      bump { @stats[:acknowledged] += 1 }
      update_retired_states(business_id, :delivered)
      true
    end

    # @return [Boolean] true if the business ID was confirmed on at least one endpoint
    def confirmed?(business_id)
      record = @records_mutex.synchronize { @records[business_id] }
      record ? record.confirmed_count > 0 : false
    end

    # @return [Boolean] true if the business ID was confirmed on both endpoints
    def fully_confirmed?(business_id)
      record = @records_mutex.synchronize { @records[business_id] }
      record ? record.confirmed_count == @endpoints.size : false
    end

    # @return [Array<Symbol>, nil] Endpoints currently holding a consumable copy
    def present_on(business_id)
      record = @records_mutex.synchronize { @records[business_id] }
      record&.present_on
    end

    # @return [Array<String>] Confirmed messages that were not fetched yet
    def pending_delivery_ids
      @records_mutex.synchronize do
        @records.values.select { |r| !r.fetched && r.confirmed_count > 0 }.map(&:business_id)
      end
    end

    # @return [Symbol] endpoint the synchronous publish path waits on
    def preferred_endpoint
      @preferred
    end

    def preferred_endpoint=(name)
      raise ArgumentError, "unknown endpoint: #{name.inspect}" unless @endpoints.key?(name)

      @preferred = name
    end

    # Moves new publishes to another endpoint. The previous preferred
    # endpoint is retired by default but its in-flight confirmations stay
    # queryable through {#retired_inflight}.
    #
    # @param to [Symbol] :primary or :secondary
    # @return [Symbol] the new preferred endpoint name
    def cutover!(to:)
      @cutover_mutex.synchronize do
        cutover_without_lock(to)
      end
    end

    # Stops writing new messages to an endpoint. Buffered, not yet
    # published copies are discarded by default so a nearly full queue is
    # not pushed over its retention limit.
    #
    # @return [Array<String>] business IDs whose buffered copies were discarded
    def retire_endpoint(name)
      endpoint = endpoint_for(name)
      dropped = endpoint.retire!
      dropped_ids = Array(dropped).reject { |r| r.equal?(:stop) }.map(&:business_id)
      dropped_ids.each { |business_id| record_retired_state(name, business_id, :buffered) }
      unless dropped_ids.empty?
        bump { @stats[:buffer_discarded] += dropped_ids.size }
      end
      @deferred_mutex.synchronize do
        bucket = (@deferred[name] ||= Set.new)
        bucket.each { |business_id| record_retired_state(name, business_id, :buffered) }
        bucket.clear
      end
      snapshot_retired(name)
      dropped_ids
    end

    # Makes a retired endpoint writable again, for example during a rollback.
    def reactivate_endpoint(name)
      endpoint_for(name).reactivate!
    end

    # @param name [Symbol] endpoint name
    # @param state [Symbol, nil] optional state filter
    # @return [Array<Hash>] confirmations that were in flight when the
    #   endpoint was retired, with their latest state
    def retired_inflight(name, state: nil)
      endpoint_for(name)
      now = Process.clock_gettime(Process::CLOCK_MONOTONIC)
      entries = @retired_mutex.synchronize do
        bucket = @retired[name] || {}
        bucket.values.reject { |entry| now - entry[:updated_at] > @retired_ttl }
      end
      entries = entries.select { |entry| entry[:state] == state } if state
      entries.map { |entry| entry.reject { |key, _| key == :updated_at } }
    end

    # @return [Boolean] true if the endpoint has retired confirms that are
    #   neither confirmed nor fetched yet
    def retired_pending?(name)
      retired_inflight(name, state: :inflight).any?
    end

    # Blocks until every endpoint buffer is empty and every in-flight
    # publish has a result.
    def drain(timeout = 10.0)
      deadline = Process.clock_gettime(Process::CLOCK_MONOTONIC) + timeout
      until drained? || Process.clock_gettime(Process::CLOCK_MONOTONIC) >= deadline
        flush_once
        sleep 0.005
      end
      drained?
    end

    def drained?
      @endpoints.values.all? { |endpoint| endpoint.buffered_total.zero? } &&
        @deferred_mutex.synchronize { @deferred.values.all?(&:empty?) } &&
        @records_mutex.synchronize { @records.values.none?(&:pending_anywhere?) }
    end

    # Publishes deferred peer copies where the endpoint has free buffer
    # space. Entries stay deferred while an endpoint is full, retired or
    # unhealthy.
    #
    # @return [Integer] number of copies queued
    def flush_once
      @flush_mutex.synchronize do
        queued = 0
        snapshot = @deferred_mutex.synchronize { @deferred.transform_values(&:dup) }
        snapshot.each do |name, business_ids|
          endpoint = @endpoints[name]
          business_ids.each do |business_id|
            record = @records_mutex.synchronize { @records[business_id] }
            if record.nil? || record.fetched
              undefer(name, business_id)
              next
            end

            result = endpoint.submit(record, blocking: false, from_deferred: true)
            case result
            when :queued
              @deferred_mutex.synchronize { @deferred[name]&.delete(business_id) }
              queued += 1
            when :full
              # reservation restored by submit, retry when a slot frees up
            else
              # endpoint retired or unhealthy: keep the reservation and the
              # entry for a later retry or retirement bookkeeping
            end
          end
        end
        queued
      end
    end

    # Consumes from the endpoint's queue and delivers each confirmed
    # business message at most once. HTTP-style subscribers get the
    # {Message} and should call {#acknowledge} when it is processed.
    #
    # @param endpoint [Symbol] endpoint to consume from
    # @return [Bunny::Consumer]
    def subscribe(endpoint: :secondary, manual_ack: true, &block)
      raise ArgumentError, "subscribe requires a block" unless block
      raise NotRunning, "DualPublisher is not running" unless @running

      endpoint_obj = endpoint_for(endpoint)
      raise PublishFailed.new("endpoint #{endpoint} is not healthy", nil) unless endpoint_obj.healthy?

      channel = endpoint_obj.session.create_channel
      queue = channel.queue(@queue_name, durable: @durable, arguments: endpoint_obj.queue_arguments)
      channel.basic_qos(32)
      queue.subscribe(manual_ack: manual_ack) do |delivery_info, properties, payload|
        business_id = properties.message_id
        message = business_id && fetch(business_id)
        if message.nil? && business_id
          # A broker can deliver a copy before its publisher confirm reaches
          # this process. Waiting briefly avoids acking a message whose
          # registry entry is not confirmed yet.
          wait_for_confirmation(business_id, [@confirm_timeout, 1.0].min)
          message = fetch(business_id)
        end

        if message
          begin
            block.call(message, delivery_info, properties)
          rescue StandardError
            # Release the claim and requeue so another consumer or a retry
            # can deliver this business message again.
            release_fetch(message.business_id)
            channel.reject(delivery_info.delivery_tag, true) if manual_ack
            next
          end

          acknowledge(message.business_id)
          channel.ack(delivery_info.delivery_tag) if manual_ack
        else
          # A duplicate copy: the business ID was already delivered once.
          channel.ack(delivery_info.delivery_tag) if manual_ack
        end
      end
    end

    # Resolves retention-driven evictions and republishes confirmed
    # messages that no longer have a consumable copy.
    #
    # Queue depth is compared with confirmed, undelivered records. This is
    # exact for queues without competing consumers; subscribers should use
    # {#acknowledge} so their consumed messages are excluded.
    def reconcile_once
      @endpoints.each_value do |endpoint|
        endpoint.refresh_depth!(0) if endpoint.respond_to?(:refresh_depth!)
        endpoint.sweep_awaiting!(@confirm_timeout * 6) if endpoint.respond_to?(:sweep_awaiting!)
      end
      evicted = @endpoints.each_value.flat_map { |endpoint| detect_evictions(endpoint) }
      repaired = repair_missing_copies(evicted)
      # Records that just received a replacement copy are not filled a
      # second time per endpoint in this round.
      repair_endpoint_gaps(evicted + repaired)
      flush_once
      sweep_records
      self
    end

    def stats
      snapshot = bump { @stats.dup }
      snapshot[:confirmed] = snapshot[:confirmed].dup
      snapshot[:registry_size] = @records_mutex.synchronize { @records.size }
      snapshot[:preferred] = @preferred
      snapshot[:deferred] = @deferred_mutex.synchronize { @deferred.transform_values(&:size) }
      snapshot[:buffer] = @endpoints.to_h do |name, endpoint|
        [name, { buffered: endpoint.outstanding_count,
                 deferred: endpoint.reserved_count,
                 total: endpoint.buffered_total,
                 capacity: @buffer_capacity,
                 peak_total: endpoint.buffered_peak }]
      end
      snapshot[:latency] = @endpoints.keys.to_h { |name| [name, latency_stats(name)] }
      snapshot[:endpoints] = @endpoints.transform_values do |endpoint|
        endpoint.refresh_depth!(0.5) if endpoint.respond_to?(:refresh_depth!)
        { healthy: endpoint.healthy?, accepting: endpoint.accepting?,
          buffered: endpoint.outstanding_count, queued: endpoint.queued_count,
          reserved: endpoint.reserved_count,
          peak_buffered: endpoint.buffered_peak,
          awaiting: endpoint.respond_to?(:awaiting_count) ? endpoint.awaiting_count : nil,
          depth: endpoint.respond_to?(:depth) ? endpoint.depth : nil,
          consumers: endpoint.respond_to?(:consumer_count) ? endpoint.consumer_count : nil,
          max_length: endpoint.respond_to?(:max_length) ? endpoint.max_length : nil }
      end
      snapshot
    end

    # @return [Hash] latency samples and percentiles in milliseconds for an endpoint
    def latency_stats(name)
      endpoint_for(name)
      samples = @latency_mutex.synchronize { (@latencies[name] || []).dup }
      return { count: 0, p50_ms: nil, p95_ms: nil, max_ms: nil, mean_ms: nil } if samples.empty?

      sorted = samples.sort
      { count: sorted.size,
        p50_ms: percentile(sorted, 0.50),
        p95_ms: percentile(sorted, 0.95),
        max_ms: sorted.last,
        mean_ms: sorted.sum / sorted.size }
    end

    def close(drain: false)
      drain(@confirm_timeout) if drain
      @running = false
      @stop = true
      stop_backfill_threads
      [@monitor, @reconciler].compact.each { |thread| thread.join(5) }
      @endpoints.each_key { |name| retire_endpoint(name) }
      @endpoints.each_value do |endpoint|
        endpoint.close
        snapshot_retired(endpoint.name)
      end
      self
    end

    # @private
    def endpoint_confirmed(name, record)
      newly = record.confirm!(name)
      bump { @stats[:confirmed][name] += 1 } if newly
      # The confirmation remains visible in the retired ledger even when
      # this call races with a lost/timeout bookkeeping entry.
      record_retired_state(name, record.business_id, :confirmed)
      newly
    end

    # @private
    def endpoint_nacked(name, record)
      return unless record.nack!(name)

      bump { @stats[:nacked] += 1 }
      record_retired_state(name, record.business_id, :nacked)
    end

    # @private
    def endpoint_lost(name, record)
      return unless record.lose!(name)

      bump { @stats[:recovered] += 1 }
      record_retired_state(name, record.business_id, :lost)
    end

    # @private
    def endpoint_timeout(name, record)
      bump { @stats[:timeouts] += 1 }
      record.lose!(name)
      record_retired_state(name, record.business_id, :timeout)
    end

    # @private
    def endpoint_publish_error(name, record, error)
      bump { @stats[:publish_errors] += 1 }
      record.lose!(name)
      @logger&.warn("dual publisher endpoint #{name} publish error for #{record.business_id}: #{error.class}: #{error.message}")
    end

    # @private
    def endpoint_recovered(name, records)
      records.each { |record| record_retired_state(name, record.business_id, :lost) }
    end

    # @private
    def endpoint_slot_released(name)
      flush_deferred_for(name)
    end

    # @private
    # Moves every accepted message that is not on the new preferred
    # endpoint through the bounded buffer. Runs in the background so a
    # cutover does not block producers and the 256-message budget holds
    # while the target queue catches up.
    def start_backfill(name)
      endpoint = endpoint_for(name)
      @backfill_mutex.synchronize do
        thread = @backfill_threads[name]
        thread.join(5) if thread && thread.alive?
        @backfill_threads[name] = Thread.new { backfill_loop(name, endpoint) }
      end
    end

    # @private
    def stop_backfill_threads
      threads = @backfill_mutex.synchronize do
        values = @backfill_threads.values
        @backfill_threads.clear
        values
      end
      threads.each { |thread| thread.join(5) }
    end

    private

    # Assumes @cutover_mutex is held.
    def cutover_without_lock(to)
      target = endpoint_for(to)
      raise PublishFailed.new("endpoint #{to} is not healthy", nil) unless target.healthy?

      previous = @preferred
      target.reactivate! if target.respond_to?(:retired?) && target.retired?
      @preferred = to
      bump { @stats[:cutovers] += 1 }
      retire_endpoint(previous) if @retire_on_cutover && previous != to
      start_backfill(to)
      @preferred
    end

    def find_record(business_id)
      @records_mutex.synchronize { @records[business_id] }
    end

    def build_endpoint(spec, name, arguments, max_length)
      return spec if spec.respond_to?(:start)

      Endpoint.new(name, spec, @queue_name, arguments, max_length,
                   buffer_capacity: @buffer_capacity, worker_count: @worker_count,
                   confirm_timeout: @confirm_timeout, submit_timeout: @submit_timeout,
                   durable: @durable, logger: @logger,
                   max_length_attribute: @max_length_attribute)
    end

    def endpoint_for(name)
      @endpoints.fetch(name) do
        raise ArgumentError, "unknown endpoint: #{name.inspect}"
      end
    end

    def peer_name(name)
      name == :primary ? :secondary : :primary
    end

    def deliver_to_preferred(record)
      failures = []

      # An endpoint that went away without an explicit cutover still has
      # in-flight confirmations the caller may need to audit; record them.
      preferred_endpoint = @endpoints[@preferred]
      unless preferred_endpoint.healthy?
        snapshot_retired(preferred_endpoint.name)
      end

      # A short publish must not queue behind a saturated preferred endpoint:
      # try the preferred endpoint without waiting, then the healthy peer.
      [@preferred, peer_name(@preferred)].uniq.each_with_index do |name, index|
        endpoint = @endpoints[name]
        next unless endpoint.accepting? && endpoint.healthy?

        next unless endpoint.submit(record, blocking: false) == :queued

        # The preferred endpoint gets only a short window so a blackholed
        # broker does not stall a publish that the peer could confirm.
        timeout = index.zero? ? [@confirm_timeout, @fast_fail_timeout].min : @confirm_timeout
        receipt = await_confirm(record, name, failures, timeout)
        return receipt if receipt
      end

      # Both buffers were full or unhealthy. Waiting for capacity on the
      # preferred endpoint is the last resort.
      endpoint = @endpoints[@preferred]
      if endpoint.accepting? && endpoint.healthy? &&
         endpoint.submit(record, blocking: true) == :queued
        receipt = await_confirm(record, endpoint.name, failures)
        return receipt if receipt
      end

      raise PublishFailed.new("no endpoint confirmed message #{record.business_id}: #{failures.join('; ')}",
                              record.business_id)
    end

    def await_confirm(record, name, failures, timeout = @confirm_timeout)
      started = Process.clock_gettime(Process::CLOCK_MONOTONIC)
      outcome = record.wait_for(name, timeout)
      elapsed_ms = (Process.clock_gettime(Process::CLOCK_MONOTONIC) - started) * 1000.0
      case outcome
      when :ack
        record_latency(name, elapsed_ms)
        Receipt.new(business_id: record.business_id, endpoint: name,
                    sequence: record.sequence_for(name),
                    attempts: record.attempts_for(name),
                    confirmed_at: Time.now)
      when :nack
        failures << "#{name} nacked"
        nil
      when :lost
        failures << "#{name} lost the publish"
        nil
      when :timeout
        failures << "#{name} did not confirm within #{timeout}s"
        nil
      else
        failures << "#{name} returned #{outcome.inspect}"
        nil
      end
    end

    def enqueue_peer(record, name)
      endpoint = @endpoints[name]
      return unless endpoint.accepting? && endpoint.healthy?

      result = endpoint.submit(record, blocking: false)
      return if result == :queued

      defer(name, record.business_id)
    end

    def defer(name, business_id)
      endpoint = @endpoints[name]
      @deferred_mutex.synchronize do
        set = (@deferred[name] ||= Set.new)
        return false if set.include?(business_id)
        return false unless endpoint.try_reserve_deferred

        set << business_id
        true
      end
    end

    # Removes a deferred entry and returns its buffer reservation.
    def undefer(name, business_id)
      removed = @deferred_mutex.synchronize do
        set = @deferred[name]
        set && set.delete?(business_id)
      end
      @endpoints[name].release_deferred_reservation if removed
      !!removed
    end

    def flush_deferred_for(name)
      @flush_mutex.synchronize do
        business_ids = @deferred_mutex.synchronize { (@deferred[name] || Set.new).to_a }
        next if business_ids.empty?

        endpoint = @endpoints[name]
        business_ids.each do |business_id|
          record = @records_mutex.synchronize { @records[business_id] }
          if record.nil? || record.fetched
            undefer(name, business_id)
            next
          end

          result = endpoint.submit(record, blocking: false, from_deferred: true)
          case result
          when :queued
            @deferred_mutex.synchronize { @deferred[name]&.delete(business_id) }
          when :full
            # reservation restored, retry when a slot frees up
          else
            # keep the reservation; retirement bookkeeping handles the rest
          end
        end
      end
    end

    def unregister(record)
      @records_mutex.synchronize do
        @records.delete(record.business_id) if @records[record.business_id].equal?(record)
      end
    end

    def register(record)
      @records_mutex.synchronize do
        if @records.size >= @registry_capacity
          now = record.created_at
          @records.delete_if do |_, existing|
            existing.fetched || (now - existing.created_at) > @record_ttl
          end
          if @records.size >= @registry_capacity
            raise RegistryFull, "confirmed-message registry is full (#{@registry_capacity})"
          end
        end
        raise DuplicateBusinessId, "duplicate business ID: #{record.business_id}" if @records.key?(record.business_id)

        @records[record.business_id] = record
      end
    end

    def detect_evictions(endpoint)
      return [] unless endpoint.healthy?
      return [] if endpoint.retired?

      # With consumers we cannot observe, a shortfall may be consumption
      # rather than eviction. Reconciliation targets queues whose contents
      # are delivered through this publisher's registry, so skip otherwise.
      if endpoint.respond_to?(:consumer_count) && endpoint.consumer_count.to_i > 0
        return []
      end

      outstanding = @records_mutex.synchronize do
        @records.values.select do |record|
          !record.fetched && record.present_on?(endpoint.name)
        end
      end
      return [] if outstanding.empty?

      depth = endpoint.depth || 0
      # Newest messages stay in the queue after drop-head eviction, so map
      # the shortfall onto the oldest copies.
      outstanding = outstanding.sort_by(&:created_at)
      missing = outstanding.size - depth
      return [] if missing <= 0

      outstanding.first(missing).map do |record|
        record.remove_present!(endpoint.name)
        bump { @stats[:evictions_detected] += 1 }
        record_retired_state(endpoint.name, record.business_id, :evicted)
        @on_eviction&.call(endpoint.name, record.business_id)
        [endpoint.name, record.business_id]
      end
    end

    # @return [Array<String>] business IDs that received a replacement copy
    def repair_missing_copies(_just_evicted = [])
      # A record whose every copy was evicted is repaired here. Endpoints
      # that just evicted a copy are not re-filled by the gap repair below.
      candidates = @records_mutex.synchronize do
        @records.values.select do |record|
          !record.fetched && record.confirmed_count > 0 && record.present_on.empty? &&
            !record.pending_anywhere?
        end
      end
      return [] if candidates.empty?

      repaired = []
      candidates.each do |record|
        target = repair_target
        break if target.nil?

        record.reset_pending!(target.name)
        result = target.submit(record, blocking: false)
        if result == :queued
          bump { @stats[:republished] += 1 }
          repaired << record.business_id
        else
          defer(target.name, record.business_id)
        end
      end
      repaired
    end

    # Restores a copy on an endpoint that is healthy, accepting and missing
    # the message after a network failure or nack. Retries are bounded so a
    # permanently failing endpoint cannot cause an endless republish loop.
    def repair_endpoint_gaps(just_evicted = [])
      max_attempts = 5
      settle_after = [@reconcile_interval * 2, 0.2].max
      now = Process.clock_gettime(Process::CLOCK_MONOTONIC)
      candidates = @records_mutex.synchronize do
        @records.values.select { |record| !record.fetched && record.confirmed_count > 0 }
      end

      @endpoints.each_value do |endpoint|
        next unless endpoint.healthy? && endpoint.accepting?
        next if endpoint.near_full?(@capacity_threshold)

        candidates.each do |record|
          next if just_evicted.include?(record.business_id)
          # give the first copy a chance to be confirmed before assuming it
          # is missing from this endpoint
          next if (now - record.created_at) < settle_after
          next if record.present_on?(endpoint.name)
          next if record.pending_anywhere?
          next if record.attempts_for(endpoint.name) >= max_attempts

          record.reset_pending!(endpoint.name)
          result = endpoint.submit(record, blocking: false)
          if result == :queued
            bump { @stats[:republished] += 1 }
          else
            defer(endpoint.name, record.business_id)
            break
          end
        end
      end
    end

    def repair_target
      [@preferred, peer_name(@preferred)]
        .map { |name| @endpoints[name] }
        .find { |endpoint| endpoint.healthy? && endpoint.accepting? && !endpoint.near_full? }
    end

    def backfill_loop(name, endpoint)
      until @stop
        break unless endpoint.accepting? && endpoint.healthy?

        batch = @records_mutex.synchronize do
          @records.values.select do |record|
            !record.fetched && !record.present_on?(name) && !record.pending_anywhere? &&
              record.attempts_for(name) < BACKFILL_ATTEMPTS
          end.sort_by(&:created_at)
        end
        break if batch.empty?

        progress = false
        batch.each do |record|
          break if @stop || !endpoint.accepting?

          if defer(name, record.business_id)
            progress = true
          else
            sleep 0.02
            break
          end
        end

        flush_deferred_for(name)
        break unless progress
        sleep 0.005
      end
    rescue StandardError => e
      @logger&.warn("dual publisher backfill for #{name} stopped: #{e.message}")
    end

    def sweep_records
      now = Process.clock_gettime(Process::CLOCK_MONOTONIC)
      @records_mutex.synchronize do
        @records.delete_if do |_, record|
          next false unless record.fetched || (now - record.created_at) > @record_ttl

          # Keep the business ID known while a queued or in-flight copy can
          # still reach a broker; a duplicate would otherwise be accepted
          # for the same ID and break exactly-once delivery.
          !record.pending_anywhere?
        end
      end
      @retired_mutex.synchronize do
        @retired.each_value do |bucket|
          bucket.delete_if { |_, entry| now - entry[:updated_at] > @retired_ttl }
        end
      end
    end

    def snapshot_retired(name)
      now = Process.clock_gettime(Process::CLOCK_MONOTONIC)
      records = @records_mutex.synchronize { @records.values }
      @retired_mutex.synchronize do
        bucket = (@retired[name] ||= {})
        records.each do |record|
          state = record.state_for(name)
          # A record may be confirmed on this endpoint and already have a
          # ledger entry that a later lost/timeout bookkeeping call moved
          # to a failure state. The confirmation always wins.
          next unless state == :pending || record.confirmed_on?(name)

          current = bucket[record.business_id]
          next if current && %i[fetched delivered].include?(current[:state])

          bucket[record.business_id] = {
            business_id: record.business_id,
            state: state == :pending ? :inflight : :confirmed,
            attempts: record.attempts_for(name),
            updated_at: now
          }
        end
        bucket.delete_if { |_, entry| now - entry[:updated_at] > @retired_ttl }
      end
    end

    def record_retired_state(name, business_id, state)
      now = Process.clock_gettime(Process::CLOCK_MONOTONIC)
      @retired_mutex.synchronize do
        buckets = name ? [@retired[name]].compact : @retired.values
        buckets.each do |bucket|
          entry = bucket[business_id]
          next if entry.nil?

          # Never downgrade an observed confirmation or delivery.
          next if %i[confirmed fetched delivered].include?(entry[:state]) &&
                  !%i[confirmed fetched delivered].include?(state)

          entry[:state] = state
          entry[:updated_at] = now
        end
      end
    end

    def update_retired_states(business_id, state)
      record_retired_state(nil, business_id, state)
    end

    def record_latency(name, elapsed_ms)
      @latency_mutex.synchronize do
        samples = (@latencies[name] ||= [])
        samples << elapsed_ms
        samples.shift while samples.size > 2_048
      end
    end

    def percentile(sorted, fraction)
      return nil if sorted.empty?

      index = ((sorted.size - 1) * fraction).round
      sorted[index]
    end

    def bump
      @stats_mutex.synchronize { yield }
    end

    def start_background
      @reconciler = Thread.new do
        until @stop
          sleep @reconcile_interval
          begin
            reconcile_once unless @stop
          rescue StandardError => e
            @logger&.warn("dual publisher reconciliation failed: #{e.message}")
          end
        end
      end

      @monitor = Thread.new do
        until @stop
          sleep @capacity_check_interval
          begin
            monitor_capacity unless @stop
          rescue StandardError => e
            @logger&.warn("dual publisher capacity monitor failed: #{e.message}")
          end
        end
      end
    end

    # Runs inline before each publish even when background threads are
    # disabled, so automatic cutover also works in single-threaded callers.
    def maybe_cut_over_before_publish
      return unless @auto_cutover

      @cutover_mutex.synchronize do
        current = @endpoints[@preferred]
        current.refresh_depth! if current.respond_to?(:refresh_depth!)
        return unless current.near_full?(@capacity_threshold)

        peer = @endpoints[peer_name(@preferred)]
        return unless peer.healthy? && peer.accepting? && !peer.near_full?(@capacity_threshold)

        cutover_without_lock(peer.name)
      end
    end

    def monitor_capacity
      max_buffer = 0
      @endpoints.each_value do |endpoint|
        endpoint.refresh_depth! if endpoint.respond_to?(:refresh_depth!)
        max_buffer = [max_buffer, endpoint.outstanding_count].max
      end
      bump { @stats[:max_buffer_observed] = [@stats[:max_buffer_observed], max_buffer].max }

      return unless @auto_cutover

      current = @endpoints[@preferred]
      return unless current.near_full?(@capacity_threshold)

      peer = @endpoints[peer_name(@preferred)]
      return unless peer.healthy? && peer.accepting? && !peer.near_full?(@capacity_threshold)

      @cutover_mutex.synchronize { cutover_without_lock(peer.name) }
    end
  end
end
