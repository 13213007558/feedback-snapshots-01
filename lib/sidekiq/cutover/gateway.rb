# frozen_string_literal: true

require "securerandom"
require "json"
require "timeout"

module Sidekiq
  module Cutover
    # The online queue entry for batch uploads during a Redis cutover.
    #
    # Every submission is expanded into one prepared Sidekiq payload per input
    # position. Client middleware runs per position exactly like
    # {Sidekiq::Client#push_bulk}; a middleware stop leaves that position as a
    # filtered receipt (nil JID) instead of removing it from the result array.
    # The payload hashes handed to the Redis pipeline are the same objects the
    # receipts reference, so a receipt JID is always the JID stored in the
    # queue record at that position.
    #
    # A logical batch is routed to one backend for all attempts. A delivery
    # that times out after the pipeline ran is retried with the identical
    # payloads and JIDs; consumers must deduplicate on the JID (the pressure
    # workers do) to keep the business effect exactly once.
    class Gateway
      DEFAULT_BATCH_SIZE = 1000
      DEFAULT_MAX_ATTEMPTS = 2

      attr_reader :router, :faults, :routing_file, :logger, :config, :chain

      # @param old_pool [ConnectionPool] pool for the original Redis
      # @param new_pool [ConnectionPool] pool for the new Redis
      # @param config [Sidekiq::Config] Sidekiq configuration used for clients
      # @param chain [Sidekiq::Middleware::Chain] client middleware chain
      # @param router [Sidekiq::Cutover::Router] routing policy
      # @param faults [Sidekiq::Cutover::FaultPlan] optional fault injection
      # @param routing_file [String] optional JSON file read by {#reload!}
      # @param jid_generator [#call] callable(batch_id, position) -> jid
      # @param client_factory [#call] test seam: callable(backend) -> client-like
      def initialize(old_pool:, new_pool:, config: nil, chain: nil, router: nil,
                     faults: nil, routing_file: nil, logger: nil, jid_generator: nil,
                     client_factory: nil, backoff_seconds: 0.05)
        raise ArgumentError, "old_pool is required" if old_pool.nil?
        raise ArgumentError, "new_pool is required" if new_pool.nil?

        @pools = {old: old_pool, new: new_pool}
        @config = config
        @chain = chain || @config&.client_middleware || Sidekiq.default_configuration.client_middleware
        @router = router || Router.new(mode: :old)
        @faults = faults
        @routing_file = routing_file
        @logger = logger
        @jid_generator = jid_generator || ->(_batch_id, _position) { SecureRandom.hex(12) }
        @client_factory = client_factory || ->(backend) {
          Sidekiq::Client.new(config: @config || Sidekiq.default_configuration, pool: @pools[backend], chain: @chain)
        }
        @backoff_seconds = backoff_seconds
        @clients = {}
        @clients_mutex = Mutex.new
      end

      # Atomically reload the routing entry. With a routing file configured and
      # no explicit mode, the file contents ({"mode": "split"}) are read.
      # Calling this concurrently with submissions is safe: the router swaps
      # an immutable policy under a mutex and in-flight batches stay pinned to
      # the backend they selected.
      def reload!(mode: nil)
        if mode.nil? && @routing_file && File.file?(@routing_file)
          data = JSON.parse(File.read(@routing_file))
          mode = data["mode"] || data[:mode]
        end

        policy = @router.reload!(mode: mode)
        @logger&.info { "Sidekiq::Cutover gateway reloaded generation=#{policy.generation} mode=#{policy.mode}" }
        policy
      rescue JSON::ParserError => ex
        raise Error, "invalid routing file #{@routing_file}: #{ex.message}"
      end

      alias_method :switch!, :reload!

      def active_mode
        @router.mode
      end

      # Submit one job with the same shape as {Sidekiq::Client#push}:
      #   gateway.push("class" => "UploadJob", "args" => [business_hash], "queue" => "uploads")
      # Returns a {Receipt}; a middleware-filtered job returns a filtered
      # receipt so callers keep positional alignment.
      def push(item, backend: nil, batch_id: nil)
        raise ArgumentError, "item must be a Hash" unless item.is_a?(Hash)
        job_args = item["args"]
        raise ArgumentError, "Job args must be an Array" unless job_args.is_a?(Array)

        batch_id ||= "single-#{SecureRandom.hex(10)}"
        result = submit_batch(
          descriptor: item,
          job_arguments: [job_args],
          batch_id: batch_id,
          routing_kind: :single,
          backend_override: backend,
          max_attempts: 1,
          batch_size: 1
        )
        result.receipts.fetch(0)
      end

      # Submit a batch with the same shape as {Sidekiq::Client#push_bulk}:
      #   gateway.push_bulk("class" => UploadJob, "args" => [[row1], [row2]], "queue" => "uploads")
      # Returns a {BatchReceipt} with exactly one receipt per input argument.
      def push_bulk(items, backend: nil, batch_id: nil, max_attempts: DEFAULT_MAX_ATTEMPTS,
                    batch_size: DEFAULT_BATCH_SIZE, on_filter: nil)
        raise ArgumentError, "items must be a Hash" unless items.is_a?(Hash)
        arguments = items["args"]
        raise ArgumentError, "Bulk arguments must be an Array of Arrays" unless arguments.is_a?(Array)

        batch_id ||= "batch-#{SecureRandom.hex(10)}"
        submit_batch(
          descriptor: items,
          job_arguments: arguments,
          batch_id: batch_id,
          routing_kind: :batch,
          backend_override: backend,
          max_attempts: max_attempts,
          batch_size: batch_size,
          on_filter: on_filter
        )
      end

      private

      def submit_batch(descriptor:, job_arguments:, batch_id:, routing_kind:,
                        backend_override:, max_attempts:, batch_size:, on_filter: nil)
        klass = descriptor["class"]
        queue = descriptor["queue"]
        raise ArgumentError, "Job must include a valid queue name" if queue.nil? || queue.to_s.empty?
        raise ArgumentError, "batch_size must be positive" unless batch_size.is_a?(Integer) && batch_size > 0
        raise ArgumentError, "max_attempts must be positive" unless max_attempts.is_a?(Integer) && max_attempts > 0

        backend = resolve_backend(backend_override, routing_kind)
        pool = @pools[backend]
        client = client_for(backend)
        normed = normalize_template(client, descriptor)
        verify_json = client.respond_to?(:verify_json)

        prepared_payloads = []
        position_jids = Array.new(job_arguments.size)

        prep_started = Process.clock_gettime(Process::CLOCK_MONOTONIC)
        job_arguments.each_with_index do |job_args, position|
          unless job_args.is_a?(Array)
            raise ArgumentError, "Bulk arguments must be an Array of Arrays: #{job_args.inspect}"
          end

          jid = @jid_generator.call(batch_id, position).to_s
          copy = normed.merge("args" => job_args, "jid" => jid)
          prepared = @chain.invoke(klass, copy, copy["queue"], pool) do
            client.verify_json(copy) if verify_json
            copy
          end

          if prepared.nil? || prepared == false
            on_filter&.call(position, job_args)
            position_jids[position] = nil
          else
            position_jids[position] = prepared["jid"] || jid
            prepared_payloads << prepared
          end
        end

        payloads = prepared_payloads
        prepare_ms = ((Process.clock_gettime(Process::CLOCK_MONOTONIC) - prep_started) * 1000).round(2)
        delivery_started = Process.clock_gettime(Process::CLOCK_MONOTONIC)
        started_at = delivery_started
        attempts = 0
        timed_out = false
        deliveries = 0

        loop do
          attempts += 1
          begin
            @faults&.inject(point: :before_delivery, batch_id: batch_id, attempt: attempts)

            payloads.each_slice(batch_size) do |chunk|
              client.push_prepared(chunk)
              deliveries += 1
            end

            @faults&.inject(point: :after_delivery, batch_id: batch_id, attempt: attempts)
            break
          rescue DeliveryTimeout => ex
            timed_out = true
            raise DeliveryError.new(
              "batch #{batch_id} timed out after #{attempts} attempt(s): #{ex.message}", cause: ex
            ) if attempts >= max_attempts

            sleep(@backoff_seconds * attempts)
          rescue RedisClient::Error, Timeout::Error => ex
            timed_out ||= ex.is_a?(Timeout::Error)
            raise DeliveryError.new(
              "batch #{batch_id} failed after #{attempts} attempt(s): #{ex.message}", cause: ex
            ) if attempts >= max_attempts

            sleep(@backoff_seconds * attempts)
          end
        end

        duration_ms = ((Process.clock_gettime(Process::CLOCK_MONOTONIC) - started_at) * 1000).round(2)
        delivery_ms = duration_ms
        queue_name = queue.to_s
        # Rich Receipt objects are materialized lazily by BatchReceipt; the
        # positional JID array (nil gaps for filtered slots) is the hot result.
        timing = {prepare_ms: prepare_ms, deliver_ms: delivery_ms,
                  total_ms: (prepare_ms + delivery_ms).round(2),
                  positions: job_arguments.size, enqueued: payloads.size, chunks: deliveries,
                  receipts: "lazy"}

        BatchReceipt.new(
          batch_id: batch_id, queue: queue_name, jids: position_jids, backend: backend,
          attempts: attempts, timed_out: timed_out, duration_ms: duration_ms,
          mode: @router.mode, deliveries: deliveries, timing: timing
        )
      end

      def normalize_template(client, descriptor)
        if client.respond_to?(:normalize_item)
          client.normalize_item(descriptor.dup)
        else
          descriptor.dup
        end
      end

      def resolve_backend(override, kind)
        return override.to_sym if override
        @router.backend_for(kind)
      end

      def client_for(backend)
        @clients_mutex.synchronize do
          @clients[backend] ||= @client_factory.call(backend)
        end
      end
    end
  end
end
