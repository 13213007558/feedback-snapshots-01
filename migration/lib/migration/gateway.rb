# frozen_string_literal: true

require 'json'
require_relative 'packaging'
require_relative 'fencer'
require_relative 'store_worker'

module Migration
  # The enqueue entry point. During the migration every legitimate request is
  # written to BOTH stores, in each packaging, and gets back an unambiguous
  # receipt. Each store has one persistent worker thread (and one reused
  # connection); the two stores run concurrently so a dual-write costs roughly
  # the slower store's round-trip rather than the sum of both.
  class Gateway
    attr_reader :fencer

    def initialize(stores:)
      @stores = stores
      @fencer = Fencer.new(stores: stores)
      @workers = stores.each_with_object({}) { |s, h| h[s.name] = StoreWorker.new(s) }
    end

    def shutdown
      @workers.each_value(&:shutdown)
    end

    def worker_named(name)
      @workers.fetch(name.to_s)
    end

    # Enqueue an ActiveJob payload hash (as produced by job.serialize).
    #
    # mode:
    #   :dual  - write both packages to both stores (migration default)
    #   :old   - write only the legacy package to the old store (pre-cutover)
    #   :new   - write only the new package to the new store (post-cutover)
    def enqueue(payload, mode: :dual, queue: nil, priority: nil, run_at: nil)
      key = payload.fetch('job_id')
      queue ||= payload.fetch('queue_name', 'default')
      priority ||= payload['priority'] || 100
      digest = Packaging.args_digest(payload)

      start = monotonic

      # Register the authoritative ledger row first, on the deterministic owner.
      # This is the cheap cross-store point of serialization; the row inserts
      # below then cannot create divergent lifecycles.
      ledger = @fencer.register(idempotency_key: key, args_digest: digest)

      build = ->(packaging) do
        Packaging.build_row(
          payload,
          packaging: packaging,
          queue: queue,
          priority: priority,
          run_at: run_at,
        )
      end

      pair = [build.call(Packaging::LEGACY), build.call(Packaging::NEW)]

      writes =
        case mode
        when :dual
          # Fan out to both persistent store workers and join. Each worker
          # writes both packages in one transaction (one fsync); the two stores
          # proceed in parallel so only the slower round-trip counts.
          old_future = dispatch('old') { |store| store.insert_job_pair(*pair) }
          new_result = worker_named('new').call { |store| store.insert_job_pair(*pair) }
          old_future.value + new_result
        when :old
          worker_named('old').call { |store| [store.insert_job(pair.first)] }
        when :new
          worker_named('new').call { |store| [store.insert_job(pair.last)] }
        else
          raise ArgumentError, "unknown mode #{mode.inspect}"
        end

      elapsed_ms = (monotonic - start) * 1000.0

      failures = writes.select { |w| w[:error] }
      unless failures.empty?
        raise PartialWrite,
              "enqueue #{key} failed on #{failures.map { |f| f[:store] }.join(', ')}: " \
              "#{failures.map { |f| f[:error] }.join('; ')}"
      end

      Receipt.new(
        idempotency_key: key,
        mode: mode,
        writes: writes,
        args_digest: digest,
        ledger_owner: ledger[:owner],
        elapsed_ms: elapsed_ms,
      )
    end

    # Single-store reference path used for the p95 baseline: one ledger
    # registration and one physical write, executed inline on the calling
    # thread. The dual path adds a second store whose round-trip runs in
    # parallel, so this is the honest pre-cutover cost.
    def enqueue_single(payload, store_name:, packaging:)
      start = monotonic
      @fencer.register(
        idempotency_key: payload.fetch('job_id'),
        args_digest: Packaging.args_digest(payload),
      )
      row = Packaging.build_row(
        payload,
        packaging: packaging,
        queue: payload.fetch('queue_name', 'default'),
        priority: payload['priority'] || 100,
        run_at: nil,
      )
      write =
        worker_named(store_name).call do |store|
          store.insert_job(row)
        end
      elapsed_ms = (monotonic - start) * 1000.0
      Receipt.new(
        idempotency_key: payload.fetch('job_id'),
        mode: :single,
        writes: [write],
        args_digest: Packaging.args_digest(payload),
        ledger_owner: nil,
        elapsed_ms: elapsed_ms,
      )
    end

    def store_named(name)
      @stores.find { |s| s.name == name.to_s } or
        raise ArgumentError, "no store named #{name.inspect}"
    end

    # Hand work to a store worker from a separate caller thread so two stores
    # can run in parallel; the future is joined by the enqueue caller. PG
    # errors are normalised into receipt error hashes to match the receipt
    # contract rather than propagating.
    def dispatch(store_name)
      Thread.new do
        Thread.current.report_on_exception = false
        begin
          worker_named(store_name).call { |store| yield(store) }
        rescue PG::Error => e
          [{ store: store_name, error: "#{e.class}: #{e.message}" }]
        end
      end
    end

    if Process.respond_to?(:clock_gettime)
      def monotonic
        Process.clock_gettime(Process::CLOCK_MONOTONIC)
      end
    else
      def monotonic
        Time.now.to_f
      end
    end

    class PartialWrite < StandardError; end

    class Receipt
      attr_reader :idempotency_key, :mode, :writes, :args_digest, :ledger_owner, :elapsed_ms

      def initialize(idempotency_key:, mode:, writes:, args_digest:, ledger_owner:, elapsed_ms:)
        @idempotency_key = idempotency_key
        @mode = mode
        @writes = writes
        @args_digest = args_digest
        @ledger_owner = ledger_owner
        @elapsed_ms = elapsed_ms
      end

      def accepted?
        writes.none? { |w| w[:error] } && !writes.empty?
      end

      def to_h
        {
          idempotency_key: idempotency_key,
          accepted: accepted?,
          mode: mode,
          ledger_owner: ledger_owner,
          writes: writes,
          args_digest: args_digest,
          elapsed_ms: elapsed_ms.round(3),
        }
      end

      def to_json(*a)
        JSON.generate(to_h, *a)
      end
    end
  end
end
