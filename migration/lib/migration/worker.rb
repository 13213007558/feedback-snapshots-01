# frozen_string_literal: true

require 'json'
require_relative 'packaging'
require_relative 'fencer'

module Migration
  # Drains both stores concurrently while guaranteeing exactly-once logical
  # execution. Each store is polled with SELECT ... FOR UPDATE SKIP LOCKED, so
  # several worker processes (three in production) never pick the same physical
  # row. Before any business logic runs, the worker claims the ledger row; the
  # claim is a compare-and-swap, so the second representation of the same
  # logical job loses and is suppressed rather than executed.
  class Worker
    POLL_SQL = <<~SQL
      SELECT id, queue, priority, run_at, job_class, args, kwargs, data,
             idempotency_key, packaging, args_digest, fence_epoch,
             job_schema_version
      FROM public.que_jobs
      WHERE finished_at IS NULL
        AND expired_at IS NULL
        AND run_at <= now()
      ORDER BY priority ASC, run_at ASC, id ASC
      LIMIT $1
      FOR UPDATE SKIP LOCKED
    SQL

    def initialize(stores:, fencer:, executor:, poll_batch: 20, idle_sleep: 0.05)
      @stores = stores
      @fencer = fencer
      @executor = executor
      @poll_batch = poll_batch
      @idle_sleep = idle_sleep
      @stopping = false
      @stats = Stats.new
    end

    attr_reader :stats

    def stop
      @stopping = true
    end

    def run
      until @stopping
        drained_any = @stores.map { |store| drain_store(store) }.any?
        sleep @idle_sleep unless drained_any
      end
    end

    # Process everything currently available on one store once. Used by tests
    # for deterministic, single-pass draining.
    def drain_store(store)
      handled = false
      loop do
        rows = store.exec(POLL_SQL, [@poll_batch])
        break if rows.ntuples.zero?

        rows.each do |row|
          process_row(store, row)
          handled = true
          break if @stopping
        end
        break if @stopping
      end
      handled
    end

    def drain_all
      @stores.map { |store| drain_store(store) }.any?
    end

    private

    def process_row(store, row)
      key = Packaging.idempotency_key(row)
      logical = Packaging.logical_job(row)

      # The ledger may not exist if the row was enqueued directly (single-store
      # mode) without a dual-write. Register it defensively using the digest on
      # the row so ownership still converges deterministically.
      @fencer.register(idempotency_key: key, args_digest: row['args_digest'])

      context =
        @fencer.claim(
          idempotency_key: key,
          store: store.name,
          packaging: row['packaging'],
        )

      if context.nil?
        # Another representation already owns execution, or it was cancelled.
        # Keep this physical row consistent without running business logic:
        # mark it finished (never delete), carrying the current fence epoch.
        suppress_duplicate(store, row, key)
        @stats.duplicates += 1
        return
      end

      # Verify the argument digest on the representation we are about to run.
      # A parameter mismatch must never be treated as the same job.
      if context[:args_digest] != row['args_digest']
        raise Fencer::MismatchedArguments,
              "digest mismatch on #{key}: ledger=#{context[:args_digest]} row=#{row['args_digest']}"
      end

      begin
        result = @executor.call(logical, context)
      rescue StandardError => e
        release_claim(context)
        @stats.errors += 1
        raise e
      end

      # Fence before completing: a cancellation that landed while the job was
      # running bumps the epoch, so this completion must not take effect.
      unless @fencer.still_valid?(context)
        mark_row_cancelled(store, row, key)
        @stats.suppressed_after_cancel += 1
        return
      end

      completion = @fencer.complete(context)

      if completion[:completed]
        finish_row(store, row, key, context)
        @stats.executions += 1
        @stats.record_run(logical)
      else
        # Stale epoch / cancelled: a late old-package status must not delete
        # the newer representation. Leave both physical rows in place and just
        # align their state.
        mark_row_cancelled(store, row, key)
        @stats.duplicates += 1
      end

      result
    end

    # Mark a duplicate representation as resolved WITHOUT running it. Only the
    # single representation that actually won the claim (recorded in
    # que_job_runs) is ever marked finished; every other representation is
    # expired, so a logical job has exactly one finished physical row even when
    # both stores and both packages are drained. Nothing is ever deleted.
    def suppress_duplicate(store, row, key)
      state = @fencer.state_of(key)
      epoch = state ? state['fence_epoch'].to_i : 0
      winner = @fencer.winning_representation(key)

      winner_matches =
        winner &&
          winner['store'] == store.name &&
          winner['packaging'] == row['packaging']

      if state && state['state'] == 'finished' && winner_matches
        store.exec(
          <<~SQL,
            UPDATE public.que_jobs
            SET finished_at = now(),
                fence_epoch = $2
            WHERE id = $1 AND idempotency_key = $3
          SQL
          [row['id'], epoch, key],
        )
      else
        mark_row_cancelled(store, row, key)
      end
    end

    def finish_row(store, row, key, context)
      store.exec(
        <<~SQL,
          UPDATE public.que_jobs
          SET finished_at = now(),
              fence_epoch = $2
          WHERE id = $1
            AND idempotency_key = $3
            AND fence_epoch <= $2
        SQL
        [row['id'], context[:fence_epoch], key],
      )
    end

    # Cancellation is keyed to the logical job and carries the fence epoch.
    # Only rows still pending are transitioned; already-finished rows are
    # untouched, and nothing is ever deleted by a status update.
    def mark_row_cancelled(store, row, key)
      state = @fencer.state_of(key)
      epoch = state ? state['fence_epoch'].to_i : row['fence_epoch'].to_i
      store.exec(
        <<~SQL,
          UPDATE public.que_jobs
          SET expired_at = now(),
              fence_epoch = $2
          WHERE id = $1
            AND idempotency_key = $3
            AND finished_at IS NULL
        SQL
        [row['id'], epoch, key],
      )
    end

    # On a business error, hand the claim back so the job remains retryable.
    def release_claim(context)
      owner = @fencer.store_named(context.fetch(:owner))
      owner.exec(
        <<~SQL,
          UPDATE public.que_job_ledger
          SET state = 'ready'
          WHERE idempotency_key = $1 AND state = 'running' AND run_epoch = $2
        SQL
        [context.fetch(:idempotency_key), context.fetch(:run_epoch)],
      )
    end

    class Stats
      attr_accessor :executions, :duplicates, :errors, :suppressed_after_cancel
      attr_reader :executed_keys

      def initialize
        @executions = 0
        @duplicates = 0
        @errors = 0
        @suppressed_after_cancel = 0
        @executed_keys = []
      end

      def record_run(logical)
        @executed_keys << logical.fetch('job_id')
      end

      def to_h
        {
          executions: executions,
          duplicates: duplicates,
          errors: errors,
          suppressed_after_cancel: suppressed_after_cancel,
          executed_keys: executed_keys,
        }
      end
    end
  end
end
