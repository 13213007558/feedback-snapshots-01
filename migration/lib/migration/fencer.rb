# frozen_string_literal: true
require "zlib"

require 'json'

module Migration
  # Cross-store fencing. The ledger is the single authoritative lifecycle for a
  # logical job (keyed by the ActiveJob job_id). Because the same logical job is
  # represented on two stores and in two packages, all state changes are
  # compare-and-swap operations here rather than blind UPDATE/DELETEs:
  #
  #   * two representations cannot both run (claim CAS),
  #   * a cancellation carries a monotonic fence epoch, so a stale status from
  #     the old package cannot undo it,
  #   * a late completion from the old package cannot delete the new one.
  class Fencer
    def initialize(stores:)
      @stores = stores.each_with_object({}) { |s, h| h[s.name] = s }
    end

    def store_named(name)
      @stores.fetch(name)
    end

    # Deterministic ownership: a given logical job always fences on the same
    # store, so two workers racing on the two representations serialize through
    # one row instead of split-brain across instances.
    def owner_name_for(idempotency_key)
      names = @stores.keys.sort
      names[Zlib.crc32(idempotency_key) % names.length]
    end

    # Register the logical job idempotently on its owner store. Called during
    # the dual-write, inside the enqueue path. The args_digest is a guard: a
    # collision where some other job reuses a key with different parameters is
    # rejected loudly instead of being silently treated as a duplicate.
    def register(idempotency_key:, args_digest:)
      owner = store_named(owner_name_for(idempotency_key))
      result =
        owner.exec(
          <<~SQL,
            INSERT INTO public.que_job_ledger
              (idempotency_key, owner_store, args_digest, state, fence_epoch, run_epoch)
            VALUES
              ($1::text, $2::text, $3::text, 'ready', 0, 0)
            ON CONFLICT (idempotency_key) DO NOTHING
            RETURNING state, args_digest
          SQL
          [idempotency_key, owner.name, args_digest],
        )

      return { registered: true, owner: owner.name } if result.ntuples == 1

      existing =
        owner.exec(
          'SELECT state, args_digest FROM public.que_job_ledger WHERE idempotency_key = $1',
          [idempotency_key],
        ).first

      if existing['args_digest'] != args_digest
        raise MismatchedArguments,
              "idempotency key #{idempotency_key} reused with different arguments " \
              "(existing #{existing['args_digest']}, got #{args_digest})"
      end

      { registered: false, owner: owner.name, state: existing['state'] }
    end

    # Attempt to become the single execution of this logical job. Returns the
    # fenced run context (with the epoch observed) or nil if another
    # representation already owns the execution or the job was cancelled.
    def claim(idempotency_key:, store:, packaging:)
      owner_name = owner_name_for(idempotency_key)
      owner = store_named(owner_name)

      result =
        owner.exec(
          <<~SQL,
            UPDATE public.que_job_ledger
            SET state = 'running',
                run_epoch = run_epoch + 1,
                finished_at = NULL,
                cancelled_at = NULL
            WHERE idempotency_key = $1
              AND state IN ('ready')
            RETURNING idempotency_key, fence_epoch, run_epoch, args_digest
          SQL
          [idempotency_key],
        )

      return nil if result.ntuples.zero?

      tuple = result.first
      {
        idempotency_key: tuple['idempotency_key'],
        fence_epoch: tuple['fence_epoch'].to_i,
        run_epoch: tuple['run_epoch'].to_i,
        args_digest: tuple['args_digest'],
        owner: owner_name,
        store: store,
        packaging: packaging,
      }
    end

    # True only if the worker's observed epoch still matches the ledger. A
    # cancellation (or any later fence) bumps the epoch, so an in-flight worker
    # that fences before completing will refuse to finish.
    def still_valid?(context)
      owner = store_named(context.fetch(:owner))
      result =
        owner.exec(
          <<~SQL,
            SELECT fence_epoch, state
            FROM public.que_job_ledger
            WHERE idempotency_key = $1
          SQL
          [context.fetch(:idempotency_key)],
        ).first
      result &&
        result['fence_epoch'].to_i == context.fetch(:fence_epoch) &&
        result['state'] == 'running'
    end

    # Complete exactly once. The run_epoch in the context must match the ledger;
    # a stale old-package completion (older epoch) affects zero rows and cannot
    # delete or overwrite the newer representation's outcome.
    def complete(context)
      owner = store_named(context.fetch(:owner))
      owner.transaction do |conn|
        locked =
          conn.async_exec_params(
            <<~SQL,
              SELECT state, fence_epoch, run_epoch
              FROM public.que_job_ledger
              WHERE idempotency_key = $1
              FOR UPDATE
            SQL
            [context.fetch(:idempotency_key)],
          ).first

        return { completed: false, reason: 'missing' } unless locked
        return { completed: false, reason: 'cancelled' } if locked['state'] == 'cancelled'

        if locked['fence_epoch'].to_i != context.fetch(:fence_epoch) ||
           locked['run_epoch'].to_i != context.fetch(:run_epoch)
          # A newer fence exists: this is a late status from an old epoch and
          # must not change anything.
          return { completed: false, reason: 'stale_epoch' }
        end

        conn.async_exec_params(
          <<~SQL,
            UPDATE public.que_job_ledger
            SET state = 'finished', finished_at = now()
            WHERE idempotency_key = $1 AND run_epoch = $2
          SQL
          [context.fetch(:idempotency_key), context.fetch(:run_epoch)],
        )

        conn.async_exec_params(
          <<~SQL,
            INSERT INTO public.que_job_runs
              (idempotency_key, run_epoch, store, packaging)
            VALUES ($1, $2, $3, $4)
            ON CONFLICT (idempotency_key, run_epoch) DO NOTHING
          SQL
          [
            context.fetch(:idempotency_key),
            context.fetch(:run_epoch),
            context.fetch(:store),
            context.fetch(:packaging),
          ],
        )

        { completed: true }
      end
    end

    # Cancel with an explicit fence. The ledger only transitions out of
    # ready/running (never out of a terminal finished state), records the new
    # epoch, and writes the cancellation audit row. Returns the new epoch so the
    # caller can mark the physical rows with that exact epoch.
    def cancel(idempotency_key)
      owner = store_named(owner_name_for(idempotency_key))
      owner.transaction do |conn|
        locked =
          conn.async_exec_params(
            <<~SQL,
              SELECT state, fence_epoch
              FROM public.que_job_ledger
              WHERE idempotency_key = $1
              FOR UPDATE
            SQL
            [idempotency_key],
          ).first

        return { cancelled: false, reason: 'missing' } unless locked
        return { cancelled: false, reason: 'already_finished' } if locked['state'] == 'finished'

        next_epoch = locked['fence_epoch'].to_i + 1

        conn.async_exec_params(
          <<~SQL,
            UPDATE public.que_job_ledger
            SET state = 'cancelled',
                fence_epoch = $2,
                cancelled_at = now()
            WHERE idempotency_key = $1
          SQL
          [idempotency_key, next_epoch],
        )

        conn.async_exec_params(
          <<~SQL,
            INSERT INTO public.que_job_cancellations
              (idempotency_key, fence_epoch)
            VALUES ($1, $2)
            ON CONFLICT (idempotency_key, fence_epoch) DO NOTHING
          SQL
          [idempotency_key, next_epoch],
        )

        { cancelled: true, fence_epoch: next_epoch }
      end
    end

    def state_of(idempotency_key)
      owner = store_named(owner_name_for(idempotency_key))
      owner
        .exec(
          'SELECT state, fence_epoch, run_epoch FROM public.que_job_ledger WHERE idempotency_key = $1',
          [idempotency_key],
        )
        .first
    end

    # The representation that won the claim and therefore owns the single
    # execution, recorded as evidence when the run completes.
    def winning_representation(idempotency_key)
      owner = store_named(owner_name_for(idempotency_key))
      owner
        .exec(
          <<~SQL,
            SELECT store, packaging
            FROM public.que_job_runs
            WHERE idempotency_key = $1
            ORDER BY run_epoch DESC
            LIMIT 1
          SQL
          [idempotency_key],
        )
        .first
    end

    class MismatchedArguments < StandardError; end
  end
end
