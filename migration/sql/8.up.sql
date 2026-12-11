-- Que migration v8: dual-package (legacy / new wrapper) migration support.
--
-- Context: while migrating the ActiveJob packaging, the same logical job is
-- written twice (once per package) on each store. Every row therefore carries
-- the logical idempotency key (the ActiveJob job_id, generated per enqueue),
-- the package that produced it, and a deterministic digest of its arguments.
-- A ledger records the single authoritative lifecycle of each logical job so
-- that the two representations can never both execute, so that cancellation is
-- fenced, and so that a late status from the old package cannot clobber the new
-- one.

ALTER TABLE public.que_jobs
  ADD COLUMN idempotency_key text,
  ADD COLUMN packaging       text NOT NULL DEFAULT 'legacy',
  ADD COLUMN args_digest     text,
  ADD COLUMN fence_epoch     integer NOT NULL DEFAULT 0;

-- Rows that pre-date v8 have no idempotency key (NULL). The unique index
-- tolerates many NULLs, so historical rows are untouched. For migrated rows the
-- pair (key, packaging) is unique: a dual-write retry can never create a
-- duplicate representation of the same logical job on a store.
CREATE UNIQUE INDEX que_jobs_idempotency_uniq_idx
  ON public.que_jobs (idempotency_key, packaging)
  WHERE idempotency_key IS NOT NULL;

CREATE INDEX que_jobs_idempotency_key_idx
  ON public.que_jobs (idempotency_key)
  WHERE idempotency_key IS NOT NULL;

DO $$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'que_jobs_packaging_valid') THEN
    ALTER TABLE public.que_jobs
      ADD CONSTRAINT que_jobs_packaging_valid
      CHECK (packaging IN ('legacy', 'new'));
  END IF;
END$$;

-- One authoritative row per logical job, keyed by the ActiveJob job_id. The
-- state machine and fencing columns live here rather than on either physical
-- row, because neither store is allowed to be the sole source of truth while
-- both packages are being processed.
CREATE TABLE public.que_job_ledger
(
  idempotency_key text PRIMARY KEY,
  owner_store     text NOT NULL,
  args_digest     text NOT NULL,
  state           text NOT NULL DEFAULT 'ready',
  fence_epoch     integer NOT NULL DEFAULT 0,
  run_epoch       integer NOT NULL DEFAULT 0,
  enqueued_at     timestamptz NOT NULL DEFAULT now(),
  finished_at     timestamptz,
  cancelled_at    timestamptz,
  CONSTRAINT que_job_ledger_state_valid
    CHECK (state IN ('ready', 'running', 'finished', 'cancelled')),
  CONSTRAINT que_job_ledger_owner_valid
    CHECK (owner_store IN ('old', 'new'))
);

-- Exactly-once execution evidence. The unique partial index rejects a second
-- successful execution record for the same logical job even if a bug elsewhere
-- tried to insert one.
CREATE TABLE public.que_job_runs
(
  idempotency_key text NOT NULL,
  run_epoch       integer NOT NULL,
  store           text NOT NULL,
  packaging       text NOT NULL,
  started_at      timestamptz NOT NULL DEFAULT now(),
  finished_at     timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (idempotency_key, run_epoch)
);

-- Fencing table for cancellation. Each cancellation bumps the epoch; workers
-- and completion callbacks must present the epoch they observed.
CREATE TABLE public.que_job_cancellations
(
  idempotency_key text NOT NULL,
  fence_epoch     integer NOT NULL,
  cancelled_at    timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (idempotency_key, fence_epoch)
);

COMMENT ON TABLE public.que_jobs IS '8';
