-- Roll back the v8 columns and auxiliary tables. The v7 que_jobs rows (and
-- their finished/cancelled state) are preserved. Do not roll back while either
-- store is still serving traffic, because without the ledger the cross-store
-- exactly-once guarantee no longer holds.
DROP TABLE IF EXISTS public.que_job_cancellations;
DROP TABLE IF EXISTS public.que_job_runs;
DROP TABLE IF EXISTS public.que_job_ledger;

DROP INDEX IF EXISTS public.que_jobs_idempotency_key_idx;
DROP INDEX IF EXISTS public.que_jobs_idempotency_uniq_idx;

ALTER TABLE public.que_jobs
  DROP CONSTRAINT IF EXISTS que_jobs_packaging_valid,
  DROP COLUMN IF EXISTS fence_epoch,
  DROP COLUMN IF EXISTS args_digest,
  DROP COLUMN IF EXISTS packaging,
  DROP COLUMN IF EXISTS idempotency_key;

COMMENT ON TABLE public.que_jobs IS '7';
