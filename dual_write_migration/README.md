# Dual-target Psycopg COPY writer for a two-database migration

Acquisition data is streamed into PostgreSQL in segments with Psycopg
`COPY`. During a migration, **two real databases receive the same stream in
parallel**:

| target  | timestamp column        | payload column                  | COPY format |
|---------|-------------------------|---------------------------------|-------------|
| legacy  | `timestamp(3)` (ms)     | permissive `bytea`              | text        |
| staging | `timestamp(6)` (µs)     | strict binary `bytea` + `CHECK` | binary      |

Both ends must reconcile the **same batch by `business_seq`**, each preserving
fields at the precision it supports.

## The incident this reproduces and fixes

One segment was rejected by the new (staging) end while the legacy end stored
it successfully. On retry, the **next** segment's receipt was booked against
the retry slot, so the retry looked acknowledged while its real owner was
never confirmed.

Root cause: in-flight work was identified by its *position in a retry queue*,
which is reused. The fix identifies every segment by an **immutable
`segment_id` that never changes on retry** (`Segment.next_attempt` keeps the
id and only bumps `attempt`). The `SegmentLedger`:

- keys all state and receipts on `segment_id`;
- refuses receipts for unknown ids;
- rejects stale receipts whose `attempt` no longer matches the in-flight one.

`tests/test_ack_correlation.py` drives the old `SLOT` policy and the fixed
`SEGMENT_ID` policy through the identical interleaving to prove the contrast.

## Layout

```
dualwrite/
  model.py         immutable Segment/SegmentRecord, stable id, gapless seq
  ledger.py        segment-id-keyed ack ledger, stale/unknown receipt guard
  endpoints.py     legacy (text/ms/loose) + staging (binary/µs/strict) COPY
  router.py        dual write, mid-stream failure, hot fallback, idempotent retry
  traffic.py       gapless generator + bounded back-pressure queue
  reconcile.py     cross-DB match by business_seq with precision bounds
  metrics.py       P99 latency + per-route memory guard (180 ms / 20 MiB)
  harness.py       the three end-to-end scenarios
  real_backend.py  real PostgreSQL COPY -> temp table -> ON CONFLICT DO NOTHING
  worker.py        independent container entrypoint (one per replica)
  chaos.py         failure + hot-fallback driver against the real databases
deploy/
  sql/             01_legacy.sql, 02_staging.sql (the two precision tiers)
  Dockerfile.worker
  docker-compose.yml   two PostgreSQL services + N replicated writers
tests/
  test_*.py        23 unit/scenario tests (no server) + 2 real-DB tests (skip)
```

## Scenarios

1. **Continuous success** – every segment lands on both targets and reconciles.
2. **Mid-stream staging rejection then retry** – staging rejects one segment,
   legacy keeps it, other acquisition traffic keeps flowing, then the same
   segment id is re-sent and both ends hold one complete, duplicate-free copy.
3. **Hot failover** – after the staging failure the router cuts to legacy-only,
   traffic continues, then recovery re-duals and back-fills every missing
   segment.

## Service objectives

- small-batch receipt **P99 < 180 ms** (`metrics.LatencyStats`, nearest-rank);
- extra memory of a single route **< 20 MiB** (`metrics.MemoryGuard`,
  `tracemalloc` peak plus a cross-check against RSS);
- bounded queues apply back-pressure instead of buffering without limit.

The in-memory runs report P99 well below 1 ms and peaks well below 2 MiB; the
same measurement code runs in the containers, where real network/COPY cost
applies.

## Run without a database (works inside a restricted sandbox)

From this directory, using a Python that has the binary `psycopg` installed:

```bash
python -m dualwrite          # run all three scenarios and print SLOs
pytest tests/                # 23 pass; the 2 real-DB tests auto-skip
```

## Run against two real PostgreSQL databases with Docker

```bash
docker compose -f deploy/docker-compose.yml up --build
# optional failure / hot-fallback driver:
docker compose -f deploy/docker-compose.yml --profile chaos run chaos
```

This starts `legacy-db` and `staging-db`, applies the two schemas, and runs
three independent `writer` containers with disjoint `business_seq` bands.

To run the integration tests against databases you already manage:

```bash
export DUALWRITE_LEGACY_DSN="postgresql://postgres:postgres@host:5432/legacy"
export DUALWRITE_STAGING_DSN="postgresql://postgres:postgres@host:5432/staging"
pytest tests/test_real_db.py
```

## Why a real server could not be booted in this sandbox

A `postgres` binary (embedded PostgreSQL 16.2) is present, but the macOS
sandbox blocks the primitives a cluster needs:

- named-key System V shared memory (`shmget(key=...)` → `EPERM`), which
  `initdb`'s bootstrap backend requires and cannot redirect off (its `-c`
  GUCs do not reach bootstrap);
- both TCP and Unix-domain socket `bind(...)` (`EPERM`);
- the Docker API socket (`connect` → `EPERM`) and registry egress (HTTP 403).

`IPC_PRIVATE shmget`, POSIX `shm_open`, and `mmap` are allowed, but none of
those satisfy `initdb` on this platform. The routing/retry/ledger logic is
therefore fully exercised with deterministic in-memory backends here, while
the real Psycopg COPY path, schemas, and multi-container topology are provided
for an unsandboxed Docker host.
