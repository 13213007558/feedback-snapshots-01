# Sidekiq dual-Redis cutover batch receipts

This directory contains the fix and the reproducible pressure/acceptance
container for the `SS-261208-T15` scenario: a batch upload whose jobs are
partly dropped by existing client middleware while the queue entry is switched
online from the original Redis to an independent new Redis.

## The defect class

A cutover entry that merges two backends and rebuilds receipts by compacting
the filtered result (or zipping accepted IDs with the original rows) shifts
every later ID by one slot: the caller's receipt at position `i` no longer
names the JID of the queue record at position `i`.

The correct contract is positional:

- the receipt array has exactly one entry per submitted row;
- middleware-filtered rows keep their slot as a filtered receipt / `nil` JID;
- every enqueued receipt carries the exact `jid` of the payload serialized to
  the Redis queue (the receipt and the pushed payload are the same object);
- a logical batch stays pinned to one Redis for every retry, so a timeout that
  happened after the pipeline ran is resent with the same JIDs and the worker
  ledger deduplicates the duplicate delivery.

## Implementation

- `lib/sidekiq/cutover/receipt.rb` — `Receipt` and `BatchReceipt` positional
  value objects. `BatchReceipt#jids` is the Sidekiq-compatible positional array
  (`nil` gaps for filtered slots); rich `Receipt` objects are materialized lazily
  via `#receipts`/`#receipt_at` so the hot enqueue path stays lean.
- `lib/sidekiq/cutover/router.rb` — thread-safe `old` / `split` / `new`
  routing with atomic `reload!` generation swaps.
- `lib/sidekiq/cutover/faults.rb` — deterministic timeout injection for the
  middle-batch timeout-and-resend exercise.
- `lib/sidekiq/cutover/gateway.rb` — `Sidekiq::Cutover::Gateway#push` and
  `#push_bulk`: per-position middleware, exact receipt identity, sticky backend,
  attempt/retry loop and phase timing.
- `lib/sidekiq/client.rb` — `Sidekiq::Client#push_prepared`, the public
  pipeline delivery seam for already-prepared payloads.
- `test/cutover_gateway_test.rb` — Redis-free Minitest pinning positional
  alignment, first-slot filtering, timeout retry identity, routing/reload and
  filtered singles (52 assertions).

## Pressure container

`pressure.rb` is a single self-contained orchestrator run inside the prepared
Linux lab. It uses `LAB_OLD_HOST`/`LAB_OLD_PORT` and
`LAB_NEW_HOST`/`LAB_NEW_PORT` (two independent Redis), spawns one real Sidekiq
worker per Redis (`worker.rb` + `scenario.rb`), and performs:

1. **Baseline** — direct `Sidekiq::Client.push_bulk` rounds against the old
   Redis through the same filter middleware; receipts are checked against the
   actual baseline queue.
2. **Correctness wave** — 12 batches of 100 rows with the existing
   `UploadFilterMiddleware` rule (deterministic gaps, including position 0 and
   the tail of the middle batch), a concurrent stream of single submissions,
   and an online `old -> split` entry switch plus reload cycles.
3. **Middle batch timeout** — batch `correct-05` has a post-delivery timeout
   injected on attempt 1 (the Redis pipeline already ran); the gateway
   retries the identical payloads/JIDs once.
4. **Queue audit before workers drain** — both Redis `queue:<name>` lists are
   parsed and every position is matched to its receipt: filtered positions have
   no record anywhere; legal positions carry their own JID in the envelope and in
   `args[0]["jid"]`; the timed-out batch has exactly two copies per legal JID;
   receipts never reference the other backend.
5. **Live reload stress and throughput at the entry** — consumers are still
   stopped so the gate measures producer throughput under identical entry-side
   load: a 240-job single-submission hammer and reload cycles overlap four
   paired benchmark rounds. Each round times the same 8,000-row workload through
   (a) the gateway and (b) the raw `Sidekiq::Client#push_bulk` path, both aimed
   at the cut queue on the alternating Redis, with alternating order, a discarded
   warmup and median rates. Single submissions must have zero failures; the
   median gateway rate must be `>= 0.85` of the matched direct-bulk median (the
   report also prints the ratio against the quiet phase-1 baseline).
6. **Worker drain and worker-record reconciliation** — the two real Sidekiq
   workers (one per Redis) are then started and drain the whole cut queue. Each
   worker writes a HSETNX JID ledger and counters on its own Redis. The union of
   both ledgers must equal the receipt JID set exactly; the execution counter
   equals the legal job count; timeout duplicates are counted but suppressed;
   filtered item IDs never appear; both worker sets and per-backend routing
   affinity are verified.

Every check prints `CHECK PASS` / `CHECK FAIL`; the script exits non-zero on
any failure and writes `report.json` under `.lab-runs/<run-id>/`.

## Run it

From the repository root on the host (the lab bridge creates the Linux
container and provides the two Redis endpoints):

```sh
lab/cutover/run_lab.sh
```

Equivalent direct invocation:

```sh
python3 .feedback/lab.py --seconds 240 -- \
  bash -lc 'cd /work && ruby -I/work/lib /work/lab/cutover/pressure.rb'
```

Scale/tuning knobs (forwarded by `run_lab.sh`):
`T15_CORRECT_BATCHES`, `T15_BATCH_SIZE`, `T15_MIDDLE_INDEX`,
`T15_MIX_SINGLES`, `T15_BASE_ROUNDS`, `T15_BASE_ITEMS`,
`T15_BENCH_ROUNDS`, `T15_BENCH_ITEMS`, `T15_HAMMER_SINGLES`,
`T15_WORKER_CONCURRENCY`, `T15_DRAIN_TIMEOUT`, `T15_MIN_RATIO`.

Host-side logic tests (no Redis needed):

```sh
bash .feedback/ruby-env.sh test/cutover_gateway_test.rb
```
