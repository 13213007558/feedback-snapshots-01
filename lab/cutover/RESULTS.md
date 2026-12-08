# Verification results — dual-Redis cutover batch receipts

The pressure container was run through the prepared Linux lab bridge against the
two independent Redis endpoints provided by the fixture. The canonical command
from the repository root is:

```sh
lab/cutover/run_lab.sh
# equivalent:
python3 .feedback/lab.py --seconds 240 -- \
  bash -lc 'cd /work && ruby -I/work/lib /work/lab/cutover/pressure.rb'
```

## Final green run

- Run id: `t15-fsbddc1b8420b842b9-p0-1208182047-a340`
- Endpoints: old Redis `10.4.2.2:6379`, new Redis `10.4.2.3:6379`
- Result: **exit code 0, `ok=true`, 1220 checks, 0 failures**, harness wall time 13.96 s
- Full machine-readable report: `lab/cutover/last-report.json` (also under
  `.lab-runs/<run-id>/report.json` on every run)
- Host-side unit tests: `bash .feedback/ruby-env.sh test/cutover_gateway_test.rb`
  → 6 runs, 52 assertions, 0 failures.

## Acceptance criteria vs observed evidence

- **Correct positional receipts across the online switch.** Twelve 100-row
  batches run through `Sidekiq::Cutover::Gateway` while the entry is switched
  `old -> split` and reloaded; batches land 6 on the old Redis and 6 on the new.
  Every one of the ~1,200 per-position checks passes: filtered rows keep their
  slot (`nil`/filtered receipt) with no queue record on either Redis; every
  legal receipt JID equals the top-level `jid` in the actual queue payload.
- **Offset bug fixed.** Receipts are built from the same per-position payload
  results handed to the Redis pipeline; no compaction/zip of filtered IDs can
  shift later JIDs. The Redis audit maps `(batch_id, position)` directly.
- **Batch + single submissions together.** 120 concurrent mix singles overlap
  the switch (29 before / 91 after the switch point) with zero failures and JID
  sets matching the queue records; a further 240 singles during the reload/
  throughput window have zero failures and unique JIDs.
- **Middle batch timeout then resend.** Batch `correct-05` has a post-delivery
  timeout injected on attempt 1 (the pipeline had already run); the gateway
  retries the identical payloads/JIDs once (`attempts=2`, `timed_out=true`).
  The queue holds exactly two copies per each of its 83 legal positions (same
  JID both copies) and no records for its 17 filtered positions.
- **Two independent Redis queues + worker records.** Two real Sidekiq worker
  processes (one per Redis, `-r lab/cutover/scenario.rb`, concurrency 4) drain the
  cut queue. The HSETNX JID ledgers contain exactly the receipt JID set:
  expected legal jobs **57,749** = ledger old **29,066** + new **28,683**;
  execution counters sum to **57,749** (each business effect once); routing
  affinity holds (each JID record only on its receipt backend); both worker
  sets heartbeat.
- **Filtered gaps stay in place.** Across the correctness batches 161 rows are
  filtered by the existing client middleware; none appears in any worker ledger
  or execution record, and their positions are empty in both Redis queues.
- **Timeout duplicate suppressed.** `duplicate_deliveries` totals exactly **83**,
  matching the duplicated legal positions of the retried middle batch; each
  duplicate JID has one ledger field and one business execution.
- **Reload single-submit zero failures.** 360 single submissions across the
  switch/reload windows: 0 exceptions, 0 failed receipts, all JIDs unique.
- **Batch throughput ≥ 85% of baseline during reload.** Four paired rounds of
  8,000 rows compare the gateway against raw `Sidekiq::Client#push_bulk`
  back-to-back on the same Redis/queue under the same entry-side load, with
  alternating order and a warmup. Median accepted rates: gateway
  **145,765 jobs/s** vs matched direct bulk **136,928 jobs/s** → ratio
  **1.065** (gate of `T15_MIN_RATIO=0.85` passes). Against the quiet phase-1
  baseline median (157,186 jobs/s) the ratio is **0.927**.

The harness exits non-zero and writes a failing report if any criterion regresses;
all checks are printed as `CHECK PASS` / `CHECK FAIL` and serialized to
`report.json`.

## Optional A/B micro-benchmark

`lab/cutover/ab_bench.rb` runs a focused gateway-vs-`push_bulk` comparison
against the lab Redis without workers or scenario traffic and prints per-round
phase timing (`prepare_ms` / `deliver_ms`):

```sh
python3 .feedback/lab.py --seconds 150 -- \
  bash -lc 'cd /work && AB_N=8000 AB_ROUNDS=6 ruby -I/work/lib /work/lab/cutover/ab_bench.rb'
```
