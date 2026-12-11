# Catalog archive cutover reference scenario

This directory contains a runnable reference for the catalog-archive
cutover problem solved by `Faktory::Archive`.

## Story modeled

A directory-archive worker finishes the catalog's first item and then fans
out one page job per already-read directory entry. During a dual-write trial
cutover:

* the **old** broker keeps serving catalog `0007` from source `archive-a`
  (catalog instance `old`), including a slow page whose result returns last;
* the **new** broker receives a different catalog, source `archive-b`, which
  also uses business number `0007` (catalog instance `new`);
* both sides deliver exactly 12 pages.

A summary aggregated by the bare catalog number mixes the two catalogs; the
last old page has no slot in the new summary. The `Faktory::Archive` protocol
instead correlates every page by the minted catalog instance id, commits
membership before enqueue, records idempotent results per page key and emits a
checksummed receipt reconciling members and artifacts.

## Topology

The laboratory harness (`python3 .lab/lab.py`) provisions two independent
OSS Faktory 1.10 brokers as `LAB_OLD_HOST`/`LAB_OLD_PORT` and
`LAB_NEW_HOST`/`LAB_NEW_PORT`. With `--peers 3` it runs the same script in
three production containers, each with its own `LAB_PEER` index and a shared
`LAB_EXPERIMENT` run id. All peers bind-mount the workspace at `/work`, so the
locked JSON ledger and artifacts under `runs/<LAB_EXPERIMENT>/` are shared.

* peer `0` — director: drives pre-switch wave, cutover, dual-write trial and
  rollback; finalizes both receipts; runs the P95 benchmark; also runs a page
  worker thread (third consuming container).
* peers `1`, `2` — page worker loops consuming `archive-pages` on both brokers,
  producing artifacts and recording unique results.

## Run

From the repository workspace (the harness mounts it at `/work`):

```bash
python3 .lab/lab.py --peers 3 --seconds 220 -- \
  ruby examples/catalog_archive/scenario.rb
```

A single-container smoke run (one peer still gets both brokers):

```bash
python3 .lab/lab.py --seconds 180 -- \
  ruby examples/catalog_archive/scenario.rb
```

The script exits `0` only when every check passes and prints
`SCENARIO_PASS` / `SCENARIO_RESULT`. Evidence is written to
`examples/catalog_archive/runs/<LAB_EXPERIMENT>/`:

* `verdict.json` — every acceptance check, both receipts, worker reports and
  the P95 numbers;
* `ledger.json` — the shared membership/result ledger;
* `topology.json` — broker endpoints and both catalog identities;
* `events.log` — timestamped push/fetch/result/check trace;
* `artifacts/` — one unique page artifact per delivered page;
* `worker-peer-*.json` — per-container processed/failed counts.

## Acceptance mapping

| Requirement | Check in `verdict.json` |
| --- | --- |
| Before/after switch and rollback each summary contains only its own accepted pages | `receipts.old` / `receipts.new` member `catalog_id` purity; `receipt ... contains only its own accepted pages` |
| Same-number new catalog from another source does not mix pages | `two independent catalog instances share number 0007`; `naive number-only aggregation would mix both catalogs (hazard demonstrated)` |
| Late already-accepted old page keeps a unique result and a slot | `already-received late page keeps one unique result`; `late old page is slotted in the old summary and absent from the new one` |
| Completion receipt matches actual members and products | `completion receipt matches members and artifacts` (checksum + on-disk artifact reconciliation); `receipt artifacts are unique and all present` |
| Three production containers keep running, healthy delivery all succeeds | `three production worker containers process all 24 pages with zero failures`; `healthy enqueue all succeed` |
| Enqueue P95 increase under 60 ms | `enqueue P95 increase below 60 ms` with `benchmark.raw_push` vs `benchmark.archive_push` |

## Unit tests

```bash
ruby -Ilib test/archive_test.rb
```

The tests use an in-memory ledger and a fake client and cover identity
collision, membership timing, idempotent results, foreign-page rejection,
open/close/finalize rules, checksum tampering, file-store concurrency and
cross-instance sharing.

## Recorded validation

The scenario was run through the laboratory harness with `--peers 3` against
fresh old/new Faktory 1.10.0 brokers (Linux container, Ruby 3.3): all three
peer containers exited `0`, all 14 checks passed, the 24 pages were processed
exactly once across the three workers (`5 + 10 + 9`), zero failures, and the
measured enqueue P95 moved from `0.103 ms` raw `Client#push` to
`1.556 ms` on the admitted archive path (`+1.453 ms`, limit `60 ms`).

A stable copy of the passing verdict, trace and topology is in
[`evidence/`](evidence/); the full run directory (ledger, artifacts, worker
reports, events) is under `runs/fseeb982f554334dc5/`. A second independent
green run is preserved under `runs/fs5eaf7eeaa5a24c40/`.
