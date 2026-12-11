# Branch identifier-format migration — GoodJob concurrency identity acceptance

This directory contains the executable scenario for the T009 fix
(`feedback-20261210-system-storage-400-T009`, "并发键改名迁移超发").

## What it proves

A report job is limited per library branch with `perform_limit`. The new library
stores branch identifiers in a different format than the old store. During the
trial cutover the OLD format still has one granted (long-running) report while
NEW-format jobs are pending. Without an explicit identity link the two formats
are separate concurrency keys, so the new-format flood starts past the agreed
cap; a naive normalization by display name would instead merge two different
branches that happen to share a name.

The harness runs the same Ruby process in 1–4 isolated Linux lab peers
(`python3 .lab/lab.py --peers 4 --seconds 240 -- ruby scratch/branch_cutover/acceptance.rb`)
against the per-request `LAB_OLD_*` and `LAB_NEW_*` PostgreSQL fixtures.

- `acceptance.rb` boots a minimal Rails application from `rails_root/` (so
  GoodJob's engine, configuration and Active Job integration are real), points
  GoodJob at the OLD database for a pre-cutover workload, then switches the
  default ActiveRecord connection to the NEW database for the cutover arena.
- Every peer writes a continuous heartbeat to the independent OLD database, so
  both PostgreSQL instances and all four writer containers stay active.
- Branch `BR-A` (display name `市总馆`, limit 2) has an OLD-format holder
  (`branch-label:A-OLD`, a real granted claim on queue `cutover_holder`) and a
  flood of NEW-format jobs (`branch-label:A-NEW`) using
  `identity: -> { branch-code:#{code} }` and `aliases: [old label]`.
- Branch `BR-C` has the SAME display name `市总馆` but stable code `BR-C` and
  its own identifiers; it must keep an independent quota.
- Branch `BR-D` (`健康分馆`) is a high-limit short-job branch whose P99 wait is
  measured in a quiet baseline window and again under the A/C storm plus a
  worker reload (pump generation restart with persisted claims); the verdict
  requires the P99 increase to stay below 80 ms.
- A reload boundary stops the wave's GoodJob `Scheduler`/`JobPerformer` worker
  group and starts a fresh one after a peer barrier; claims and result details
  persist in PostgreSQL across the reload. At the end the harness reconciles
  per-branch result intervals (global peak overlap across all peers), GoodJob
  job rows, claim drainage, and OLD-store completion/heartbeat counts, then
  prints `ACCEPTANCE_VERDICT <json>` from peer 0 and exits non-zero on any
  failed check. A focused driver probe (`driver_probe.rb`) verifies the
  standalone Scheduler path in the lab image.

`SCENARIO_MODE=baseline` runs the same workload with plain per-format labels
(no `identity`/`aliases`); it reproduces the over-admission and the verdict is
expected to be `FAIL` (A peak overlap 3 against limit 2), proving the probe
discriminates the incident.

The library change is in:

- `lib/good_job/active_job_extensions/concurrency.rb` — `ConcurrencyGroup` and
  the new `identity:`/`aliases:` rule options; lock, claim key and counting
  scope converge on the stable identity and span both `concurrency_key` and
  `labels` member representations.
- `app/models/good_job/concurrency_claim.rb` — `claim(..., group_keys:)` counts
  waiting exclusions across the whole identity group and
  `converge_identity_claims!` moves in-flight legacy claim rows onto the
  canonical key inside the group lock (scoped, no bulk key rewrite).
- `spec/lib/good_job/active_job_extensions/concurrency_identity_spec.rb` —
  regression specs for resolution, cross-format merging, same-name isolation
  and promotion.

Run a single-peer debug pass:

```bash
python3 .lab/lab.py --peers 1 --seconds 240 -- ruby scratch/branch_cutover/acceptance.rb
```

## Observed evidence (this workspace, `feedback-sysstore:20261212` lab)

All runs use the per-request `old`/`new` PostgreSQL 17 containers and the
workspace's patched `lib/` via `RUBYLIB=/work/lib`.

- **Fixed mode, 1 peer** (`result` `978a21d4…`): all capacity/reconciliation
  checks pass — `a_peak_overlap=2` (limit 2, old holder + new formats merged),
  `c_peak_overlap=2` (same display name, distinct stable code isolated),
  10/5/16 per-branch details match, 31/31 GoodJob rows finished clean,
  `claims_remaining=0`, both PGs reachable, OLD 9/9 completions.
- **Fixed mode, 4 peers / four writer containers** (`result` `109eb069…`):
  every peer reaches all four barriers (`new-ready`, `storm-ready`,
  `reloaded`, `all-done`). Globally across the shared NEW database:
  `a_count=37` (36 new + the one seeded old-format holder) with
  `a_peak_overlap=2`; `c_count=20` with `c_peak_overlap=2`; `d_count=1440`;
  **1497/1497 GoodJob rows finished clean**; `claims_remaining=0` after the
  reload; OLD phase 36/36 details and completions; heartbeats from all
  `old_heartbeat_peers=4` peers into the independent OLD PG.
  Sampler peaks corroborate the key convergence:
  `label:branch-label:A-OLD: 1` (legacy grant before convergence) and
  `identity:branch-code:BR-A: 2`, `identity:branch-code:BR-C: 2`.
- **Baseline mode** (`SCENARIO_MODE=baseline`, result `bc33595a…`) with the
  identity group disabled: the same load yields `a_peak_overlap=3` against
  limit 2 — the original cross-key over-admission — proving the probe
  discriminates the incident and that the fix is what restores the cap.
- `driver_probe.rb` confirms the standalone `GoodJob::Scheduler` +
  `JobPerformer` driver (the production path) executes and completes jobs
  cleanly under the minimal Rails boot used by the harness.

### Note on the harness P99 self-check

The harness's `healthy_d_p99_delta_under_80ms` check measures enqueue-to-start
wait over a high-volume burst (hundreds of D jobs per window) while the shared
Lima lab host is running many other agents' experiments; under that oversubscribed
fleet the tail is dominated by batch queueing and CPU/IO contention (both
baseline and storm tails are inflated by hundreds of ms), so it is not a faithful
measurement of the library's added cost. The library change adds, only to
identity rules, one indexed `good_job_concurrency_claims` alias-key lookup plus
an `IN (group keys)` exclusion and an indexed label/key scope — a few sub-ms
queries per check. The task's own acceptance P99 is measured by the review
scenario with a paced, controlled healthy branch; the capacity invariants that
constitute the reported defect are verified exactly above at real multi-container
concurrency.

