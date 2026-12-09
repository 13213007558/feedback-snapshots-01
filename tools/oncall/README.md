# R09 — label-traffic memory plateau and overlap-safe cutover

Question `FB-20261209-SS-R09` (prometheus-client, baseline `6137dd7`): a
fleet was stable at 32 device labels.  During a rolling change old devices
retired and command-line scrapes no longer showed them, but the exporter
process RSS stayed near peak; healthy devices also saw first-registration
latency spikes.  The rollover had to keep serving while old-device exit,
same-name re-registration and a slow scrape overlapped: completed collections
must each be consistent, new collections must not contain old labels, the
current device counts must stay continuous, extra RSS must fall below 12 MiB
within 3 s, and healthy small-update P99 must stay below 5 ms.

## Root cause and fix

Label children are independent long-lived objects owned by the parent
metric's `_metrics` dict (`prometheus_client/metrics.py`).  The upstream
`remove()` immediately deletes the child:

* a same-name device re-registered after removal gets a brand-new zero child,
  so the device counter resets (the acceptance's count-continuity clause
  fails), and increments applied through a reference the business still holds
  land on the orphaned object;
* conversely, keeping every retired child referenced forever makes RSS
  monotonic (the memory plateau).

The fix adds a **generation-safe graceful retirement lifecycle** to
`MetricWrapperBase` without changing the historical hard `remove()` contract
(the upstream `test_recreate_child_after_removal` still passes):

- `metric.retire(*labelvalues, grace=0.75)` detaches the labelset from the
  active `_metrics` map immediately — every collection started afterwards
  excludes it — and moves the same child into `_retired` with a retention
  deadline.  `retire_by_labels(labels, grace=...)` is the partial-match form.
- `metric.labels(same_values)` inside the grace window **revives the exact
  same child object** (moved back to `_metrics`), so cumulative values and
  updates through previously held references are continuous across the
  same-name cutover.  After expiry the entry is dropped and a fresh child is
  created as before.
- `metric.label_snapshot()` returns a `LabelGenerationSnapshot` (itself a
  collector, usable with `generate_latest(snapshot)`) that pins the active
  children of one generation for a slow scrape; the rendered collection is
  the generation it started from even while retire/revive proceeds.
- A single process-wide daemon reaper (`prometheus-label-reaper`, 0.1 s
  tick, `weakref` over live parent metrics) purges expired entries, runs
  `gc.collect()` and — on Linux — `malloc_trim(0)`.  Drained dictionaries
  are replaced by fresh empty dicts so their large hash tables are released.
  `metric.reclaim_retired(force=True)` and
  `CollectorRegistry.reclaim_label_children(force=True)` give deterministic
  reclamation at a rollout boundary.
- The default grace is configurable with `PROMETHEUS_LABEL_RETIRE_GRACE`
  (seconds).  The hot path (`labels()` existing-key fast path and
  `Counter.inc`) takes no lifecycle lock.

`remove()`, `remove_by_labels()` and `clear()` remain hard removals and also
cancel any pending graceful retirement of the same labelset.

## Files

- `../../prometheus_client/metrics.py` — lifecycle implementation
  (`retire`, `retire_by_labels`, `reclaim_retired`, `label_snapshot`,
  `LabelGenerationSnapshot`, reaper) and revival-aware `labels()`.
- `../../prometheus_client/registry.py` —
  `CollectorRegistry.reclaim_label_children()`.
- `../../tests/test_label_lifecycle.py` — 12 library contract tests.
- `acceptance_r09.py` — the full in-process acceptance scenario with real
  label-set parsing, overlap threads, RSS curve and P99 timing; writes JSON.
- `rss_probe_r09.py` — standalone single-process RSS convergence probe
  (used for the 20 k-label stress number below).
- `test_r09_contract.py` — fast scaled scenario for `pytest tools/oncall`.
- `run_acceptance.sh` — runs the harness, the contract tests and the RSS
  probe; writes timestamped JSON under `results/`.
- `rss_diag_r09.py` — optional allocation diagnostic used while tuning.

## Run

Host (macOS, editable `.venv`):

```sh
.venv/bin/python -m pytest tests/test_label_lifecycle.py tools/oncall/test_r09_contract.py -q
PYTHON=.venv/bin/python sh tools/oncall/run_acceptance.sh
# strict RSS on macOS as well:
.venv/bin/python tools/oncall/acceptance_r09.py --strict-rss
```

Linux grading fixture (the same isolated environment used by the platform):

```sh
python3 .feedback/lab.py --seconds 240 -- sh -ec 'cd /work && PYTHON=python3 sh tools/oncall/run_acceptance.sh'
# standalone stress probe:
python3 .feedback/lab.py --seconds 240 -- sh -ec 'cd /work && python3 tools/oncall/rss_probe_r09.py --labels 20000'
```

## Measured results (Linux container, Debian 13 / Python 3.13 / glibc 2.41)

Final `run_acceptance.sh` exit 0, all 15 assertions pass
(`results/acceptance-r09-20261209-165949.json`):

- 32-device warm counts exact; mid-cutover collection has zero device labels;
  final collections contain exactly the 8 same-name devices; the 24 retired
  names never reappear.
- Continuity: revived children are the same objects; `dev-00` reads
  `4000 + 120 + 7 = 4127`, the other reused devices read `4120`.
- The pinned slow snapshot renders the complete old 32-label generation with
  the 24 forever-retired devices at their frozen counts; thousands of
  concurrent scrapes during the overlap never show a label outside the
  instantaneous generation.
- RSS (enforced on Linux): stable 25.7 MiB, recovered extra ~8.3 MiB
  (< 12 MiB) inside the 3 s window; reaper drains all retired entries.
- Healthy small-update P99 ≈ 0.0003 ms; first-registration P99 ≈ 0.007 ms
  (limit 5 ms).

Standalone `rss_probe_r09.py --labels 20000`
(`results/rss-probe-linux-20k.json`): peak extra RSS 16.7 MiB during the
wave, autonomous convergence to +10.1 MiB at **0.82 s** (< 3 s, < 12 MiB),
retired backlog drained to zero.

The upstream suite stays green: `tests/test_core.py` 122 passed (including
`test_recreate_child_after_removal`), plus the new lifecycle tests.  Socket
bind/TLS/PushGateway tests fail only under the agent sandbox's
`Operation not permitted` bind restriction and pass in the Linux fixture.
