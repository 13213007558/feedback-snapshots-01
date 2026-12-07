# Argument snapshot verification artifacts

These artifacts are produced by
[`examples/standalone/argument_snapshot_isolation.py`](../examples/standalone/argument_snapshot_isolation.py),
which implements the acceptance scenario for task FB-20261208-WORK-57435.

## Reproduce

From the repository root with the project virtualenv:

```sh
TZ=UTC .venv/bin/python examples/standalone/argument_snapshot_isolation.py
```

The script exits `0` only when every isolation and reconciliation invariant passes.
It uses:

* a counting `JobExecutor` that runs tasks in worker threads and records the exact
  parameters delivered to each call;
* a controllable clock driving a scripted trigger, so the interleaving is deterministic;
* two schedules sharing one nested `NestedConfig` object, both registered with
  `snapshot_arguments=True`;
* a delayed first schedule (two fires) whose first run in the persistence arm is
  executed by a scheduler restarted against the same `sqlite+aiosqlite` database;
* interleaved mutations of the original configuration object and of the first job's
  actual arguments (including one simulated transient failure with an in-task retry);
* the `MemoryDataStore` path and the local `SQLAlchemyDataStore` (SQLite) path side by
  side, plus a final arm registered without the snapshot flag for compatibility.

## Files

* `argument-snapshot-evidence.json` — structured ledger: per-delivery actual parameters
  and object identities, per-attempt parameters before/after worker mutation, retry
  results, scheduler-level `JobReleased` outcomes, external mutation timeline,
  post-run schedule readback, SQLite flag rows and every invariant check.
* `argument-snapshot-demo.sqlite3` — the local persistence database used by the
  restart arm (the `schedules.snapshot_arguments` column records the opt-in).

The regression suite for the library feature is
[`tests/test_argument_snapshots.py`](../tests/test_argument_snapshots.py).
