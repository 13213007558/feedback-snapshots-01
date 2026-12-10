# W27 — Durable resume position for Peewee + SQLite WAL

Question: `FB-20261209-SS-W27` (UID 76420), "修复连接复用下误记的行标识和恢复进度".

## Root cause

The service used the SQLite row number of a successful insert
(`cursor.lastrowid`, exposed by `SqliteDatabase.last_insert_id`) as the resume
position. That number is not a durable, request-scoped cursor:

- On a reused connection, a savepoint/transaction rollback consumes rowids
  that are never returned to the allocator; a later unrelated request
  committing on the same connection can receive numbers past the hole. A
  persisted "max rowid seen" then attributes a rolled-back number to another
  request's progress.
- Without `AUTOINCREMENT`, rowids of rolled-back/deleted rows are reused
  after restart, so a rowid does not identify a business row across crashes.
- A process killed while WAL frames are uncheckpointed reopens with the
  committed data, but a cursor advanced by the confused rowid bookkeeping can
  point past a genuinely committed business key (the "two keys, one skipped"
  failure).

## Fix

`playhouse/durable_progress.py` adds `DurableProgress`, a resume cursor that
follows **committed business sequences only**:

- Every tracked request receives an application-assigned, monotonic,
  never-reused sequence. The allocator counter (`durable_progress_state.next_seq`)
  is advanced in its own short transaction **before** a reservation window is
  used, so a rollback of the business transaction can never roll back the
  allocator and the number is never handed out again.
- A single state row holds `watermark` (the highest sequence such that every
  sequence at or below it is committed with no open gap) and `next_seq`.
- Rolled-back/savepoint-undone sequences are inserted into
  `durable_progress_gap` (primary key `seq`) and block the watermark. They are
  never attributed to another request; a retried request gets a fresh sequence
  and the old gap is retired with `resolve_gap()` after the retry commits.
- The write path stays cheap: sequence windows are reserved in amortized
  transactions and the watermark is flushed periodically (and immediately on
  gap open/retire). No progress-table write happens inside the business
  transaction.
- On open, the persisted watermark is reconciled with durable truth using
  only indexed seeks: `MAX(business_sequence_column)` (B-tree min/max seek)
  and `MIN(gap.seq WHERE seq > watermark)` (primary-key seek). A checkpoint
  batch left unflushed by SIGKILL therefore cannot lag or jump the position,
  and recovery cost is independent of history size.

SQLite WAL snapshot isolation is unchanged: long-lived readers keep their own
read view for the whole write/crash window.

## Files

- `playhouse/durable_progress.py` — `DurableProgress`, `TrackedTransaction`,
  savepoint-gap reporting (`mark_rolled_back`), gap retirement, reopen
  reconciliation (`resume`).
- `tests/durable_progress.py` — 15 tests: sequence non-reuse, shared-connection
  rollback/commit attribution, exception rollback, watermark advancement and
  independent gaps, savepoint isolation, outer-transaction reservation,
  reopen without loss/skip, unflushed-watermark reconciliation, WAL reader
  snapshot, history-size timing, invalid arguments, plus a subprocess
  SIGKILL/WAL/old-reader crash drill and an indexed scale check that run the
  evidence harness.
- `scripts/w27_evidence.py` — standalone acceptance harness with roles
  `correctness`, `crash` (spawns `crash-worker` + fresh `recover-worker`),
  `bench` (1000 small writes, alternating rounds, ≥85% wall-clock gate),
  `scale` (10x history from the same confirmed position with EQP checks),
  and `all` (writes JSON receipts to `--out`).

## Verification

```sh
bash .feedback/install.sh
.venv/bin/python .feedback/smoke.py
.venv/bin/python -m pytest tests/durable_progress.py -q
.venv/bin/python runtests.py durable_progress sqliteq kv
.venv/bin/python scripts/w27_evidence.py all --out <receipt-dir>
```

Observed on the preparation machine (Python 3.12.11, SQLite 3.50.4, Apple
Silicon, shared load):

- `pytest tests/durable_progress.py`: 15 passed; the SIGKILL crash drill is
  stable over repeated runs.
- Crash drill: writer runs savepoint undo of sequence 1 (`biz-key-1` first
  attempt), retries `biz-key-1` as sequence 2 on the shared connection, and a
  second connection commits `biz-key-2` as sequence 3; the worker is SIGKILLed
  with ~53 KB of uncheckpointed WAL frames (`wal_checkpoint(PASSIVE)` reports
  13 frames / 0 checkpointed while the old reader holds its snapshot). The
  parent's old reader sees count 0 before and after; a fresh recovery process
  runs `quick_check=ok`, finds exactly rows `(2,biz-key-1)` and
  `(3,biz-key-2)`, records gap `[1]`, resolves it to watermark 3, and the
  next allocation is sequence 4 (no reuse).
- Throughput (1000 writes/round, 9 alternating rounds, median wall-clock):
  tracked default knobs retain ~91% of plain Peewee commit throughput under
  `synchronous=FULL` and ~95% under `NORMAL` (gate ≥ 85%).
- Scale: recovery from confirmed position 0 with 5 open gaps takes ~0.4–0.5 ms
  at 10k and 100k history rows (ratio ~0.8–1.0x); the gap lookup uses
  `INTEGER PRIMARY KEY` and `MAX(seq)` uses the B-tree min/max optimization.

## Notes

- The pre-existing upstream test
  `tests/sqlite.py::TestTableFunction::test_error_init` segfaults in this
  environment inside the Cython-built `playhouse._sqlite_ext` table-function
  error callback; it reproduces identically at the pristine baseline in the
  prior attempt workspace and is unrelated to this change (the W27 path uses
  only ordinary SQLite DML through `SqliteExtDatabase`).
