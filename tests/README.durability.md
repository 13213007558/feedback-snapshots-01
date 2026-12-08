# APSW durable-acknowledgement drill

Verifies whether a commit acknowledgement corresponds to data that is actually
durable, and separates a real sync/atomicity failure from a reader that is
merely pinned on an older transaction.

## Run

```sh
.venv/bin/python tests/run_drill.py
```

Six cases run in well under the 10s budget: journal mode (`wal`, `delete`)
crossed with three fault points plus a healthy control. Each worker process
hard-crashes with `os._exit(0)` (no flush/close/atexit), and a separate driver
process reopens the files and reads them back.

## Fixed fault points (injected through a wrapping VFS in `durability_drill.py`)

- `short` — the committing connection's tail page is truncated halfway, so the
  file really ends mid-page (a true short write / power-loss shape).
- `syncfail` — the durability `xSync` at commit raises `SQLITE_IOERR_FSYNC`.
- `control` — no fault; the healthy committed reference.

A second connection commits continuously (50-70 commits per run) until the
target transaction starts, and a read-only snapshot is opened against that live
state. In WAL the snapshot keeps a read transaction open through the target
commit; in DELETE mode a read-only connection's shared lock would block writers,
so it samples once and a separate post-commit read-only connection is used.

## What each reader means

- **pinned snapshot**: a reader fixed on the pre-target end mark. It never sees
  the target, proving an "absent row" there is just snapshot pinning.
- **fresh reader**: a brand-new read-only connection opened after the commit, so
  it is not pinned to any old transaction. This is the authority for what the
  commit actually made visible before the crash.
- **reopen after crash**: a new process opening the on-disk files, triggering
  WAL recovery or rollback-journal replay.

## Observed semantics

- WAL `short`: the truncated tail frame is incomplete, so recovery stops before
  it; the unacknowledged row is gone after reopen and a later normal commit does
  not resurrect it. A same-process reader may see an I/O error beforehand.
- WAL `syncfail`: `xSync` failure surfaces as an I/O error, but the frame was
  already written atomically with a valid checksum; a reopen may still contain
  the row. This isolates *durability* (fsync) from *atomicity*.
- DELETE `short`: SQLite neither detects the short write nor verifies main-db
  page content; the torn tail is silently committed and the hot journal removed,
  so it persists across a reopen even though `integrity_check` stays ok.
- DELETE `syncfail`: the failed journal sync aborts the commit and hot-journal
  rollback discards the row on reopen.
- `control`: every committed row survives the crash unchanged.
