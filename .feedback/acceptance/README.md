# Cooperative throttlable backup — acceptance harness

This directory contains the dynamic verification for the in-place fix in
`aiosqlite/backup.py` and the `Connection.backup_cooperative()` API.

## What is verified

| Acceptance criterion (prompt §2) | Check |
| --- | --- |
| Temporarily lower backup workload while the source keeps writing | `BackupControl.throttle(pages_per_slice=..., delay=...)` armed by a progress callback near completion; worker-thread slices shrink from 256 to 16 pages with a yield gap |
| Short requests resume within 250 ms | 24 `SELECT 1` round-trips through the same connection queue during the throttle window; hard assertion `max(latency) <= 250 ms` (`latency_ms.over_250ms == 0`) |
| Then restore the backup | `BackupControl.restore()` after the probe window; scenario logs `RESUME_REQUESTED`; the driver converges with one full-pass slice |
| Writes + reads + backup overlap | Concurrent writer (committed rows), reader (`COUNT(*)`), and the backup share one aiosqlite connection worker thread |
| Only openable, complete, consistent DB is a success result | Backup is copied to a private temp path; `sqlite3_backup_finish` + `PRAGMA integrity_check` pass; only then `os.replace` to the published path. An observer polls the published path throughout and any invalid open counts as failure. The script independently re-opens the published DB, runs `integrity_check`, and checks every row's key/payload structure and row counts |
| Worker-thread strace waits align with throttle / resume / completion | Worker thread writes `BKMARK THROTTLE/RESUME/COMPLETE` markers via `os.write` on the worker TID; `analyze_strace.py` parses `strace -f -tt` and asserts anchor order on the worker TID plus `futex` wait records in the throttle and resume-to-complete windows |
| Service PID unchanged | `report.pid == report.pid_end`; `report.backup.pid` recorded; strace traces the single process (`-f` covers the worker TID) |
| 64 MiB baseline, backup ≤ 3× exclusive | Builder creates a ~64 MiB dense database (`db_size_mib` ≈ 64.9); exclusive full-speed cooperative runs are timed on the same engine; `timing_ratio = overlap_elapsed / min(exclusive)` and the bench tag hard-asserts `<= 3.0` (the traced run treats the ratio as advisory because ptrace overhead distorts timing) |

## Run in the Linux lab (with strace)

From the repository root on the host:

```sh
python3 .feedback/lab.py --seconds 240 -- bash .feedback/acceptance/run_lab.sh
```

The runner executes, inside the disposable Linux container (worktree
mounted at `/work`, `strace` available):

1. `acceptance.py --tag bench` — authoritative numeric/correctness checks.
2. `strace -f -tt -T -s 1024 -e trace=futex,clock_nanosleep,nanosleep,write,openat,rename,renameat2,fsync,pread64,pwrite64 \
     python acceptance.py --tag trace --trace-mode`
3. `analyze_strace.py strace-trace.log report-trace.json strace-correlation.json`

Artifacts land in `.feedback/evidence/<timestamp>-lab/`:
`report-bench.json`, `events-bench.jsonl`, `worker-markers-bench*.log`,
`report-trace.json`, `events-trace.jsonl`, `worker-markers-trace.log`,
`strace-trace.log`, `strace-correlation.json`, and captured stdout/stderr.

The lab client returns the runner's exit code (non-zero if any required
check fails) and prints the summary JSON.

## Run locally (host, no strace)

```sh
.venv/bin/python .feedback/acceptance/acceptance.py --tag local \
    --evidence-dir .feedback/evidence/local
```

The unit tests for the API live in `aiosqlite/tests/smoke.py`
(`CooperativeBackup` coverage: publish/verify, markers, `:memory:`
rejection, control tuning, and throttle latency). Run the suite with:

```sh
.venv/bin/python -m aiosqlite.tests
```

## Mechanism notes

- Each `sqlite3_backup_step` is its own `Connection._execute` queue job on
  the single connection worker thread, so the worker returns to the queue
  between slices and queued short requests interleave.
- All raw SQLite backup handles are owned by ctypes bindings and only
  touched on the worker thread.
- A source write between chunks makes the Online Backup API restart from
  page one; the driver detects progress reset and, once full speed is
  restored, issues one all-pages slice (a single worker job that no
  same-connection writer can interleave with) to converge.
- Publication is atomic (`os.replace`) after verification; the destination
  path never contains a partial target.

## Latest verified result (Linux lab, run `20261208T173922Z-lab`)

`run_lab.sh` exits 0; both scenario reports have `REQUIRED_OK=True` and the
strace analyzer returns `pass: true`. Full numbers and file paths are in
`.feedback/evidence/VERIFICATION.md`.

- 64.91 MiB baseline (16,616 pages, 116,000 rows); exclusive cooperative
  backup min 0.1347 s; overlapping throttled backup 0.2356 s →
  **ratio 1.75× (limit 3×)**.
- During the throttle window the 12 short requests measured
  **max 0.360 ms** (p95 0.218 ms), zero over 250 ms; under `strace -f`
  max was 19.956 ms, still far below 250 ms.
- Published backup: `PRAGMA integrity_check=ok`, 116,000/116,000 base
  rows and 100 overlapping live rows, zero malformed rows.
- strace correlation on worker TID 24: `THROTTLE → RESUME → COMPLETE`
  marker `write` records ordered with timestamps; 99 worker `futex` wait
  records in the throttle window and 140 between resume and completion;
  marker/event wall-clock deltas ≤ 1 ms.
- PID constant (bench PID 10; trace PID 20 with worker TID 24) across the
  whole run.
- `python -m aiosqlite.tests`: 36 tests OK on host Python 3.12 and in the
  Linux lab Python 3.13.
