# Verification record — SS-261208-R23 cooperative throttlable backup

Environment: batch Linux lab container `feedback-sysstore:20261208`
(Debian trixie / aarch64, Python 3.13.5, SQLite 3.46.1, `strace`),
worktree mounted at `/work`, command
`python3 .feedback/lab.py --seconds 240 -- bash .feedback/acceptance/run_lab.sh`.

Canonical run: `20261208T173922Z-lab/` (runner client log: `lab-run-3.stdout.log`).
The runner exits 0; bench `REQUIRED_OK=True`; trace `REQUIRED_OK=True`;
`analyze_strace.py` reports `"pass": true` (ANALYZE_RC=0).

## Acceptance criteria vs measured evidence

| Criterion | Result | Evidence |
| --- | --- | --- |
| 64 MiB baseline DB | 64.91 MiB, 16,616 pages, 116,000 base rows | `report-bench.json` `db_size_mib` |
| Throttle backup while source keeps writing | `BackupControl.throttle(pages=16, delay=0.006)` armed at 70% copied (marker `THROTTLE ... slices=44`); writer commits 100 live rows before and throughout | `events-bench.jsonl` `THROTTLE_APPLIED`; `worker-markers-bench.log` |
| Short requests resume within 250 ms during throttle | bench: 12 probes, **max 0.360 ms**, p95 0.218 ms, 0/12 over 250 ms; under `strace -f`: max 19.956 ms | `report-bench.json` `latency_ms`; `report-trace.json` |
| Then restore and complete | `RESUME_REQUESTED` at window end (0.0561 s bench / 0.1455 s trace); marker `RESUME` then `COMPLETE ... slices=77`; backup result returned | `events-*.jsonl`; `worker-markers-trace.log` |
| Writes + reads + backup overlap | Concurrent writer/reader tasks on the same aiosqlite connection worker; published backup contains `live_rows=100`, all rows structurally valid (`live_content_bad=0`) | `report-bench.json` `validation` |
| Only openable + complete + consistent DB is published | Private temp target → `sqlite3_backup_finish` → `PRAGMA integrity_check=ok` → atomic `os.replace`; independent re-open + integrity + per-row key/payload check: `integrity_check=ok`, base 116000/116000, `base_content_bad=0` | `report-bench.json` `validation`; markers `VERIFY integrity=ok`, `PUBLISH` |
| Worker-thread strace waits align with throttle/resume/done | Correlation pass on worker TID 24 (trace PID 20, same process): anchor order `THROTTLE 17:39:34.940 < RESUME 17:39:35.094 < COMPLETE 17:39:37.237` in `strace-trace.log` as `write(24, "BKMARK ...")`; worker `futex(FUTEX_WAIT...)` records: 99 inside throttle window, 140 in resume→complete window; marker-vs-event wall deltas ≤ 0.001 s | `20261208T173922Z-lab/strace-correlation.json`, `strace-trace.log` (641 KB) |
| Service PID unchanged | bench PID 10 == `pid_end` 10, `backup.pid=10`, worker TID 14; trace PID 20, worker TID 24; `strace -f` traces one service process and its worker | `report-bench.json` `pid`/`pid_end`; `strace-correlation.json` `worker_tid` |
| 64 MiB backup ≤ 3× exclusive time | exclusive cooperative min **0.1347 s** (stdlib one-shot reference 0.0577 s); overlapping throttled backup **0.2356 s**; **ratio 1.75× ≤ 3.0** (hard assertion in bench) | `report-bench.json` `exclusive`, `timing_ratio`, checks `backup_within_3x_exclusive=true` |
| Unit/regression suite | 36 tests OK on host Python 3.12 and in the Linux lab Python 3.13 (`python -m aiosqlite.tests`), including 6 new cooperative-backup tests (publish/verify, markers, `:memory:` rejection, control tuning, <250 ms throttle yields) | `.feedback/evidence/lab-unittest.log` |

## Reproduce

```sh
# full dynamic acceptance + strace correlation in the isolated Linux lab
python3 .feedback/lab.py --seconds 240 -- bash .feedback/acceptance/run_lab.sh

# unit suite in the same Linux environment
python3 .feedback/lab.py --seconds 180 -- bash -c 'cd /work && python -m aiosqlite.tests'

# host (macOS) unit suite
.venv/bin/python -m aiosqlite.tests
```

Note: a host-macOS end-to-end run of the full scenario hits a
macOS-only SQLite dual-library interaction (Python's bundled SQLite 3.50.4
vs the system `libsqlite3.dylib` 3.51.0 via ctypes) that returns
`SQLITE_PROTOCOL` under concurrent WAL writes; the Linux lab uses one
SQLite 3.46.1 for both and is the supported verification environment.
The library logic itself is covered by the host unit tests (which pass,
including the strict throttle-latency test).
