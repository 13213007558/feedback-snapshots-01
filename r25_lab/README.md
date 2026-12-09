# R25 — ThreadPool saturation and short-operation latency

Reference reproduction and evidence for
`FB-20261209-SS-R25` ("恢复线程池饱和后的小操作时延").

## Root cause

`gevent.threadpool.ThreadPool` kept every task — long batch file checks and
few-millisecond short operations — in one FIFO queue served by one worker
set and one slot semaphore. When the file-check wave occupied all worker
threads, short checks were head-of-line blocked behind the long wave; their
caller-observed P99 grew to ~180–190 ms even after the batch queue started to
drain. The network-only path uses the hub event loop (cooperative sockets)
and never touches the native pool, so its latency stayed sub-millisecond.

Adding more worker threads would relieve the queue but breaks the hard
process budget (≤ 12 native threads) and does not preserve the resident slow
checks.

## Fix

`src/gevent/threadpool.py` adds an opt-in reserved **fast lane** to
`ThreadPool`:

- `ThreadPool(maxsize, ..., fast_size=N)` keeps the total native worker
  cap at `maxsize` and reserves `N` workers (own queue, own slot
  semaphore, own worker set) for latency-sensitive tasks.
- `pool.spawn_fast(func, *args, **kwargs)` dispatches short operations to
  that lane; `pool.spawn(...)` continues to use the unchanged normal lane
  and constructor default `fast_size=0` (fully backward compatible).
- Lane-aware adjust/size/shutdown/fork/join/`__len__` bookkeeping keeps
  both lanes bounded by the single `maxsize`; `pool.stats()` exposes
  per-lane worker/queue counters for same-window telemetry.

With `ThreadPool(10, fast_size=2)` the process has the main thread plus at
most 10 pool workers = 11 native threads (measured via
`sys._current_frames()`; on Linux `/proc/self/status` `Threads:` agrees).

## Evidence commands

```sh
# Fixed design: all R25 gates must pass, exit 0
.venv/bin/python -u .feedback/verify_r25_threadpool.py

# Regression tests for the new lane (4 tests)
.venv/bin/python -m pytest src/gevent/tests/test__threadpool_fastlane.py -q

# Existing ThreadPool contract suite (94 tests) still green
.venv/bin/python -m pytest src/gevent/tests/test__threadpool.py -q

# Incident reproduction on the stock single-lane behaviour (no fast lane):
# short P99 ~= 180-190 ms -> exits 1 by design
.venv/bin/python -u r25_lab/repro_baseline.py
```

Observed on the prepared macOS/Python 3.12 workspace (multiple runs):

| metric | baseline (single FIFO lane) | fast lane fix |
|---|---|---|
| short-check P99 | 178–190 ms | 0.8–1.2 ms (limit 40 ms) |
| short checks ≥ 40 ms | 230 / ~11.8k | 0 / ~2.3k |
| native threads peak | 10 pool workers (+main) | 11 total (limit 12) |
| long checks resident in window | peak 10, drains | min 6–8 / peak 8 |
| long checks completed | 260/260 | 432–438/432–438 |
| network-only P99 (saturated) | 0.66–1.15 ms | 0.2–0.3 ms |

The verifier prints one `R25_ACCEPTANCE` JSON telemetry record (thread CPU
time per receipt, per-lane queue depth, thread count and long residency
series) and writes the full sample series to
`r25_lab/r25_window_record.json`.

Note: the shared Linux lab bridge (`.feedback/lab.py` → nerdctl/Lima guest
`apple.guest`) was failing during this session with
`no space left on device` while creating a container directory; that is
guest-disk infrastructure outside the workspace and needs operator cleanup
(`nerdctl system prune` / VM disk recovery). The host-side verification
above uses the same Python 3.12 and the editable gevent source; the change
is pure Python and platform-independent.
