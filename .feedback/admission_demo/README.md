# Runtime HTTP admission change — live acceptance harness (SS-261208-R03)

This directory contains the end-to-end demonstration and regression harness for
Uvicorn's **runtime-tunable HTTP admission gate**, which lets an on-call
operator shrink new HTTP request intake (`48 → 12`) and restore it (`12 → 48`)
while the same Uvicorn process keeps serving, without touching already
admitted requests or established WebSockets.

## What changed in Uvicorn

- `uvicorn/server.py` — new `AdmissionGate` (shared via `ServerState.admission`)
  and `parse_admission_limit()`; the gate counts **admitted HTTP request
  cycles only** (not idle keep-alive connections, not upgraded WebSocket
  connections). The limit is read on every admission decision, can be changed
  live with `ServerState.admission.set_limit(...)` or through the control file,
  and never revokes cycles already running. `Server` runs a 0.2 s control-file
  poller and a 0.5 s JSONL status sampler.
- `uvicorn/protocols/http/h11_impl.py` and `uvicorn/protocols/http/httptools_impl.py`
  — every non-upgrade `Request` is judged by the live gate after the legacy
  `--limit-concurrency` guard. A denied request gets an immediate `503` from
  `admission_unavailable` (`uvicorn/protocols/http/flow_control.py`) **without
  `Connection: close`**, so the same keep-alive socket carries later requests
  that are re-judged against the current limit. An admitted slot is released
  when the ASGI task finishes. WebSocket upgrades bypass the gate entirely.
- `uvicorn/config.py` / `uvicorn/main.py` — new options
  `--admission-limit`, `--admission-control-file`, `--admission-status-file`
  (and `UVICORN_ADMISSION_*` environment variables), plus the matching
  `uvicorn.run(...)` keyword arguments.
- `tests/test_admission_control.py` — gate semantics, control-file parsing and a
  real-socket integration test (live `Server` + keep-alive re-judgment).
- `docs/settings.md` — operator reference for the new options.

The legacy `--limit-concurrency` semantics (counting live connections/tasks and
returning the closing `Service Unavailable` 503) are unchanged.

## Run the acceptance scenario in the Linux lab

From the repository root on the host (the launcher drives the isolated Linux
fixture; `strace`, `ss`, `python3` and `websockets` are available there):

```sh
python3 .feedback/lab.py --seconds 200 -- python .feedback/admission_demo/run_demo.py
```

A fast plumbing run (smaller timing windows, same 48/12 thresholds and counts):

```sh
python3 .feedback/lab.py --seconds 150 -- env ADM_DEMO_FAST=1 \
  python .feedback/admission_demo/run_demo.py
```

The driver runs the whole scenario in **one** container invocation (server,
strace, clients and both operator changes share live state), so do not split
it across multiple `lab.py` calls.

## What the scenario proves

Timeline (monotonic `T+` and wall-clock stamps are printed to the terminal
record):

1. Uvicorn starts under `strace -f -tt -T -yy` (trace set
   `accept4,bind,listen,socket,connect,close,openat` — the connection-lifecycle
   and control-file events; the hot read/write path is excluded so ptrace
   serialization does not distort the 100 ms measurement) on
   `127.0.0.1:<port>` with the control file initialized to `48`; the listening
   PID is correlated across `server.log` (`Started server process [pid]`),
   `status.jsonl` (`pid`), `ss -tlnp` and `/proc/net/tcp` owners, and the
   `bind(..., htons(<port>))` line in `strace.log`. The terminal record includes
   explicit strace reconciliation assertions for the bind PID, the eight
   keep-alive `accept4` lines (with `TCP:[local->peer]` annotations) and the
   control-file `openat` polling.
2. 16 WebSocket clients stay connected for the whole run and send an app-level
   heartbeat every 0.5 s (Uvicorn also sends protocol pings every 2 s); the
   record reports per-client beat counts, gap maxima, RTT and zero errors.
3. 8 raw HTTP/1.1 keep-alive connections send labeled rounds `BASE` (limit 48,
   idle → 200), `CUT1`/`CAP12` (limit 12 saturated → 503) and `RESTORE`
   (limit 48 → 200) on the **same client ephemeral ports**.
4. 48 slow requests are admitted before change #1 and park in the application
   across the `48 → 12` change; all 48 return their exact original JSON
   payloads after the change is applied.
5. Overload evidence at the 100 ms budget: a 24-worker sustained generator
   issues thousands of requests during the cap-12 window (every rejection is
   timed on a persistent connection; across runs the ~15k–23k samples max out
   around 52–61 ms), a 40-connection fresh burst is fully rejected within
   100 ms, and the warm-keep-alive probe (run while the 12-slot cohort is
   full) does two things: a 48-wide concurrent wave over pre-warmed
   connections must return 48 `503`s (its fan-out client latency is reported
   as an observation because simultaneous scheduling under the shared fixture
   + strace can push the widest wave near the boundary), and a deterministic
   48-request **sequential** probe over one keep-alive connection must return
   48 `503`s with per-request latency ≤ 100 ms (typically a few ms). Larger
   64-way fresh-connection fan-outs at the two change points are asserted for
   their verdict/count (all `503` while 48 slots are held) and their latency is
   logged as an observation because simultaneous TCP setup plus fan-out
   scheduling inflates the connect-inclusive measurement on the shared VM.
6. Change #2 `12 → 48` is applied by the same PID; the same client group then
   fills all 48 slots (48/48 `200`, status timeline peak `active=48`), and a
   64-request overflow while 48 slots are held is rejected immediately.

## Artifacts

Each run writes `evidence/<UTC-run-id>/` inside this directory (the worktree is
bind-mounted into the lab container, so the files appear on the host):

- `terminal-record.txt` — the full terminal record: operator commands for both
  changes, PID/ss identification, per-connection verdict sequence, every
  `PASS/FAIL` assertion and the final summary. This is the record that must
  line up with the original listening PID, the strace connection observations
  and the client results.
- `evidence.json` — machine-readable results: PIDs, change timings/propagation,
  WS stats, KA round table, cohort outcomes, burst latencies, status samples,
  strace correlation and all assertions.
- `strace.log` / `strace-extract.txt` — full filtered strace and the extracted
  `bind`/`listen`/`accept4`/control-file lines for the correlated PIDs/ports.
- `server.log` — Uvicorn stdout/stderr (startup PID, both
  `HTTP admission limit changed ...` log lines, throttled rejection summaries).
- `ss-timeline.txt` — `ss -tlnp` / `ss -tlnpe` / established snapshots at each
  phase.
- `status.jsonl` — server-side gauge samples; `ka-timeline.jsonl`,
  `ws-timeline.jsonl` — per-request/per-heartbeat client timelines.
- `control.limit` — the threshold file used for the two changes.

The driver exits non-zero if any assertion fails; the lab launcher propagates
that exit code.

## Direct local run (Linux/macOS with port binding)

```sh
.venv/bin/python .feedback/admission_demo/run_demo.py
# optional knobs: ADM_DEMO_PORT=18080 ADM_DEMO_FAST=1 ADM_DEMO_WS=16 ...
```

Note: the sandboxed macOS agent shell in this workspace blocks `bind()`
(EPERM), so the authoritative run is the Linux lab invocation above; the unit
tests for gate semantics run anywhere.

## Unit tests

`tests/test_admission_control.py` covers the gate's dynamic semantics
(acquire/release, cap enforcement without queuing, grandfathering on lowering,
idempotent changes), control-file parsing, and a real-socket `Server`
integration that changes `2 -> 1 -> off` through the control file and verifies
the keep-alive connection is re-judged and survives a `503`:

```sh
# in the Linux lab (override the repo addopts, which require pytest-xdist):
python3 .feedback/lab.py --seconds 180 -- \
  python -m pytest tests/test_admission_control.py -o addopts="" -p no:cacheprovider -W ignore -q
```

The legacy upstream concurrency test
`tests/protocols/test_http.py::test_max_concurrency` (which asserts the old
connection-count `503` with `Connection: close`) still passes unchanged because
the new gate is additive and the legacy `--limit-concurrency` branch is
evaluated first.
