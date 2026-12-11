# Metrics listener address switch / withdraw — black-box scenario

This directory contains the executable acceptance harness for the task
"指标端口监听切换的资源隔离" (R023). It exercises the runtime metrics
listener generation manager added to Granian.

## What was implemented

- `granian/server/metrics.py` — `MetricsManager` / `MetricsGeneration`:
  - Every metrics address is an independent listener **generation** with its
    own Rust exporter thread, tokio runtime, shutdown signal and stats handle.
  - `switch(address, port)` binds a new current address while all previous
    generations keep accepting scrapes (the documented overlap window).
  - `withdraw(address=..., port=...)` / `withdraw(generation=...)` stops the
    selected generation's **accept loop and closes the listening FD immediately**
    (so the non-current address stops accepting new connections) while already
    accepted scrape connections keep running; the Rust side drains in-flight
    scrapes up to `drain_timeout` and bounds connection lifetime with
    `connection_max_age` so a receiver that never reads cannot pin a generation.
  - `status()` / `wait_drained(timeout)` expose generation state, listener FD
    and accepted/active/completed counters.
  - Optional JSON-lines Unix control socket (`start_control`) driving the same
    manager for a real CLI subprocess: ops `ping|status|switch|withdraw|drain`.
- `src/metrics.rs` — `MetricsEndpointStats` pyclass plus
  `MetricsExporter.serve_generation(...)`: drain-aware generation loop with
  connection accounting, graceful post-accept drain and per-connection max age;
  mutex locks are poisoning-tolerant. The legacy `run(...)` path is retained.
- `granian/server/common.py` — `AbstractServer` owns the manager and exposes
  `metrics_switch`, `metrics_withdraw`, `metrics_status`,
  `metrics_wait_drained`; `_start_metrics`/`_stop_metrics` now manage the
  registry instead of a single signal/exporter. New constructor options:
  `metrics_control_path`, `metrics_drain_timeout`,
  `metrics_connection_max_age`.
- `granian/server/embed.py` — the embedded `Server` now accepts the metrics
  options, starts/stops the manager and no longer rejects `metrics_enabled`.
- `granian/cli.py` — new `--metrics-control-socket PATH` option wired to
  `metrics_control_path` for the multiprocess CLI topology.
- `granian/_granian.pyi` — stubs for the new Rust API.

The business listener and workers are never touched by these calls; the main
process PID is unchanged. Slow/blocked metrics receivers are isolated on their
own exporter runtime/connection tasks and cannot block business request
handling or completion counters.

## Driver

`scenario/metrics_switch.py` runs the full acceptance flow with real HTTP/1.1
connections and `/proc/<pid>/fd` + `/proc/net/tcp` listener evidence:

- baseline short-request P99 (4×150 `/ping`);
- active long stream (`/stream`, ~5 s of chunks) and a reused keep-alive
  business connection spanning the whole switch;
- `metrics_switch` to a new port and assertions that BOTH old and new metrics
  addresses serve and that both listener FDs exist;
- a trickle/blocking old metrics receiver held open while 800 short business
  requests run; asserts zero errors and P99 ratio ≤ 1.2× baseline;
- a last valid scrape, then `metrics_withdraw` of the old address; asserts the
  old port refuses new connections (and its listener FD is gone) within 1 s of
  the last valid scrape completing; a scrape accepted just before withdrawal
  still completes;
- new metrics and the business listener/long stream/keep-alive survive;
- the business completion counter reconciles exactly with observed 200
  responses (including the stream and keep-alive requests);
- `inproc` mode reports `pid` = driver PID (embedded topology); `cli` mode
  spawns the real `granian` CLI with `--metrics-control-socket` and asserts
  the main PID stays alive and unchanged, with the business worker in a child
  process.

Every check prints `SCENARIO_REPORT {"check": ..., "ok": ...}` and the process
exits non-zero on the first failed assertion.

## Run in the Linux lab

The lab entrypoint (`/opt/feedback/linux_entry.py`) copies `/work/granian`
Python sources into `/tmp/lab-import/granian` and overlays the **seed**
prebuilt `_granian.cpython-313-*.so` from the image. With the seed extension
the manager uses the legacy `MetricsExporter.run` fallback (multi-generation
switch/withdraw/timing/control still work; drain counters are unavailable and
the driver skips FD-counter assertions accordingly, reporting `drainable: false`).

To exercise the new drainable Rust path, rebuild the extension for the lab
Python first (Cargo registry/cache and toolchain are in the image):

```bash
python3 .lab/lab.py --seconds 240 -- bash scenario/build_native.sh
```

The build writes artifacts to `/work/target` (persisted across disposable lab
containers) and copies the fresh `lib_granian.so` over the shadow extension
inside that build container. The acceptance entry re-overlays the persisted
`.so` into each fresh driver container:

```bash
# in-process embedded topology (full assertions)
python3 .lab/lab.py --seconds 180 -- bash scenario/run_lab_entry.sh inproc

# real CLI + UDS control socket topology
python3 .lab/lab.py --seconds 180 -- bash scenario/run_lab_entry.sh cli
```

`cargo check --lib` for the modified Rust is available via
`bash scenario/cargo_check.sh`.

Note: the lab client containers are memory-capped (760 MiB); a full debug
codegen of the final `_granian` cdylib can be OOM-killed in that cap.
`scenario/build_native_tiny.sh` tries a high codegen-unit override for the
final crate; `cargo check` validates the sources under the cap, and the
Python fallback keeps the black-box flow runnable with the seed extension.
