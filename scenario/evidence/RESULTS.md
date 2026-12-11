# Verification evidence (Linux lab, image `feedback-sysstore:20261212`)

All runs execute inside the isolated Linux lab container with `/work` = this
workspace. The lab entrypoint overlays the **initial-commit seed**
`_granian.cpython-313-aarch64-linux-gnu.so`; the new Python manager therefore
uses its legacy-exporter fallback (`drainable=false`). The new drainable Rust
path (`MetricsExporter.serve_generation` / `MetricsEndpointStats`) passes
`cargo check --lib`; a full debug codegen of the final cdylib is OOM-killed by
the lab client's 760 MiB cgroup cap (`cargo check` fits), so the fallback path
is what the black-box runs exercise end-to-end. Rebuild with
`bash scenario/build_native.sh` in an unconstrained environment;
`run_lab_entry.sh` then overlays `/work/target/debug/lib_granian.so` and the
same driver automatically enables the drain-counter/FD assertions.

## `scenario/metrics_switch.py inproc` — 22/22 checks PASS
Log: `inproc-fallback-22checks.log` (command:
`python3 .lab/lab.py --seconds 180 -- bash scenario/run_lab_entry.sh inproc`).

Key measurements (final run):
- Baseline short-request P99 = 3.988 ms (4x150 `/ping`, 0 errors).
- With a persistently trickle-blocked OLD metrics receiver while 800 short
  business requests run: P99 = 4.140 ms, ratio **1.038x** of baseline (limit 1.2),
  800/800 200, zero errors; a fresh scrape on the same blocked generation still
  returns 200 in ~0.1 ms.
- Switch brings generation 2 on the new port; OLD and NEW metrics both return
  `granian_` text and both listener FDs appear in `/proc/<pid>/fd` +
  `/proc/net/tcp` alongside the business port.
- Withdraw OLD: old port refuses new connections and its listener FD disappears
  within the 1 s bound measured from the last valid scrape; a scrape accepted
  just before withdrawal completes 200; generation reaches `drained`.
- NEW metrics and the business listener stay up; a pre-switch keep-alive business
  connection serves another request; the 40-chunk `/stream` long flow is
  delivered in full (`chunk-00..chunk-39` + `stream-end`).
- Business completion counter delta (1483) exactly equals observed successful
  customer responses (warm 80 + baseline 600 + blocked-phase 800 + 2 keep-alive
  + 1 stream). PID is the driver process throughout.

## `scenario/metrics_switch.py cli` — 16/16 checks PASS
Log: `cli-control-16checks.log` (command:
`python3 .lab/lab.py --seconds 200 -- bash scenario/run_lab_entry.sh cli`).

Real `python -m granian` MPServer topology with
`--metrics-control-socket /tmp/granian-metrics-switch-1.sock`:
- Main Granian PID 8 stays alive and unchanged; business is served by worker
  child PID 10 (metrics live in the main process, as designed).
- UDS control `ping/switch/withdraw/drain` all succeed; switch adds generation
  2 on the new port with both addresses serving; `/proc` tree shows old+new
  metrics ports in the main PID and the business port in the worker child.
- Blocked OLD receiver phase: baseline P99 3.796 ms vs during 3.748 ms
  (**ratio 0.987**), zero errors.
- Withdraw via control socket stops OLD within 1 s; `drain` ack true; after
  withdrawal the tree has OLD gone while NEW + business remain; keep-alive and
  the 30-chunk stream complete; main PID unchanged at the end.

## Repository tests
- `pytest tests/test_metrics_switch.py` — 2 passed (`pytest-new-tests.log`,
  re-run after ruff formatting with the raw-socket HTTP helper: 2 passed).
- `pytest tests/test_embed.py tests/test_cli.py tests/test_sysmon.py` —
  15 passed (`pytest-touched-subset.log`).
- Full `pytest tests` — 176 passed, 4 skipped, 2 failed
  (`pytest-full-suite.log`): only
  `tests/test_uds.py::test_uds_configurable_file_permission[mt,st]` with
  `Address already in use` on the fixed `granian.sock` path located on the
  `/work` virtiofs bind mount. Verified environmental: `test_uds.py` passes its
  non-TLS cases (10 passed) when run from `/tmp` so the Unix socket lives on
  the container overlay fs; the remaining TLS-UDS errors there are only because
  the relocated cwd breaks the tests' relative `tests/fixtures/tls` paths.
  Metrics are disabled in all UDS tests and this change does not touch UDS
  socket setup.
- `cargo check --lib` (lab toolchain, modified `src/metrics.rs`) — finished
  successfully.
- `ruff check` / `ruff format --check` on the changed Python files (project
  config) — all checks passed / already formatted.
