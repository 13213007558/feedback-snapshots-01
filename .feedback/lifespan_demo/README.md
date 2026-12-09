# Deployment-generation acceptance demo (FB-20261209-SS-R31)

End-to-end harness for Uvicorn's in-process lifespan **state generations**.
It runs a real `uvicorn` subprocess (optionally under `strace`), drives raw
HTTP/1.1 keep-alive connections, and applies five state changes plus one
rollback through the operator control file.

## What it proves

* **One PID throughout** — the server is started once; every request reports
  the same `pid`, and `strace` shows a single `bind`/`listen`.
* **Streaming requests are pinned to one generation** — a `/stream` response
  that is admitted before a change reports the same `version` *and* resource in
  its `head` and `tail` chunk, while a request admitted after the confirmed
  change reports the new `version`.
* **Switch and withdraw in-process** — five `switch` commands and one
  `rollback` are applied by the running process via
  `--lifespan-state-control-file`; no restart, no re-run of startup.
* **At most two transitional generations** — the status timeline never shows
  more than two retired generations holding resources at once.
* **Resource release points** — resources for dropped generations are closed at
  the moment the registry evicts them; `/release` returns the release log with
  timestamps.
* **Side short-request path** — zero failures and P99 < 70 ms on fresh
  connections sampled right after each change.

## Run in the Linux lab

```sh
python3 .feedback/lab.py --seconds 200 -- \
  bash -lc 'cd /work && /opt/feedback-venv/bin/python .feedback/lifespan_demo/run_demo.py'
```

The lab image ships `h11`; the default `--http auto` resolves to it. Set
`DEMO_STRACE=0` to skip `strace` (it is enabled when the tool exists).

Evidence is written to `.feedback/lifespan_demo/evidence/<UTC-run-id>/`:
`checks.json`, `server.log`, `status.jsonl`, `strace.log`, and `control`.

## Design

* `demo_app.py` — the ASGI app. Lifespan startup publishes `version 0` and
  registers a release hook on the generation registry. Each request reads
  `scope["state"]["version"]` and uses the resource cached for it; `/stream`
  reports the state at the head and tail separately.
* `run_demo.py` — the driver: starts the process, samples latency, spans a
  switch with a streaming response, applies five changes and a rollback, and
  reconciles PID/retention/release evidence.

The same app and control semantics are exercised by
`tests/test_lifespan_generation_handover.py` (real protocol/server, in-process)
so the core handover is covered without the lab.
