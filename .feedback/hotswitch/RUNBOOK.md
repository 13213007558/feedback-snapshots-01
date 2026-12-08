# Parser backend hot-switch runbook

Switch a running redis-py service between its two supported RESP parsers — the
pure-Python parser (`_RESP2Parser` / `_RESP3Parser`) and the C `hiredis`
parser — without restarting the process or closing a socket. The goal is to
tell, on a live pre-prod host, whether the CPU cost of large batches is network
wait or response parsing.

## Why this is safe

A parser object is replaced only at a **clean reply boundary**, the moment a
connection is back on its pool's idle list. Two structural guards enforce it:

- **In-use guard** — `ParserHotSwitch._switch_connection` refuses to touch a
  connection that is in the pool's `_in_use_connections`. A batch already in
  flight therefore always finishes on the backend that started it; the parser
  can only change after `release()` returns the connection. Refusals are
  recorded in `coordinator.guard_refusals`.
- **Drain guard** — a parser still holding unread bytes (`SocketBuffer.unread_bytes()
  != 0` for pure Python, `Reader.has_data()` for hiredis) is never swapped, so no
  half-read reply is lost and the socket never desyncs.

The new parser is bound to the **same socket** with the library's own
`Connection.set_parser(...)` + `parser.on_connect(conn)` seam — the same
primitive the RESP2/RESP3 handshake fallback uses on a live connection. The file
descriptor is asserted unchanged after every swap. New connections the pool
creates afterwards inherit the target backend through the pool's
`parser_class` kwarg.

## Run the end-to-end scenario

The sandbox cannot bind a TCP port, so verification drives real socketpairs with
in-memory RESP servers (`fakeredis.py`); every byte still crosses a real socket
and the production parser read path. From `.feedback/`:

```sh
python -m hotswitch.tests            # deterministic invariant tests
python -m hotswitch.demo             # full cutover scenario, writes out/
python -m hotswitch.reconcile out    # reconcile the three evidence ledgers
```

`demo` starts on the pure-Python parser with large pipeline batches in flight and
a continuous tail of short requests, cuts over to hiredis and back, and exits
non-zero if any acceptance condition fails.

## Reconcile the three ledgers

Each run under `out/` writes:

- `report.json` — per-cutover switch events (fd, old/new backend), RSS deltas,
  P99 latency, per-fd socket byte totals, and the exact profiling commands.
- `receipts.jsonl` — one row per short request: unique business id, the backend
  that parsed it, the fd, the real socket bytes read, latency and a reply digest.

`reconcile.py` asserts that: socket byte buckets sum correctly and show reads on
**both** backends; every live fd switched without the fd set ever changing; no
batch was torn; business ids are unique; every receipt has non-zero socket bytes
and hiredis has attributable samples.

## CPU stacks: network wait vs parse

On the Linux pre-prod host use the commands emitted in
`report.json -> profiling`:

```sh
perf record -g --freq 997 -p <pid> -o perf.data -- sleep 20
perf report --stdio -i perf.data --children
```

Run one capture window on each backend. Compare the on-CPU share under the pure
Python parser's `read_response` / `SocketBuffer` frames against hiredis' C
`reader.gets` / `feed` frames. If wall time for a large batch stays high while
on-CPU parser share collapses on hiredis, the remaining cost is network/socket
wait; if it drops with the parser frames, parsing was the bottleneck. On macOS
use the `sample` command from the same report, or the dtrace variant in
`evidence.dtrace_onself_cmd`.

## Acceptance criteria and where they are measured

| Requirement | Evidence |
|---|---|
| No process or socket closed | pid constant; `socket_fds_unchanged`; switch event `socket_fd` equals the original |
| Pre-switch batches finish on their backend | in-use guard + zero `TORN` batches in `report.json` |
| Business ids never repeat | `reconcile` uniqueness check over `receipts.jsonl` |
| Clear new-backend samples | `receipts_by_backend.hiredis > 0` and per-fd hiredis byte totals |
| Identical large binary / nested results | `nested_digests_equal`; large value asserted byte-equal in every batch |
| Short-request P99 within +50 ms | `latency.within_budget` (delta vs steady-state baseline) |
| Extra RSS under 24 MiB | `max_rss_delta_mib`, measured from current RSS (`/proc` on Linux, Mach task info on macOS) |
| Socket reads / CPU stacks / receipts reconcile | `python -m hotswitch.reconcile out` exits 0 |

## Using it against a real pool in a service

```python
from hotswitch import ParserHotSwitch

coordinator = ParserHotSwitch(client.connection_pool)
coordinator.instrument()          # wrap sockets once to count bytes
report = coordinator.cutover("hiredis")   # blocks until all conns converge
# ... measure ...
coordinator.cutover("python")             # switch back the same way
coordinator.restore_hooks()
```

`cutover` blocks until every connection has converged, so by the time it returns
there is no parser still running the old backend on a live socket.
