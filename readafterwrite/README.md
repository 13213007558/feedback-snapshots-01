# readafterwrite — confirmed-write visibility across PostgreSQL cutovers

Reference implementation for feedback task **FB-20261209-SS-T13**
（切换后读结果保持对已经确认的提交可见）on top of `asyncpg`.

Two **independent** PostgreSQL instances (`old`, `new`) are used as two
separate timelines — exactly the private-lab fixture where each side is a
fresh `postgres:17` container with its own data directory.  They are not
replicas and their global progress numbers (sequence high-water marks,
WAL LSNs, transaction counters) are **not comparable across histories**.
Comparing those numbers is the failure in the drill: both sides can show
similar counters while a confirmed number is absent on the read side or
visible only at an older generation.

## The contract

A customer write is committed on the current authoritative side in one local
transaction and returns a receipt `(number, version, origin, xid, seq)`.
`version` is a **per-number monotonic generation** assigned by the write
protocol and preserved by the version-gated copy.  Every read by confirmation
number evaluates one pure gate (`readafterwrite.core.decide_gate`) against the
newest committed generation of that number visible on the routed side:

| target state | decision | meaning |
| --- | --- | --- |
| row with `version >= receipt.version` | `READY` | the answer satisfies the confirmed write; row returned |
| no row | `WAITING / absent` | explicit waiting state, never an empty "not found" |
| row with `version < receipt.version` | `WAITING / behind_generation` | the older payload is evidence only; it is never served as the confirmed version |

The gate is non-blocking: a query is one indexed `ORDER BY version DESC LIMIT 1`
lookup plus an in-memory decision.  Catch-up copying runs in a separate
background loop; unrelated reads are never blocked on replication lag.

`inspect(number)` returns the truthful per-side state.  A lagging instance is
never reported as caught up; the optional origin-fallback customer read labels
the true serving side and keeps the routed side's `WAITING` visible.

## Cutover mechanics

* `ReadAfterWriteGateway` owns one `asyncpg.Pool` per side, permanently bound
  to that DSN (pools are never repointed between hosts).
* `cutover(target)` bumps a routing generation, moves write+read pointers, and
  calls `Pool.expire_connections()` on both pools so pooled connections are
  replaced on next acquire — the asyncpg pool-identity boundary of a switch.
  Pooled connections otherwise return through `PoolConnectionHolder.release`
  and `Connection.reset` session cleanup.
* `replicate_once` pages the source timeline by its **local** `seq` cursor
  (used only for paging one history) and inserts into the target with
  `ON CONFLICT (number, version) DO NOTHING`, so bidirectional loops and
  repeated switch-backs are idempotent.  Satisfaction is always decided by
  the per-number version gate, never by LSN/counter comparison.

## Layout

- `core.py` — enums, `Receipt`, `SideView`, `GateDecision`, pure gate,
  `CutoverState`, `ReceiptLedger`.
- `store.py` — `SideStore` (asyncpg), `MemorySideStore` (offline twin),
  DDL and `resolve_dsn()` (`T13_<SIDE>_DSN` or `LAB_<SIDE>_HOST/PORT/...`).
- `gateway.py` — `ReadAfterWriteGateway`, customer read, `wait_ready`,
  cutover and incremental replication loops.
- `experiment.py` — the end-to-end drill with terminal side-by-side
  transaction-visibility vs receipt output and P99 metrics.
- `../tests/test_t13_readafterwrite.py` — pure + in-memory gateway tests and
  env-gated live dual-PostgreSQL tests (including a 300-query P99 check).
- `../tools/t13_lab_check.sh` / `tools/t13_lab_entry.py` — one-shot entry for
  the isolated Linux lab (`python .feedback/lab.py --seconds 240 -- bash tools/t13_lab_check.sh`).

## Run

Offline logic drill (no database; in-memory twin):

```sh
.venv/bin/python -m readafterwrite.experiment --backend memory --quick
.venv/bin/python -m pytest tests/test_t13_readafterwrite.py -q
```

Against two real PostgreSQL instances (the lab exports `LAB_OLD_HOST`,
`LAB_NEW_HOST`, `LAB_USER`, `LAB_PASSWORD`, `LAB_DB`):

```sh
python -m readafterwrite.experiment --quick
# or explicit DSNs:
T13_OLD_DSN=postgresql://lab:lab@old:5432/lab \
T13_NEW_DSN=postgresql://lab:lab@new:5432/lab \
python -m readafterwrite.experiment --json-out t13-report.json
```

Inside the prepared Linux fixture from the repository host:

```sh
python3 .feedback/lab.py --seconds 240 -- bash tools/t13_lab_check.sh
```

The drill prints `T13_RECEIPT` (call receipts), `T13_VISIBILITY` (actual
per-instance `xid`/`seq`/`pg_current_wal_lsn()` evidence alongside the gate),
`T13_METRICS` (write failures, read P50/P95/P99, waiting transitions, cutovers)
and `T13_VERDICT PASS` only when write failures are zero, read errors are
zero, every confirmed number resolves to at least its version on the current
read side, the stale-generation case is blocked, and small-query P99 is below
65 ms.
