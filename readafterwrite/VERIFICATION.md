# Verification record — T13

All checks below were run from the `workspace-002` worktree with the prepared
`.venv` (Python 3.12, editable asyncpg 0.33.0.dev0 with the local extension).

## 1. Unit / gateway tests (offline, pass)

Command:

```sh
.venv/bin/python -m pytest tests/test_t13_readafterwrite.py -q
```

Result (2026-12-09 22:37 UTC): **11 passed, 1 skipped**.

The skipped test is `test_live_dual_pg_visibility_gate_cutover_and_p99`; it
activates only when `T13_OLD_DSN`/`T13_NEW_DSN` or the lab `LAB_OLD_HOST`/
`LAB_NEW_HOST` variables are present.  The 11 passing tests pin:

- the pure gate: absent -> `WAITING/absent`; older generation ->
  `WAITING/behind_generation` with the stale row retained as evidence;
  `observed >= required` -> `READY`;
- cutover generation/routing pointers and ledger highest-version tracking;
- origin read-your-writes; cross-side absent -> copy -> `READY`;
- the stale-version regression block + honest dual-side views + origin
  fallback labelling;
- `cutover()` invalidating pool generations on both stores;
- switch-back with bidirectional cursor copy satisfying both sides;
- the complete `python -m readafterwrite.experiment --backend memory --quick`
  drill exiting 0.

## 2. End-to-end drill on the in-memory twin (pass)

Command:

```sh
.venv/bin/python -m readafterwrite.experiment --backend memory --quick \
  --json-out <tmp>/t13-memory-report.json
```

Observed `T13_METRICS` (one representative run):

```json
{"backend": "memory", "write_total": 2841, "write_failures": 0,
 "read_errors": 0, "read_samples": 3768, "read_p99_ms": 0.078,
 "p99_limit_ms": 65.0, "waiting_absent_observed": 1,
 "waiting_behind_observed": 1, "waiting_resolved": 112,
 "stale_generations_blocked": 1,
 "cutovers": [{"generation":1,"target":"new","phase":3},
              {"generation":2,"target":"old","phase":5},
              {"generation":3,"target":"new","phase":5}],
 "receipt_count": 61, "violations": []}
T13_VERDICT PASS
```

This exercises the full scenario orchestration, concurrency, cutover state
machine, copy cursors, gate transitions, terminal table and metrics.  The
memory backend is a faithful interface twin (same async method surface); it
does not prove wire/SQL behaviour.

## 3. SQL dialect validation on real PostgreSQL engine semantics (pass)

The exact DDL and every parameterised statement in `store.py` were executed
against two independent in-process PGlite 0.5.8 instances (PostgreSQL 18.3
WASM), including `INSERT ... ON CONFLICT ... RETURNING` with
`txid_current()`, the `(number, version DESC)` hot lookup, the `seq > $1`
cursor paging copy, the progress upsert, and
`txid_current()::text` / `pg_current_wal_lsn()::text` evidence.  All
statements executed; cursor copy paging and the stale `v1 < required v2`
gate were confirmed.  Note: `ON CONFLICT DO NOTHING RETURNING` returns no row
for a skipped conflict; `SideStore.record_version` handles this with the
exact-key fallback `SELECT` that the Python implementation uses.

## 4. Live two-instance PostgreSQL via the prepared Linux lab (blocked by fixture outage)

The canonical live command is provided and ready:

```sh
python3 .feedback/lab.py --seconds 240 -- bash tools/t13_lab_check.sh
```

It runs, inside the `feedback-sysstore:20261210` client container against the
worker-provisioned independent `old`/`new` `postgres:17-alpine` containers:

1. `python tools/t13_lab_entry.py pytest tests/test_t13_readafterwrite.py`
   (the live PG test then runs the real gate/cutover/P99 check with
   `LAB_*` DSNs);
2. `python tools/t13_lab_entry.py experiment --quick`
   (the full dual-PG drill with `T13_VERDICT` and `T13_METRICS`).

During this session the shared Lima `sysstore` fixture was out of disk
space inside the guest, so every lab request — across many concurrent jobs
(not only this task) — failed with one of:

```
nerdctl ... level=fatal msg="filesystem error write
  /home/apple.guest/.local/share/nerdctl/filesystem-ops/...: no space left on device"
...
running bootstrap script ... FATAL: could not write to file "pg_wal/xlogtemp.40":
  No space left on device
initdb: removing contents of data directory "/var/lib/postgresql/data"
...
write /home/apple.guest/.config/cni/net.d/default/nerdctl-fs*.conflist:
  no space left on device
```

The failure progressed from nerdctl rootfs staging (21:56 UTC) to PostgreSQL
`initdb` WAL writes (22:14 UTC) to CNI config writes (22:34 UTC), i.e. the
Lima VM's root filesystem is full.  The agent sandbox used for this session
denies the Lima control socket / loopback and local socket binding
(`Operation not permitted`), and SysV `shmget` fails with ENOSPC, so the
fixture could not be cleaned or a local PostgreSQL started from the agent
shell.  Two background retry loops (~46 lab attempts over 40 minutes) all
hit the same fleet-wide condition; sibling jobs 76367, 76379, 76450 and
others recorded identical errors.

The operator recovery is to free space inside the Lima guest, e.g.:

```sh
LIMA_HOME=/Users/apple/.local/share/feedback/lima-74736 \
  /Users/apple/Documents/用户反馈项目/batches/feedback-20261208-system-storage-116/preparation/local-tools/lima/bin/limactl \
  shell sysstore -- sudo nerdctl system prune -af   # or prune unused images/containers/logs
```

after which `tools/t13_lab_check.sh` is the single reproducible live
acceptance command.  The desktop-review environment for this batch has
already demonstrated local dual-PostgreSQL verification (embedded
PostgreSQL 18.6 / PGlite TCP pairs with asyncpg), so the same suite can be
run with `T13_OLD_DSN`/`T13_NEW_DSN` pointed at any two independent clusters.
