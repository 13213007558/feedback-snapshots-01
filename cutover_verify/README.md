# T37 verification — 保持批量组枚举在迁移期间可核验

Question: `FB-20261209-SS-T37` (RQ + Redis, profile `gsb-sync`).

This package is the executable acceptance evidence for the group ledger and
dual-Redis cutover support added to `rq/group.py` (and the tolerant group hook
in `rq/job.py`).

## What the library now guarantees

- `Group.enqueue_many(..., local_numbers=[...], entry=...)` records a
  group-scoped local-number ledger `rq:group:<name>:members` (HASH,
  `local_no -> member JSON`) plus a reverse index `:jobindex` and a dense
  `:seq` counter. Registration is queued in the same pipeline as job
  persistence and the legacy `rq:group:<name>` SET, so an accepted member is
  registered atomically with its job.
- The same local number in different groups lives under different group keys
  and maps to distinct RQ job ids; each group enumerates it once.
- `Group.members()` / `Group.audit()` / `Group.inspect_local()` classify every
  member with a fixed number of pipelined round trips and distinguish:
  - job lifecycle states (`queued`, `started`, `finished`, `failed`,
    `canceled`, ...);
  - `result_state=available|cleaned|none` (a terminal job whose result stream
    key was removed/expired is **cleaned**);
  - `state=dangling` (ledger/set reference whose job hash is gone — the
    "missing members" failure);
  - `state=withdrawn` tombstone after `Job.delete()` / `Group.delete_job()`
    (withdrawal never silently drops an accepted member);
  - `state=never_existed` for a local number absent from this group's ledger
    (distinct from a cleaned result).
- `Group.snapshot()` produces a JSON-serializable per-side member snapshot.
- `GroupCutover(old, new).sync(source, target)` transfers the ledger, reconciles
  the legacy SET (including withdrawal tombstones), copies missing job/result
  keys with `DUMP`/`RESTORE` preserving TTL and merges the sequence counter.
  It is idempotent and additive; `compare()` reports ledger divergence.

## Files

- `t37_group_cutover.py` — the three-entry / two-Redis scenario. With
  `LAB_OLD_HOST` set it runs as a lab peer (`--peer $LAB_PEER`); without Redis
  it runs `--backend fake` with three threads over `fake_redis.FakeRedis`.
- `fake_redis.py` — minimal in-process Redis double used only for sandbox
  logic checks (not a performance reference).
- `run_lab.sh` — submits the real `--peers 3` run through
  `.feedback/lab.py` (fresh old/new Redis containers, 240 s budget).
- `run_group_tests_lab.py` — runs `tests/test_group.py` inside the lab against
  `LAB_OLD_HOST` (redirects `RQTestCase`'s localhost scan).
- `run_tests_fake.py` — runs `tests/test_group.py::TestGroupLocalLedger`
  against the in-process double.
- `evidence/` — JSON summaries produced by runs.

## Run the real topology (recommended)

From the repository root on the prepared host:

```sh
./cutover_verify/run_lab.sh            # 3 peer containers + private old/new Redis
```

Each peer executes `python -u cutover_verify/t37_group_cutover.py`; the
coordinator peer prints `T37_SUMMARY {...}` and `LAB_T37_OK`. The scenario
creates 430 accepted writes (3 entries × 130 MAIN members + 40 OTHER-group
members), drives a first OLD→NEW migration, an overlap window with writes to
both instances, a NEW→OLD rollback sync, phase-C writes on OLD and final
bidirectional convergence; it also performs 6 withdrawals, explicit and TTL
result cleanup, and injects one dangling reference (`2002`). It then verifies
every producer receipt on both sides, cross-group same-number separation, the
cleaned/never-existed/dangling/withdrawn distinctions and measures 120
`audit()` calls at 390 members (P99 must be < 100 ms).

Run the unit tests in the same fixture:

```sh
python3 .feedback/lab.py --peers 1 --seconds 240 -- \
  python cutover_verify/run_group_tests_lab.py
```

## Local logic check (no Redis reachable)

```sh
.venv/bin/python cutover_verify/run_tests_fake.py
.venv/bin/python cutover_verify/t37_group_cutover.py --backend fake
```

The fake run exercises the identical phase/assertion code path; its timing is
in-process Python overhead and is NOT the P99 evidence — the lab run is.
