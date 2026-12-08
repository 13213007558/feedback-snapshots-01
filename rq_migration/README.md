# Dual-Redis migration for RQ scheduled reservations

Moves RQ-style scheduled work from an old Redis to a new Redis while writers,
schedulers and workers keep running on **both** stores with an overlapping
time window. It guarantees:

* no reservation runs before its scheduled instant;
* no reservation is lost during the cut-over;
* no reservation runs twice, even when two schedulers race;
* cancellations are classified into three explicit outcomes.

## Why this is safe across two independent stores

Two Redis servers cannot share a transaction. The dangerous step is the
promotion of a job from "waiting" (scheduled sorted set) to "ready to run"
(queue), because both an old-side and a new-side scheduler could see the same
due job.

The coordinator makes the **new store the single fencing authority**:

1. Every reservation has a stable `job_id` and is written to a scheduled
   zset (`score = run-at`) plus a payload hash in each store it targets.
2. Promotion requires winning `SET rq:migration:claim:<queue>:<job_id> 1 NX`
   in the **new** store. `SET NX` is atomic, so across both schedulers exactly
   one wins.
3. The winner removes its scheduled copy, records lifecycle state
   (`claimed`) and pushes the id onto one authoritative ready list in the new
   store. The loser just drops its own scheduled copy.
4. A job is only ever considered when `score <= now`, so nothing fires early.
5. The migrator copies every still-waiting old entry into the new store
   idempotently and never overwrites an existing authoritative copy, so a job
   that already left the old scheduled set is never resurrected.

Because only generic primitives are used (ZSET, HASH, LIST, SET-NX), the same
coordinator code runs against two real `redis.Redis` clients and against the
in-memory double used by the tests.

## Cut-over phases

| Phase | Writers | Old scheduler | New scheduler |
| --- | --- | --- | --- |
| `OLD_ONLY` | old store only | ticking | ticking (warm) |
| `OVERLAP` | dual-write both | ticking, fenced | ticking, fenced |
| `NEW_ACTIVE` | new store only | drains residue | owns traffic |
| `DRAINED` | new store only | retired | owns traffic |

Typical operator sequence:

```python
coordinator.enter_overlap()
coordinator.migrate_due_and_pending()   # repeat until it returns 0 new mirrors
# ... traffic dual-writes while both schedulers run ...
coordinator.activate_new()
# wait until coordinator.old_drained() is True
coordinator.mark_drained()
```

## Cancellation outcomes

`coordinator.cancel(job_id)` returns one of:

* `CANCELED` — the job was still waiting (even if its due instant had passed
  but no scheduler had claimed it). The claim fence is taken first so a racing
  scheduler cannot then promote it.
* `ALREADY_RUNNING` — a scheduler already holds the claim fence, i.e. the job
  was enqueued or is executing. It is too late to stop it through scheduling.
* `NOT_SCHEDULED` — unknown id, already terminal, or already canceled.

This directly distinguishes an effective cancel from "already started" and
from "there was nothing to cancel".

## Production wiring

```python
import redis
from rq_migration import build_coordinator

old = redis.Redis(host='redis-old', port=6379)
new = redis.Redis(host='redis-new', port=6379)
coordinator = build_coordinator(old, new, queue='notifications')
```

The runtime containers in `rq_migration/runtime.py`
(`SchedulerProcess`, `WorkerProcess`, `WriterContainer`, `CancelRequester`)
are thin thread drivers used to drive and load-test the coordinator; in a real
deployment they map onto your existing RQ worker/scheduler processes, with the
coordinator owning reservation writes, the claim fence and cancellation.

### Mapping onto real RQ keys

RQ stores scheduled jobs in `rq:registry:scheduled:<queue>` (a zset scored by
run-at) with each job's payload in `rq:job:<id>`. This package deliberately
uses a separate `rq:migration:*` namespace so it can be introduced without
colliding with live RQ keys. Two production integrations are possible:

* **Side-car (default here):** keep reservations under `rq:migration:*` and
  let the included workers execute them. The coordinator fully owns the
  cut-over; nothing about stock RQ has to change.
* **Native RQ keys:** point `key_prefix`/key builders at the standard
  `rq:registry:scheduled:<queue>` zsets and `rq:job:<id>` hashes. The same
  primitives apply (zset + hash + a SET-NX claim fence under a dedicated
  `rq:migration:claim:*` key), so the algorithm is unchanged; only the key
  names differ. No stock RQ module is modified either way.

## Tests and demo

```
.venv/bin/python -m pytest tests_migration/ -q
.venv/bin/python examples/migration_demo.py
```

The suite covers: isolated store primitives, ordered phase transitions,
dual-write, idempotent migration, the exactly-once claim fence under
overlapping schedulers, the three cancellation classes (including ten
concurrent cancels), a 200-reservation end-to-end cut-over, and a latency
comparison whose extra worst-case start lag versus an equal-capacity
single-store run stays within a 200 ms budget.

## Sandbox note

The execution sandbox denies local TCP and Unix-socket binding and denies
package installs, so a real `redis-server` and `fakeredis` cannot be started
here. The coordination layer is therefore exercised against
`rq_migration/memredis.py`, an isolated in-memory implementation of exactly the
Redis surface used. A compatibility test asserts every invoked command exists
with matching arguments on `redis.Redis`, so swapping in two genuine servers
requires no code change — only the two clients shown above.
