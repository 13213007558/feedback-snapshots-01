# Dual-Redis Scheduled-Job Migration — Implementation Plan

Context: RQ scheduled jobs live as job hashes plus a `ScheduledJobRegistry`
zset (score = run-at epoch). Goal: move traffic old Redis -> new Redis while
schedulers/writers overlap in time, with no lost / early / duplicate runs and
cancellations classified correctly.

Sandbox constraint: local TCP and unix-socket binding is denied (EPERM) and
pypi egress is denied, so a real `redis-server` and `fakeredis` cannot run
here. All coordination code uses generic Redis primitives only; an in-memory
Redis double (`rq_migration/memredis.py`) backs the end-to-end harness. Point
the same code at two real Redis sockets in production.

## Stage 1: In-memory Redis double + primitives
**Goal**: Two independent stores supporting zset/hash/list/string/pubsub-ish
ops and an atomic SET-NX fence, enough for RQ-style scheduling.
**Success Criteria**: Independent keyspaces; zrangebyscore ordering;
atomic claim; unit tests pass.
**Tests**: `tests_migration/test_memredis.py`
**Status**: Complete

## Stage 2: Migration coordinator (dual write, claim fence, phases)
**Goal**: Phases OLD_ONLY -> OVERLAP -> NEW_ACTIVE -> DRAINED; dual-write
scheduler; NEW-store claim fence guarantees exactly-one promotion; idempotent
state migrator copies old scheduled entries without clobbering newer copies.
**Success Criteria**: No job lost/early/duplicated under overlap.
**Tests**: `tests_migration/test_coordinator.py`
**Status**: Complete

## Stage 3: Cancellations classified before/after due time
**Goal**: Cancel returns CANCELED / ALREADY_RUNNING / NOT_SCHEDULED across
both stores, safe under concurrent scheduling.
**Success Criteria**: 10 concurrent cancels; categories match ground truth.
**Tests**: `tests_migration/test_cancel.py`
**Status**: Complete

## Stage 4: End-to-end 200 reservations + 10 concurrent cancels + latency
**Goal**: Multi scheduler + writer containers overlapping; workers on both
stores; assert counts, no dup/early, and p-max start lag vs single-store
baseline <= 200 ms.
**Tests**: `tests_migration/test_e2e.py`
**Status**: Complete
