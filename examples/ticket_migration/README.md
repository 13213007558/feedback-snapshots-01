# Live, reversible migration of ephemeral backoff tickets

A self-contained harness that migrates a set of short-lived, TTL-bearing
"backoff tickets" between two **independent** Redis servers while Ruby
processes keep creating, renewing and withdrawing them. It runs a full
migration to the target and a roll back to the source, and proves:

- a withdrawn ticket is never resurrected on either side;
- a successfully renewed ticket expires at the exact instant it was promised,
  readable from either authoritative side;
- normal operation reports zero client failures;
- the two sides' server-reported absolute expiry differs by no more than
  100 ms (the deterministic run achieves 0 ms).

## Why the naive migration fails

Two failure modes show up in a real cutover, and both are reproduced here
before the fix is applied:

1. **Old tickets outlive their withdrawal.** Copying key/value pairs with a
   plain `DUMP`/`RESTORE` or scan-then-`SET` does not carry a deletion. A key
   withdrawn on the source *before or during* the copy still exists on the
   target, and a later backfill or rollback can bring it back.
2. **Fresh tickets vanish / renewals truncate.** Reissuing a relative `TTL`
   (`SET key value PX <ttl>`) on the target restarts the countdown from the
   copy instant, so a ticket renewed just before migration gets a shorter life
   and expires early; a ticket created during the window can be overwritten by
   a stale copy flowing in the other direction.

## The protocol

Three rules, all enforced atomically in server-side Lua
(`lib/ticket_migration/scripts.rb`), never by client read/modify/write:

1. **Absolute deadlines.** Tickets carry an absolute `PEXPIREAT` wall-clock
   instant and renewals use the `GT` guard, so the deadline can only move
   forward and survives a hop unchanged regardless of clock skew. The server's
   `PEXPIRETIME` is the source of truth, not a client-computed TTL.
2. **Permanent tombstones.** Withdrawal deletes the ticket and records its key
   in a tombstone hash (`<key>::tomb`, value = authority epoch). Presence of a
   tombstone vetoes every future create/renew for the whole round trip, and a
   merge that meets one `DEL`s any live copy on its own side. Tombstones are
   scanned separately from the live keyspace, so a withdrawn-and-deleted key is
   still discovered and propagated.
3. **Dual-write cutover, no single-sided gap.** The migration opens a
   dual-write window *before* the first key is copied and keeps it open through
   the target handoff and the rollback. Every mutation is mirrored to both
   servers through the idempotent primitives. Authority handoffs only bump a
   monotonic epoch; they never stop writing to one side.

Authority phases (each gets a fresh epoch):

```
source-only (1)
  --begin_migration--------> dual (2): backfill A -> B, drain
  --bump(:target)----------> target authority, still dual-write (3)
  --bump(:source)----------> source authority, still dual-write (4)
  --final bidirectional drain, verify in converged dual state
```

## Backends

- `Backends::RedisBackend` — real Redis via the `redis` gem; `SCRIPT LOAD`s the
  same Lua and reads `PEXPIRETIME`/`HGET` for verification.
- `FakeRedis` — an in-process, thread-free, socket-free Redis stand-in that
  executes a faithful Ruby mirror of the same Lua. It has an independent,
  explicitly-advanced clock so expiry and clock-skew are deterministic. Both
  backends expose the identical primitive surface.

## Running

Deterministic offline drill (no Redis server, no sockets):

```sh
ruby examples/ticket_migration/run_drill.rb
```

Live drill against two real Redis 7+ servers:

```sh
redis-server --port 6391 --save '' --appendonly no
redis-server --port 6392 --save '' --appendonly no
REDIS_A_URL=redis://127.0.0.1:6391 REDIS_B_URL=redis://127.0.0.1:6392 \
  ruby examples/ticket_migration/run_live_drill.rb
```

Tests:

```sh
ruby test/ticket_migration/ticket_migration_test.rb
ruby test/ticket_migration/concurrency_test.rb
```

The concurrency test spawns real Ruby threads mutating keys while a migrator
scans and merges concurrently, then asserts no revival, no drift and zero
failures; it is deterministic and repeatable.
