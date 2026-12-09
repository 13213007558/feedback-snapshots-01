# `device_cutover` — per-field TTL cutover for the device-registration hash

Migration of one device-registration hash (`H`) between two **independent**
Redis deployments while three producer processes keep writing values,
revoking fields and extending field leases.  The failure modes from the drill
are structural:

* copying the whole hash from a snapshot replays pre-expiry fields after their
  deadline and **resurrects** them;
* a plain `HSET`/whole-key TTL move can leave an updated field carrying a
  stale deadline (or inherit the key-level TTL), so the field **expires
  early**;
* two independent instances do not share a generation, so last-writer-wins
  replication can lose a delete/re-add pair or collide versions across a
  cutover.

This package fixes the migration at the granularity of **one hash field**.

## Model

For a hash `H` and a prefix `P` it uses:

| Key | Kind | Purpose |
| --- | --- | --- |
| `P:devreg` | hash | the registration data; short fields use native Redis 7.4 field TTL (`HPEXPIREAT`, absolute ms), long fields have no TTL (`HPERSIST`). No key-level TTL is ever used for field lifetimes. |
| `P:devreg:ver` | hash | monotonic fencing version per field. The entry outlives the field, so it is also the tombstone that blocks stale replays after expiry/delete. |
| `P:idem:<change-id>` | string | idempotency marker `version`, with a bounded TTL, so retries of a partially observed write return the original receipt instead of minting a second version. |
| `P:ctl` | string JSON | control generation `{gen, active: old|new}`, written to **both** deployments; writer processes poll both and adopt the highest generation. |
| `P:fence` | string | presence-only fence on the outgoing authority; the authority Lua script rejects every new mutation while it exists. The incoming side's fence is cleared on each switch. |

Every mutation is one atomic Lua call.  The authority assigns
`version = HGET(P:devreg:ver, field) + 1`, applies value **and** the field's
absolute deadline in the same script, and records the version.  The replica
script applies a change only when its version is strictly newer than the
metadata high-water mark, so delayed/out-of-order/snapshot copies (including a
copy applied after the field crossed its expiry instant) are skipped.

Deadlines are absolute Unix milliseconds computed once when the business
change is created and reused on retries and replication.  Updating a field
always carries the complete intended lifetime (`set` with `ttl_ms`/`pxat_ms`,
or `persist`), so an update can never inherit a previous deadline.  Each field
has its own deadline; touching one field never affects another.

## Cutover / rollback protocol

`CutoverManager.switch_authority(target)` (used by `cutover_to_new()` /
`rollback_to_old()`):

1. Version-fenced reconciliation drains the outgoing side into the incoming
   side.
2. The outgoing authority is fenced atomically; any still-routing writer gets
   `FENCED`, refreshes the control generation and retries the same change id
   on the new authority.
3. The incoming fence is cleared and the new control generation is published
   to both Redis instances.
4. After a short propagation settle, a second drain covers a pre-fence write
   whose synchronous fanout was delayed.

Because all accepted changes mirror the same per-field version to the other
side on the write path and reconciliation is version-fenced, the version
sequence stays shared across switches; rollback is the same protocol in the
opposite direction and preserves changes accepted on the former new authority.

## API

```python
from device_cutover import Change, CutoverManager

manager = CutoverManager.from_env("dc-drill")  # LAB_OLD_HOST/PORT, LAB_NEW_HOST/PORT
manager.bootstrap("old")

# Long-lived field
manager.submit(Change.set_field("device-42", "registered", ttl_ms=None))
# Short-lived lease with an absolute deadline derived from ttl_ms
manager.submit(Change.set_field("device-7", "lease", ttl_ms=15_000))
# Extend only the deadline (value untouched)
manager.submit(Change.extend("device-7", ttl_ms=60_000))
# Revoke (tombstone retained; stale copies can never resurrect it)
manager.submit(Change.delete("device-9"))

manager.cutover_to_new()   # writers keep running; fenced stale writers redirect
# ... writes now land on NEW and fan out to OLD ...
manager.rollback_to_old()

report = manager.reconcile("old", "new")     # per-field version-fenced sync
table  = manager.reconciliation_table(["device-7", "device-9"])
```

`Endpoint(side, redis_client)` also accepts an injected `redis.Redis`
(including `Redis.from_url("unix://...")` or two locally spawned servers) for
independent probes.

## Acceptance drill

`device_cutover/scenario.py` is the three-production-process drill described
by `FB-20261209-SS-T01`.  Under the batch laboratory it runs unchanged with
`LAB_PEER=0,1,2` and `LAB_PEERS=3`: peers 1/2 are writer processes; peer 0 is
also a writer and drives the timeline.  It injects:

* `ghost`: a short field that expires, followed by the exact pre-expiry
  snapshot copy group replayed **across the expiry instant** on both sides;
  the field must stay absent with its tombstone version;
* `reborn`: a genuinely new registration after expiry, which must reappear
  with a new version and fresh deadline;
* `fresh`: updated before its old deadline and extended; after the old deadline
  passes it must still be live with the **last accepted** absolute deadline;
* `neighbor`: an independent short field that expires on its own schedule
  without affecting `fresh`; `long-stable` stays persistent;
* a reversed delivery probe (version 11 set applied before version 10 delete)
  proving an out-of-order delete cannot erase newer state;
* OLD->NEW cutover and NEW->OLD rollback while all writers run, with
  post-switch writes on each authority and stale replay rounds;
* a 10,000-field memory measurement of the added version-metadata hash
  (gate: <= 8 MiB per 10k fields);
* merged per-write P99 latency (gate: < 40 ms) and zero write failures.

It prints the per-field OLD-vs-NEW reconciliation table and every `[CHECK]`
verdict, writes `peer-*.json` / `summary.json` under the evidence root and
exits non-zero on any failed invariant or gate.

Run inside the prepared Linux laboratory (two independent Redis 7.4
containers are provisioned by `.feedback/lab.py`):

```sh
bin/device_cutover_drill                 # full 3-peer acceptance (~3 min)
QUICK=1 bin/device_cutover_drill         # compressed 3-peer timeline
PEERS=1 MODE=selftest bin/device_cutover_drill
```

Or directly against two Redis endpoints (for example two locally spawned
`redis-server` processes with `LAB_OLD_HOST/PORT` and `LAB_NEW_HOST/PORT`):

```sh
python -m device_cutover.scenario --mode selftest
python -m device_cutover.scenario --quick --evidence-root ./evidence
```

Integration tests (skip automatically without endpoints):

```sh
LAB_OLD_HOST=127.0.0.1 LAB_OLD_PORT=6380 \
LAB_NEW_HOST=127.0.0.1 LAB_NEW_PORT=6381 \
PYTHONPATH=. python -m pytest tests/test_device_cutover.py -v
```

## Files

* `protocol.py` — Lua authority/replica scripts, `Change`/`Receipt`.
* `store.py` — `Endpoint`, `Keys`, `CutoverManager`, reconciliation, stats,
  memory gate.
* `scenario.py` — `Drill`, `Writer`, CLI and the 3-peer timeline.
* `__main__.py` — `python -m device_cutover`.
* `../../tests/test_device_cutover.py` — real-Redis integration tests.
* `../../bin/device_cutover_drill` — laboratory wrapper.
