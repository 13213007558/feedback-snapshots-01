# Device Catalog Cutover — Dual-Redis Notification Handover

This document specifies the application-layer pattern shipped for
`FB-20261209-SS-T07` ("持续写入时交接 Redis 通知并验证映射"): a Ruby device
catalog index that keeps converging while the catalog moves between two
**independent** Redis instances whose notification connections are both
healthy during the transition.

The reusable implementation lives under `lib/redis/device_catalog/` and is
loaded by `require "redis"` (see `lib/redis.rb`). The runnable end-to-end
drill is `examples/device_catalog_cutover.rb`; offline contract tests are
`test/redis/device_catalog_test.rb`.

## 1. The failure being fixed

The device catalog is stored in Redis. A Ruby application subscribes to
keyspace notifications and refreshes a local query index. When the catalog is
moved to a second, independent Redis instance, the transition window has all
of the following at once:

1. **Pub/sub is fire-and-forget.** A notification is delivered only to
   subscribers connected *at the instant the event is published*. Events
   written before the new subscription is acknowledged, or during a
   reconnect gap, are gone from the transport. Waiting for `subscribe` to
   return only proves the subscription is live from that moment on — it does
   not reconstruct the current dataset or the changes in the boundary window.
2. **Two connections can both be healthy while the streams overlap.** During a
   dual-write / mirror window the same logical commit is written to both
   instances, so the indexer receives two (or more) notifications for one
   effective change, often from different key families (`commit:` and
   `device:` keys). Naive "apply every notification" logic applies the change
   twice.
3. **The source of a mirrored notification is invisible to a plain handler.**
   A raw `psubscribe` block sees a channel and payload but has no notion of
   which Redis instance produced it, so the old/new origin cannot be
   distinguished and the authority decision cannot be made from evidence.
4. **The old instance keeps accepting independent producers after the
   handover.** Those writes are real and healthy; they must not corrupt the
   new authoritative index, but they must remain observable rather than being
   silently dropped.

The required end state (frozen prompt):

> 希望两个 Redis 仍同时接受独立生产者时，索引随权威实例平滑换手。有效提交最终各有一项索引变更，丢失和重复通知都有可区分的状态。健康写入零失败，任一正常索引变更在 500 毫秒内可查询。

## 2. Design in one picture

```
 producer threads / workload drivers
   │  CatalogWriter#write(Commit)            (unique id + monotonic version)
   │  SET <prefix>:commit:<id>   = JSON(commit)   (immutable audit record)
   │  SET <prefix>:device:<dev>  = JSON(commit)   (current-value key)
   ▼
 ┌─────────────────────── OLD Redis (LAB_OLD_HOST) ───────────────┐
 │ keyspace notifications  __keyspace@0__:<prefix>:*             │
 └───────────────▲───────────────────────────────┬───────────────┘
                 │ command client: SCAN/GET/CONFIG/CLIENT KILL      │ psubscribe
 ┌───────────────┴──────────────┐         ┌─────────────────────────┴────────┐
 │ Source(:old)                │         │ Source(:new)                      │
 │  command Redis + Manager    │         │  command Redis + Manager          │
 │  (KeyspaceNotifications)   │         │  (own connection + listener)     │
 └───────────────┬──────────────┘         └──────────────┬──────────────────┘
                 │ notify hints (key/event)               │ notify hints
                 └──────────────► Thread::Queue ◄──────────┘
                                      │
                        optional sweep thread (SCAN reconciliation)
                                      ▼
                        single applier thread (serializes all effects)
                 resolve record (GET) or scan records (pipelined GET)
                                      │
                     StatusLedger#observe  ── dedup / classification
                                      │ apply decision
                                      ▼
                            LocalIndex (mutex-protected)
              append-only Change log (one row per commit id)
              device current view = highest-version commit
                                      │
                                      ▼
                    frontend queries: Index#get / query_by_state
```

Layering reuse: each `Source` owns a `Redis::KeyspaceNotifications::Manager`
(the hardened subscription/reconnect/ack engine from
`specs/keyspace-notifications/`) plus an ordinary command client. The manager
listener threads only enqueue hints; all Redis reads, ledger decisions and
index mutations happen on **one applier thread**, which makes the exactly-once
accounting deterministic. Query threads read the index under its mutex.

## 3. Commit protocol (the application contract)

Every effective catalog change is a frozen `DeviceCatalog::Commit`:

| field | meaning |
| --- | --- |
| `id` | globally unique effective-commit id (`A001`, `B002`, `G01`, ...); the dedup key across both Redis |
| `device_id` | catalog device the change belongs to |
| `version` | monotonic integer in the producer's total order; the device current view keeps the highest |
| `state` | catalog state after the change (`online`, `gap-g0`, ...) |
| `payload` | arbitrary JSON-able change detail |
| `source_tag` | label of the producer process (not the Redis side) |
| `written_at` | epoch seconds stamped immediately before the write (end-to-end latency) |
| `deleted` | tombstone flag |

The writer persists the same JSON to two keys in one pipeline round trip:

- `<prefix>:commit:<id>` — immutable per-commit record; the authoritative
  enumeration of effective commits and the reconciliation source of truth;
- `<prefix>:device:<device_id>` — the device's current-value key that classic
  keyspace notifications conventionally watch.

Dual-writing one `Commit` object (same id, version, timestamp) to OLD and NEW
creates the mirrored notifications; the `Source` name (`old`/`new`) attached
to every observation is the provenance that distinguishes the mirror origin.

Notifications are wake-ups, never the payload: a keyspace message carries the
event name and key, so the applier reads the referenced record (commit keys
name the exact commit; device keys carry the latest commit for that device).

## 4. Distinguishable states

`DeviceCatalog::Status` defines the observable outcome of every observation.
The two incident modes are first-class states with separate counters and
queryable lists — they are never folded into a generic "applied":

| state | meaning | index effect |
| --- | --- | --- |
| `applied_live` | a new authoritative/overlap commit first enters the index via a live notification | exactly one `Change` |
| `gap_recovered` | a new authoritative commit is first seen by reconciliation (attach catch-up, reconnect sweep or periodic sweep) because its notification was lost in the fire-and-forget gap | exactly one `Change`; listed in `report[:lost_recovered]` |
| `duplicate` | a live `:notify` observation of an already applied commit — the mirrored copy from the other Redis, a redelivery, or the second key family | none; recorded in `report[:duplicate_notifications]` with `commit_id`/`source`/`via`/`at` |
| `reconciled_known` | a scan re-found an already indexed commit (idempotent safety sweep) | none |
| `non_authoritative` | an unknown commit observed only on the demoted source after handover (an independent producer still writing OLD) | none; ids in `report[:non_authoritative]` |
| `applied_on_handover` | a previously quarantined `non_authoritative` commit promoted because that source became authority in an explicit switch/rollback barrier | exactly one `Change` |
| `stale` | reserved for a version-guard rejection path | none |

The ledger keeps the full per-commit observation history (each observation
records `source`, `via` (`notify`/`reconcile`) and time), so after a run the
drill verdict and any reviewer probe can distinguish "this change's
notification was lost and reconciled" from "this notification was a duplicate
of an already applied change", and can name the originating Redis.

## 5. Cutover state machine and the smooth handover

`CutoverSynchronizer` tracks `authority` (one source name) and `overlap`:

1. **Single-source (`authority: old`, `overlap: false`)** — OLD is the
   authority; its live commits apply.
2. **Overlap (`overlap: true`)** — attaching the second source opens the
   dual-write window. A commit id presented by *either* source is claimed
   once; every later observation of the same id is a duplicate. This is what
   makes mirrored dual-writes converge regardless of which notification the
   listener threads deliver first.
3. **`handover!("new")`** — the smooth switch barrier:
   - a barrier job drains live hints already queued ahead of the switch;
   - authority flips to `new` and overlap closes under the state lock;
   - a `:handover`-reason reconciliation of NEW runs behind a second barrier,
     so when the call returns NEW's full dataset is projected and the new
     authority is serving queries.
4. **Post-handover** — NEW-only commits apply live; OLD remains subscribed and
   keeps accepting independent producers. Mirrors of NEW commits already
   known to the ledger classify as `duplicate`; OLD-only unknown commits
   classify `non_authoritative` and stay out of the index while remaining
   visible in the report. If the operator switches back with
   `handover!("old")`, the OLD catch-up promotes those quarantined commits as
   `applied_on_handover` (rollback convergence).

**Gap closure has three layers**, because no single mechanism is sufficient:

- subscription is established with the manager's server-ack-confirmed
  `psubscribe` (a `subscribe` return means the pattern is live);
- `Source#reconcile!` scans `<prefix>:*` and pipeline-reads all records on
  attach, on the manager's `on_reconnect` (fired after replay acks), and on a
  configurable periodic sweep (`reconcile_interval`, default 2s; the drill uses
  1s);
- the ledger + immutable commit keys make reconciliation idempotent and make
  a missed notification recoverable as `gap_recovered` rather than silently
  re-applying or dropping.

The drill additionally injects a *real* transport loss:
`Source#kill_pubsub_connections!` issues `CLIENT KILL TYPE PUBSUB` on NEW
(an ordinary command connection issues it; only the subscription connection
is killed). With a widened reconnect backoff the G-series commits written in
the gap have their notifications genuinely lost; the immediate reconciliation
recovers them as `gap_recovered`.

## 6. Public API sketch

```ruby
require "redis"   # loads Redis::DeviceCatalog

old = Redis::DeviceCatalog::Source.connect(
  "old", host: ENV["LAB_OLD_HOST"], port: ENV["LAB_OLD_PORT"], prefix: "catalog"
)
new = Redis::DeviceCatalog::Source.connect(
  "new", host: ENV["LAB_NEW_HOST"], port: ENV["LAB_NEW_PORT"], prefix: "catalog",
  reconnect_attempts: [1.2, 0.5, 1, 2, 4, 8, 16, 30]
)
old.enable_notifications!("KEA") # or set notify-keyspace-events in redis.conf

syncer = Redis::DeviceCatalog::CutoverSynchronizer.new(
  prefix: "catalog", authority: "old", reconcile_interval: 1.0
)
syncer.start
syncer.add_source(old)
# ...phase A writes via CatalogWriter...
syncer.add_source(new)              # overlap window
# ...snapshot migration / dual-writes...
syncer.handover!("new", timeout: 20)

syncer.wait_for_commit("B007", timeout: 5)
syncer.index.get("dev-03")          # thread-safe current record (frontend query)
syncer.report                       # counts, states, latencies, audit change log
syncer.close
```

The writer:

```ruby
writer = Redis::DeviceCatalog::CatalogWriter.new(Redis.new(...), prefix: "catalog", tag: "app-1")
commit = writer.build_commit(id: "C0001", device_id: "dev-1", version: 1, state: "online")
writer.write(commit)                # pipeline SET commit + device keys; counts failures
```

`report` contains: `authority`, `overlap`, `handovers`, `commit_status`
(current per-commit states), `outcome_counts` (per-observation decisions),
`index_changes`, `latency_ms` / `live_latency_ms` (count/min/max/avg/p99),
`lost_recovered`, `duplicate_notifications` (with source provenance),
`non_authoritative`, `applied_on_handover`, and the full `changes` audit.

## 7. Running the verification

### Offline contract tests (no Redis needed)

The suite uses in-memory command/manager doubles but runs the real
synchronizer threads, queue, ledger and index:

```sh
bash .feedback/ruby-env.sh test/redis/device_catalog_test.rb
# 12 runs, 99 assertions, 0 failures
```

It covers exactly-once application, mirror duplicate classification with
source provenance, reconciliation recovery (`gap_recovered`), the old→new
handover barrier, quarantine of demoted-source-only writes, rollback
promotion, out-of-order version projection, the periodic sweep, shutdown and
writer failure accounting.

### Live two-Redis drill in the Linux laboratory

The laboratory worker provisions one `old` and one `new` `redis:7.4-alpine`
container per request and injects `LAB_OLD_HOST/PORT` and
`LAB_NEW_HOST/PORT` on a private network. One invocation must own the whole
scenario because service containers are fresh per request:

```sh
python3 .feedback/lab.py --seconds 240 -- \
  ruby examples/device_catalog_cutover.rb
```

The script runs ~80 effective commits across five phases (old-only, snapshot
reload onto the subscribed NEW instance, dual-write overlap, post-handover
live + mirrors, and an injected pub/sub gap), plus concurrent frontend query
threads and an independent OLD-only producer after handover. Progress goes to
stderr; stdout ends with:

- `DC_CUTOVER_VERDICT { ... }` — machine-readable JSON with all 17 checks and
  the full report;
- `DC_CUTOVER_OK` and exit 0 when every acceptance check holds, otherwise
  `DC_CUTOVER_FAILED` and exit 1 with the failing check details.

Checks bound to the frozen acceptance sentences:

| Prompt requirement | Drill check / evidence |
| --- | --- |
| 两个 Redis 仍同时接受独立生产者 | `both_redis_instances_reachable`; write stats by side (`old`/`new`/`old-stray`); dual-write and stray producer threads; `healthy_writes_zero_failures` |
| 索引随权威实例平滑换手 | `handover_old_to_new` (barrier record), `authority_final_is_new`, `handover_recorded`; phase ordering with drain barriers |
| 有效提交最终各有一项索引变更 | `exactly_one_index_change_per_effective_commit` — change-log id set equals the planned effective set, count equal, no missing/extra |
| 丢失…有可区分的状态 | `lost_notifications_distinguishable_gap_recovered` — G-series after `CLIENT KILL TYPE PUBSUB`, status `gap_recovered` in `report[:lost_recovered]` |
| …和重复通知都有可区分的状态 | `duplicate_notifications_distinguishable` + `duplicate_events_carry_source_provenance` — `duplicate` outcomes/events tagged `old`/`new`; index unchanged |
| 健康写入零失败 | `healthy_writes_zero_failures` over all producer/migration writes |
| 任一正常索引变更 500ms 内可查询 | `normal_change_queryable_within_500ms` — `live_latency_ms.max` and measured write→visible samples both `< 500` (fault-phase G excluded from the healthy sample) |
| 前端索引可查询且并发安全 | `frontend_queries_thread_safe` (3 query threads, zero errors); `index_current_state_matches_last_accepted_commit` |

Local two-instance run (any Redis hosts; the helper starts two throwaway
`redis-server` processes on 127.0.0.1:16379/16380 and cleans them up):

```sh
examples/device_catalog_local_redis.sh --quick   # fast smoke
examples/device_catalog_local_redis.sh            # full workload
```

Or against already-running endpoints:

```sh
DC_OLD_HOST=127.0.0.1 DC_OLD_PORT=6379 \
DC_NEW_HOST=127.0.0.1 DC_NEW_PORT=6380 \
  bash .feedback/ruby-env.sh examples/device_catalog_cutover.rb --quick
```

`--quick` shrinks the workload (22 effective commits) while keeping every
state and phase; `--json-file PATH` additionally writes the verdict JSON.

## 8. Operational notes and limits

- The library does not set `notify-keyspace-events` in managed Redis; the drill
  sets `KEA` at runtime via `CONFIG SET`. Production should configure it in
  `redis.conf` on every instance (and every cluster node).
- Pub/sub remains fire-and-forget: the guarantee delivered here is
  **exactly-once projection of every durable commit record plus observable gap
  recovery**, not zero transport loss. If a commit is written only as a
  notification without a durable record, a gap can still miss it; the
  commit-key protocol is what makes reconciliation complete.
- The periodic sweep interval trades Redis load against recovery time; the
  event-driven path keeps normal changes at sub-millisecond-to-few-ms
  application latency in the drill (budget 500ms with wide margin).
- The component is intentionally framework-agnostic: a Rails/Sinatra app hosts
  one `CutoverSynchronizer` per worker process (like the keyspace manager,
  pub/sub is a broadcast and each process keeps its own index), and serves
  `syncer.index` from its query layer.
