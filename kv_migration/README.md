# Cross-domain JetStream KV migration

Moves quota state from one JetStream KV domain (broker/bucket) to another while
writers keep doing update → delete → recreate and watchers keep mirroring
locally. The hard part: two independently running KV domains assign their **own**
per-key stream sequence, so revision `5` in the old domain and revision `5` in
the new domain can hold different values. A raw NATS revision therefore cannot
be used as an optimistic-concurrency token across the boundary.

## Core idea: a logical version inside the value

Every stored value is wrapped in an `Envelope` (`kv_migration/envelope.py`):

| field     | meaning                                                            |
|-----------|-------------------------------------------------------------------|
| `version` | globally monotonic, per-key **logical** version (1, 2, 3, …)      |
| `epoch`   | id of the domain that wrote the record                            |
| `op`      | `put` or `delete` (deletes keep the version via a tombstone)      |
| `payload` | user bytes                                                        |

Writers always condition writes on a **logical version**, never on a raw NATS
revision. The native NATS compare-and-swap (`Nats-Expected-Last-Subject-Sequence`)
is still used for transport-level safety, but all conflict *decisions* and all
watcher ordering/dedup use the logical version. Equal revisions in different
epochs are disambiguated by `(version, epoch)`.

## Two distinct failure modes

| exception                | meaning                                   | correct reaction                  |
|--------------------------|-------------------------------------------|-----------------------------------|
| `LogicalConflictError`   | data changed; expected version is stale   | re-read, merge, retry             |
| `CutoverError`           | topology blocked it (barrier/frozen/gone) | re-resolve active epoch and retry |

A stale-version update succeeds **only if the logical version still matches**.
The acceptance suite asserts these two exceptions never get confused.

## Cut-over phases (`coordinator.py`)

```
RUNNING_OLD → BARRIER → CATCHING_UP → RUNNING_NEW
```

1. `BARRIER` — neither domain accepts writes (`activate(None)`; old bucket frozen).
   In-flight writes finish or fail loudly with `CutoverError`; nothing is lost.
2. `CATCHING_UP` — a **bounded replay** copies every old record to the new
   domain. Replay is idempotent: a record is applied only if its logical version
   is newer, so an interrupted catch-up resumes with exactly-once effect.
3. `RUNNING_NEW` — a logical convergence check passes, then only the new epoch
   accepts writes. The old domain stays readable for stragglers.

## Watcher guarantees (`watcher.py`)

`MirrorWatcher` fans in both domains and projects onto logical versions:

- **exactly-once** — a delivered `(key, version)` is never redelivered, even
  across replay overlap or a same-revision/different-value collision;
- **ordered** — per key, versions are delivered strictly ascending; a lower
  version arriving late is dropped;
- **reconnect in place** — a broken stream is restarted from its last native
  revision (`break_connection` models a single client losing its watcher while
  the broker and other watchers stay up);
- **convergence** — after full catch-up every watcher reports identical highest
  versions per key.

## Layout

```
kv_migration/
  envelope.py             # logical-version/epoch record + JSON codec
  errors.py               # LogicalConflictError vs CutoverError
  client.py               # MigrationKV: logical CAS, reads, replica apply
  coordinator.py          # staged barrier → catch-up → promote
  watcher.py              # cross-domain exactly-once ordered mirror
  backends/
    base.py               # Backend protocol, RevisionConflict, open_watch/replay
    memory.py             # socket-free domains (independent revisions, freeze,
                          # disconnect, resumable watch) for sandbox testing
    nats_backend.py       # real nats-py KV adapter for two brokers
  acceptance/
    scenario.py           # single-window scenario, runs without sockets
    deploy/               # Dockerfile + docker-compose (two real brokers)
    workload/             # writer / watcher / cutover container entrypoints
  tests/                  # 29 tests including the acceptance scenario
```

## Run it

### In this sandbox (no sockets needed)

The in-memory backends reproduce two independent revision domains, so the full
scenario — same-revision/different-value, a watcher broken during the switch,
reconnect-in-place, continuous update/delete/recreate — runs with no broker:

```bash
.venv/bin/python -m pytest kv_migration/ -q
.venv/bin/python -m kv_migration.acceptance.scenario
```

### Against two real brokers + independent containers

Requires a host where local port binding and Docker are permitted (this sandbox
blocks both). From the repo root:

```bash
docker compose -f kv_migration/acceptance/deploy/docker-compose up \
  --build --abort-on-container-exit writer watcher-a watcher-b cutover
```

- `broker-old` / `broker-new` are two independent JetStream servers.
- `writer` continuously mutates quota keys and retries through the barrier.
- `watcher-a` / `watcher-b` are independent reader containers; their final
  `WATCHER_DONE` lines must show identical per-key versions.
- `cutover` freezes the old bucket, catches the new one up, and promotes it.

To verify convergence, diff the JSON in the two `WATCHER_DONE` lines; they must
be equal. The in-memory `scenario.py` asserts the same property automatically.
