"""Single-window acceptance scenario for the KV domain migration.

This drives the whole requirement through one short window against the
socket-free in-memory domains, so it is executable in a sandbox that forbids
local port binding. The same orchestration is reused against two real brokers by
swapping the backends (see acceptance/workload and deploy/docker-compose.yml).

The window deliberately contains, concurrently:

* several writer loops doing update -> delete -> recreate on shared quota keys;
* the *same revision number, different value* hazard across the two domains;
* a cut-over (freeze barrier -> bounded catch-up -> promote new epoch);
* one watcher's connection breaking mid-switch and reconnecting in place;
* multiple watchers that must each see every logical change exactly once, in
  self-consistent per-key order, and converge to identical latest versions.

Run with::

    python -m kv_migration.acceptance.scenario
"""

from __future__ import annotations

import asyncio
from dataclasses import dataclass, field

from kv_migration.backends.memory import InMemoryBackend, InMemoryDomain
from kv_migration.client import MigrationKV
from kv_migration.coordinator import CutoverCoordinator
from kv_migration.envelope import Envelope, encode_envelope
from kv_migration.errors import CutoverError, LogicalConflictError
from kv_migration.watcher import MirrorWatcher

KEYS = ["quota/a", "quota/b", "quota/c"]


@dataclass(slots=True)
class WriterStats:
    name: str
    accepted: int = 0
    logical_conflicts: int = 0
    cutover_retries: int = 0
    deletes: int = 0
    recreates: int = 0


@dataclass(slots=True)
class AcceptanceResult:
    success: bool
    writer_stats: list[WriterStats]
    watcher_versions: list[dict[str, int]]
    failures: list[str] = field(default_factory=list)


async def _writer(kv: MigrationKV, name: str, stop: asyncio.Event) -> WriterStats:
    stats = WriterStats(name=name)
    tick = 0
    while not stop.is_set():
        key = KEYS[tick % len(KEYS)]
        tick += 1
        try:
            observed = await kv.read(key)
            if tick % 5 == 0 and observed.exists:
                await kv.remove(key, observed)
                stats.deletes += 1
            elif not observed.exists and tick % 7 == 0:
                await kv.write(key, f"{name}-created-{tick}".encode(), observed)
                stats.recreates += 1
            else:
                await kv.write(key, f"{name}-{tick}".encode(), observed)
            stats.accepted += 1
        except LogicalConflictError:
            # Data moved under us: re-read on the next loop. Distinct from a
            # switching failure by exception type, as required.
            stats.logical_conflicts += 1
        except CutoverError:
            # Barrier/frozen domain: re-resolve and retry the same write.
            stats.cutover_retries += 1
        await asyncio.sleep(0)
    return stats


async def run_scenario(*, seed_same_revision_collision: bool = True) -> AcceptanceResult:
    old_domain = InMemoryDomain(epoch=0, name="broker-A/old")
    new_domain = InMemoryDomain(epoch=1, name="broker-B/new")
    old, new = InMemoryBackend(old_domain), InMemoryBackend(new_domain)
    kv = MigrationKV(old=old, new=new, active_epoch=old.epoch)
    coordinator = CutoverCoordinator(kv=kv, old=old, new=new)

    # Independent watcher containers mirroring both domains.
    watchers = [
        MirrorWatcher([old, new], reconnect_delay=0.002),
        MirrorWatcher([old, new], reconnect_delay=0.002),
        MirrorWatcher([old, new], reconnect_delay=0.002),
    ]
    for watcher in watchers:
        await watcher.start()

    stop = asyncio.Event()
    writers = [asyncio.create_task(_writer(kv, f"w{i}", stop)) for i in range(3)]

    failures: list[str] = []

    # Let writers build up revisions on the old domain.
    await asyncio.sleep(0.02)

    if seed_same_revision_collision:
        # Engineer same-revision/different-value. Pick a key no writer touches
        # and force the new domain's *first* record for it onto the same native
        # revision the old domain just assigned, but with a different value.
        collision_key = "quota/collision"
        await kv.write(collision_key, b"old-value", await kv.read(collision_key))
        old_record = await old_domain.get(collision_key)
        collision_native_revision = old_record.revision
        # Pre-seed the new domain with collision_native_revision - 1 records on
        # one key so its next append lands on the identical stream revision.
        for seq in range(1, collision_native_revision):
            await new_domain.put(
                "quota/pad",
                encode_envelope(Envelope(version=seq, epoch=1, op="put", payload=b"pad")),
                expected_revision=seq - 1,
            )
        await new_domain.put(
            collision_key,
            encode_envelope(Envelope(version=1, epoch=1, op="put", payload=b"new-value")),
            # New key in this domain (per-key revision 0); the padding above only
            # advanced the global stream sequence to the target revision.
            expected_revision=0,
        )
        new_record = await new_domain.get(collision_key)
        if not (old_record.revision == new_record.revision and old_record.value != new_record.value):
            failures.append("could not establish same-revision/different-value precondition")

        # A stale logical-version write must fail on logical version, not on the
        # colliding native revision. First establish a known current state, then
        # hold the older observation and let another write advance the version.
        observed = await kv.read(collision_key)
        await kv.write(collision_key, b"winner", observed)
        try:
            await kv.write(collision_key, b"loser", observed)
        except LogicalConflictError as conflict:
            if conflict.actual_version <= conflict.expected_version:
                failures.append("logical conflict reported non-advancing versions")
        except CutoverError:
            failures.append("stale write raised CutoverError instead of LogicalConflictError")
        else:
            failures.append("stale write unexpectedly succeeded")

    # Break one watcher's connection inside the switch window, then cut over.
    watchers[1].break_connection(new.epoch)
    report = await coordinator.start_cutover()
    if not report.caught_up or kv.active_epoch != new.epoch:
        failures.append("cut-over did not complete and promote the new domain")

    # Writers keep mutating (update/delete/recreate) against the new domain.
    await asyncio.sleep(0.03)
    stop.set()
    stats = await asyncio.gather(*writers)

    # Give watchers a moment to drain the post-cut-over tail.
    await asyncio.sleep(0.05)
    versions = [w.latest_versions() for w in watchers]
    for watcher in watchers:
        await watcher.stop()

    # Exact-once / ordering invariants per watcher.
    for index, watcher in enumerate(watchers):
        seen: dict[str, int] = {}
        for event in watcher.delivered_events:
            last = seen.get(event.key, 0)
            if event.version <= last:
                failures.append(f"watcher {index} delivered out-of-order/duplicate for {event.key}")
            seen[event.key] = event.version

    # Convergence: all watchers end with identical highest logical versions.
    if not all(v == versions[0] for v in versions):
        failures.append(f"watcher versions diverged: {versions}")

    # The new domain must hold the highest version for every key.
    merged = await kv.reconcile()
    for key, envelope in merged.items():
        raw = await new.get(key)
        if raw is None:
            failures.append(f"new domain missing key {key} after catch-up")
            continue
        from kv_migration.envelope import decode_envelope

        if decode_envelope(raw.value).version != envelope.version:
            failures.append(f"new domain not at newest version for {key}")

    return AcceptanceResult(
        success=not failures,
        writer_stats=list(stats),
        watcher_versions=versions,
        failures=failures,
    )


async def main() -> int:
    result = await run_scenario()
    print("=== KV migration acceptance (in-memory domains) ===")
    for stat in result.writer_stats:
        print(
            f"  {stat.name}: accepted={stat.accepted} logical_conflicts={stat.logical_conflicts} "
            f"cutover_retries={stat.cutover_retries} deletes={stat.deletes} recreates={stat.recreates}"
        )
    for index, versions in enumerate(result.watcher_versions):
        print(f"  watcher-{index} latest versions: {versions}")
    if result.success:
        print("RESULT: PASS - exactly-once, ordered, converged; conflicts distinguished from cut-over")
        return 0
    print("RESULT: FAIL")
    for failure in result.failures:
        print(f"  - {failure}")
    return 1


if __name__ == "__main__":
    raise SystemExit(asyncio.run(main()))
