from __future__ import annotations

import asyncio

import pytest

from kv_migration.backends.memory import InMemoryBackend, InMemoryDomain
from kv_migration.client import MigrationKV
from kv_migration.coordinator import CutoverCoordinator
from kv_migration.watcher import MirrorWatcher


async def _drain(watcher: MirrorWatcher, count: int, timeout: float = 2.0) -> list:
    events = []
    for _ in range(count):
        events.append(await watcher.next_event(timeout=timeout))
    return events


async def test_watcher_delivers_each_logical_change_once(domains) -> None:
    old, new = domains
    kv = MigrationKV(old=InMemoryBackend(old), new=InMemoryBackend(new), active_epoch=0)
    watcher = MirrorWatcher([InMemoryBackend(old), InMemoryBackend(new)])
    await watcher.start()
    try:
        for i in range(5):
            await kv.write("k", f"v{i}".encode(), await kv.read("k"))
        events = await _drain(watcher, 5)
        versions = [e.version for e in events]
        assert versions == [1, 2, 3, 4, 5]
    finally:
        await watcher.stop()


async def test_overlap_across_cutover_is_deduplicated(domains) -> None:
    old, new = domains
    old_backend = InMemoryBackend(old)
    new_backend = InMemoryBackend(new)
    kv = MigrationKV(old=old_backend, new=new_backend, active_epoch=0)

    # Two records on the old domain.
    await kv.write("k", b"v1", await kv.read("k"))
    await kv.write("k", b"v2", await kv.read("k"))

    # New domain independently holds the SAME logical versions (cut-over copy).

    for raw in old.snapshot():
        await new.put("k", raw.value, expected_revision=await _expected_for(new, "k"))

    watcher = MirrorWatcher([old_backend, new_backend])
    await watcher.start()
    try:
        events = await _drain(watcher, 2)
        # Exactly-once: overlapping replicas must not redeliver versions 1,2.
        assert [e.version for e in events] == [1, 2]
        with pytest.raises(asyncio.TimeoutError):
            await watcher.next_event(timeout=0.15)
    finally:
        await watcher.stop()


async def _expected_for(domain: InMemoryDomain, key: str) -> int:
    current = await domain.get(key)
    return 0 if current is None else current.revision


async def test_watcher_reconnects_in_place_after_disconnect(domains) -> None:
    old, new = domains
    backend = InMemoryBackend(old)
    kv = MigrationKV(old=backend, new=InMemoryBackend(new), active_epoch=0)

    watcher = MirrorWatcher([backend], reconnect_delay=0.005)
    await watcher.start()
    try:
        await kv.write("k", b"v1", await kv.read("k"))
        first = await watcher.next_event(timeout=1.0)
        assert first.version == 1

        # Break this watcher's connection while the domain keeps serving, then
        # write a new record; the in-place reconnect resumes from the token.
        watcher.break_connection(old.epoch)
        await asyncio.sleep(0.03)
        await kv.write("k", b"v2", await kv.read("k"))

        second = await watcher.next_event(timeout=1.0)
        assert second.version == 2
        assert watcher.latest_versions() == {"k": 2}
    finally:
        await watcher.stop()


async def test_full_catchup_converges_all_watchers(domains) -> None:
    old, new = domains
    old_backend, new_backend = InMemoryBackend(old), InMemoryBackend(new)
    kv = MigrationKV(old=old_backend, new=new_backend, active_epoch=0)
    coordinator = CutoverCoordinator(kv=kv, old=old_backend, new=new_backend)

    # Two independent watchers mirroring both domains.
    watcher_a = MirrorWatcher([old_backend, new_backend], reconnect_delay=0.005)
    watcher_b = MirrorWatcher([old_backend, new_backend], reconnect_delay=0.005)
    await watcher_a.start()
    await watcher_b.start()
    try:
        for i in range(6):
            key = f"tenant/{i % 3}"
            await kv.write(key, f"q{i}".encode(), await kv.read(key))

        # Break watcher B's connection to the new domain *during* the switch
        # window. The broker (and watcher A) stay healthy; B must reconnect in
        # place from its resume token and still converge.
        watcher_b.break_connection(new.epoch)
        report = await coordinator.start_cutover()
        assert report.caught_up is True
        await asyncio.sleep(0.05)

        # Post cut-over writes land on the new domain.
        for i in range(3):
            key = f"tenant/{i}"
            await kv.write(key, b"post-cut", await kv.read(key))

        # Both watchers must eventually reach the same highest versions.
        await asyncio.sleep(0.1)
        versions_a = watcher_a.latest_versions()
        versions_b = watcher_b.latest_versions()
        assert versions_a == versions_b
        # Each tenant saw: initial version + post-cut-over version.
        assert versions_a == {"tenant/0": 3, "tenant/1": 3, "tenant/2": 3}

        # Per-key ordering invariant on the delivered event stream.
        for watcher in (watcher_a, watcher_b):
            seen: dict[str, int] = {}
            for event in watcher.delivered_events:
                last = seen.get(event.key, 0)
                assert event.version > last
                seen[event.key] = event.version
    finally:
        await watcher_a.stop()
        await watcher_b.stop()
