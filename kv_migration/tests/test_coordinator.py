from __future__ import annotations

import pytest

from kv_migration.backends.memory import InMemoryBackend
from kv_migration.client import MigrationKV
from kv_migration.coordinator import CutoverCoordinator, CutoverPhase
from kv_migration.envelope import decode_envelope
from kv_migration.errors import CutoverError


@pytest.fixture
def coordinator(domains) -> CutoverCoordinator:
    old, new = domains
    kv = MigrationKV(old=InMemoryBackend(old), new=InMemoryBackend(new), active_epoch=0)
    return CutoverCoordinator(kv=kv, old=InMemoryBackend(old), new=InMemoryBackend(new))


async def test_cutover_replicates_all_records_and_promotes_new(coordinator: CutoverCoordinator) -> None:
    kv = coordinator.kv
    for i in range(5):
        await kv.write(f"k{i % 2}", f"v{i}".encode(), await kv.read(f"k{i % 2}"))

    report = await coordinator.start_cutover()
    assert report.phase is CutoverPhase.RUNNING_NEW
    assert report.caught_up is True
    assert kv.active_epoch == coordinator.new.epoch

    # Every key's newest logical version is present in the new domain.
    for key in ("k0", "k1"):
        merged = (await kv.reconcile())[key]
        new_raw = await coordinator.new.get(key)
        assert decode_envelope(new_raw.value).version == merged.version


async def test_cutover_freezes_writes_then_resumes_on_new(coordinator: CutoverCoordinator) -> None:
    kv = coordinator.kv
    await kv.write("k", b"a", await kv.read("k"))

    async def writer() -> list[str]:
        log = []
        for value in ("b", "c", "d"):
            for attempt in range(10):
                try:
                    obs = await kv.read("k")
                    await kv.write("k", value.encode(), obs)
                    log.append(f"ok-{value}")
                    break
                except CutoverError:
                    # Re-resolve active domain; coordinator promotes new epoch.
                    await asyncio_sleep(0)
        return log

    # Interleave cut-over with a writer that retries through the barrier.
    import asyncio

    writer_task = asyncio.create_task(writer())
    await asyncio.sleep(0)
    await coordinator.start_cutover()
    results = await writer_task

    assert all(r.startswith("ok") for r in results)
    final = decode_envelope((await coordinator.new.get("k")).value)
    assert final.payload == b"d"


async def test_idempotent_replay_applies_each_record_once(coordinator: CutoverCoordinator) -> None:
    kv = coordinator.kv
    for i in range(4):
        await kv.write("k", f"v{i}".encode(), await kv.read("k"))

    first = await coordinator.replicate_once()
    second = await coordinator.replicate_once()
    assert first == 4
    assert second == 0  # nothing new on the second pass
    head = decode_envelope((await coordinator.new.get("k")).value)
    assert head.version == 4


async def test_cannot_start_cutover_twice(coordinator: CutoverCoordinator) -> None:
    await coordinator.start_cutover()
    with pytest.raises(CutoverError):
        await coordinator.start_cutover()


async def asyncio_sleep(_: object) -> None:
    import asyncio

    await asyncio.sleep(0)
