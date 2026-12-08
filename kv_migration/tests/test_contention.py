from __future__ import annotations

import asyncio

import pytest

from kv_migration.backends.memory import InMemoryBackend
from kv_migration.client import MigrationKV
from kv_migration.errors import CutoverError, LogicalConflictError


async def test_held_observation_becomes_stale_and_is_rejected(kv: MigrationKV) -> None:
    # Two clients observe the same starting state.
    held_a = await kv.read("hot")
    held_b = await kv.read("hot")
    assert held_a.version == held_b.version

    # Client A commits first; B's held token is now stale even in a single
    # serialised event loop.
    await kv.write("hot", b"a", held_a)

    with pytest.raises(LogicalConflictError) as exc:
        await kv.write("hot", b"b", held_b)
    assert exc.value.actual_version == held_a.version + 1
    assert not isinstance(exc.value, CutoverError)

    # B re-reads and its retry succeeds, advancing exactly one more version.
    fresh = await kv.read("hot")
    await kv.write("hot", b"b-retry", fresh)
    assert (await kv.read("hot")).version == held_a.version + 2


async def test_many_writers_keep_versions_contiguous(kv: MigrationKV) -> None:
    async def contender(rounds: int) -> tuple[int, int]:
        conflicts = 0
        successes = 0
        for _ in range(rounds):
            observed = await kv.read("hot")
            try:
                await kv.write("hot", b"x", observed)
                successes += 1
            except LogicalConflictError:
                conflicts += 1
        return successes, conflicts

    results = await asyncio.gather(*(contender(15) for _ in range(5)))
    total_success = sum(s for s, _ in results)
    total_conflicts = sum(c for _, c in results)

    # Every accepted write advances the version by exactly one with no gaps.
    head = await kv.read("hot")
    assert head.version == total_success
    assert total_success + total_conflicts == 5 * 15


async def test_cutover_error_never_misreported_as_conflict(kv: MigrationKV) -> None:
    kv.activate(None)
    from kv_migration.client import ObservedState

    token = ObservedState(key="hot", envelope=None, native_revision=0)
    for _ in range(3):
        with pytest.raises(CutoverError) as exc:
            await kv.write("hot", b"x", token)
        assert not isinstance(exc.value, LogicalConflictError)


async def test_retry_after_cutover_converges_without_losing_increments(
    domains,
) -> None:
    old, new = domains
    kv = MigrationKV(old=InMemoryBackend(old), new=InMemoryBackend(new), active_epoch=0)

    async def resilient_writer(rounds: int) -> int:
        done = 0
        while done < rounds:
            try:
                observed = await kv.read("ctr")
                await kv.write("ctr", str(done).encode(), observed)
                done += 1
            except LogicalConflictError:
                pass  # re-read and retry
            except CutoverError:
                # Re-resolve to the new epoch and retry without data merge.
                kv.activate(new.epoch)
        return done

    task = asyncio.create_task(resilient_writer(10))
    await asyncio.sleep(0)
    # Freeze to interrupt, then promote the new domain (replicated state empty
    # here is fine: the writer's first post-cut read falls back across domains).
    kv.activate(None)
    await asyncio.sleep(0)
    kv.activate(new.epoch)
    await task

    final = await kv.read("ctr")
    assert final.version == 10
