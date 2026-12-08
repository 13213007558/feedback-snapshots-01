from __future__ import annotations

import pytest

from kv_migration.client import MigrationKV
from kv_migration.envelope import decode_envelope
from kv_migration.errors import CutoverError, LogicalConflictError


async def test_successful_cas_advances_logical_version(kv: MigrationKV) -> None:
    observed = await kv.read("quota/tenant-1")
    assert observed.version == 0 and not observed.exists

    result = await kv.write("quota/tenant-1", b"100", observed)
    assert result.version == 1 and result.epoch == 0

    again = await kv.read("quota/tenant-1")
    assert again.version == 1 and again.envelope.payload == b"100"


async def test_stale_version_raises_logical_conflict_not_cutover(kv: MigrationKV) -> None:
    first = await kv.read("k")
    written = await kv.write("k", b"v1", first)
    assert written.version == 1

    # A second writer holds the pre-write observation (version 0).
    stale = first
    with pytest.raises(LogicalConflictError) as exc:
        await kv.write("k", b"v2", stale)
    assert exc.value.expected_version == 0
    assert exc.value.actual_version == 1
    assert not isinstance(exc.value, CutoverError)


async def test_same_revision_different_value_is_rejected_across_domains(domains, kv: MigrationKV) -> None:
    old, new = domains
    # Both independent domains produce identical native revision numbers.
    await kv.write("k", b"from-old", await kv.read("k"))
    seeded_old = await old.get("k")
    # Seed the new domain independently so its only record is also revision 1.
    from kv_migration.envelope import Envelope, encode_envelope

    await new.put("k", encode_envelope(Envelope(1, 1, "put", b"from-new")), expected_revision=0)
    seeded_new = await new.get("k")
    assert seeded_old.revision == seeded_new.revision == 1
    assert seeded_old.value != seeded_new.value

    # An old-version update must succeed only while the logical version matches.
    good = await kv.read("k")
    ok = await kv.write("k", b"from-old-2", good)
    assert ok.version == 2

    # The same stale observation now conflicts on logical version, even though
    # the native revision number collides between the two domains.
    with pytest.raises(LogicalConflictError):
        await kv.write("k", b"lost", good)


async def test_write_during_barrier_is_cutover_error(kv: MigrationKV) -> None:
    kv.activate(None)  # freeze barrier
    with pytest.raises(CutoverError):
        await kv.write("k", b"x", await _safe_read(kv))


async def _safe_read(kv: MigrationKV):
    # During barrier reads also have no active backend; build an empty token.
    from kv_migration.client import ObservedState

    return ObservedState(key="k", envelope=None, native_revision=0)


async def test_frozen_domain_write_is_cutover_error(domains, kv: MigrationKV) -> None:
    old, _ = domains
    obs = await kv.read("k")
    await kv.write("k", b"v", obs)
    old.freeze()
    fresh = await kv.read("k")
    with pytest.raises(CutoverError):
        await kv.write("k", b"v2", fresh)


async def test_delete_and_recreate_keeps_monotonic_versions(kv: MigrationKV) -> None:
    obs = await kv.read("k")
    await kv.write("k", b"a", obs)
    obs = await kv.read("k")
    await kv.remove("k", obs)

    tombstoned = await kv.read("k")
    assert tombstoned.envelope.is_tombstone
    assert tombstoned.version == 2

    # Recreate after delete bumps the version rather than reusing an old one.
    recreated = await kv.write("k", b"b", tombstoned)
    assert recreated.version == 3
    final = await kv.read("k")
    assert final.exists and final.version == 3 and final.envelope.payload == b"b"


async def test_remove_with_stale_version_is_logical_conflict(kv: MigrationKV) -> None:
    await kv.write("k", b"a", await kv.read("k"))
    stale = ObservedState_empty("k")
    with pytest.raises(LogicalConflictError):
        await kv.remove("k", stale)


def ObservedState_empty(key: str):
    from kv_migration.client import ObservedState

    return ObservedState(key=key, envelope=None, native_revision=0)


async def test_cutover_writer_retries_on_new_domain(domains, kv: MigrationKV) -> None:
    old, new = domains
    await kv.write("k", b"v0", await kv.read("k"))

    # Writer reads on old, then the cut-over promotes the new epoch.
    held = await kv.read("k")
    kv.activate(None)
    with pytest.raises(CutoverError):
        await kv.write("k", b"during-barrier", held)

    # Simulate completed cut-over: new domain has the record and is active.

    raw = await old.get("k")
    await new.put("k", raw.value, expected_revision=0)
    kv.activate(new.epoch)

    refreshed = await kv.read("k")
    result = await kv.write("k", b"v1", refreshed)
    assert result.epoch == 1 and result.version == 2
    assert decode_envelope((await new.get("k")).value).payload == b"v1"
    assert old.frozen is False  # old domain itself untouched; routing moved
