"""Explicit coverage for the same-revision/different-value migration hazard."""

from __future__ import annotations

from kv_migration.envelope import Envelope, decode_envelope, encode_envelope
from kv_migration.errors import LogicalConflictError


async def test_equal_native_revisions_with_different_values_are_safe(domains, kv) -> None:
    old, new = domains
    # Advance both domains to revision 3 independently with distinct content.
    for seq in range(1, 4):
        await old.put(
            "k",
            encode_envelope(Envelope(seq, 0, "put", f"old-{seq}".encode())),
            expected_revision=seq - 1,
        )
        await new.put(
            "k",
            encode_envelope(Envelope(seq, 1, "put", f"new-{seq}".encode())),
            expected_revision=seq - 1,
        )

    old_raw = await old.get("k")
    new_raw = await new.get("k")
    assert old_raw.revision == new_raw.revision == 3  # same number ...
    assert old_raw.value != new_raw.value  # ... different value

    # The logical versions differ by epoch even where numbers collide, and a
    # write conditioned on a stale observation is rejected on logical version.
    observed = await kv.read("k")
    await kv.write("k", b"next", observed)

    stale = observed  # still carries the pre-write logical version
    try:
        await kv.write("k", b"lost", stale)
    except LogicalConflictError as conflict:
        assert conflict.expected_version < conflict.actual_version
    else:  # pragma: no cover - defensive, must always conflict
        raise AssertionError("stale write across colliding revisions was accepted")

    head = decode_envelope((await old.get("k")).value)
    assert head.version == observed.version + 1


async def test_envelope_epoch_disambiguates_equal_versions() -> None:
    old_env = Envelope(version=3, epoch=0, op="put", payload=b"old")
    new_env = Envelope(version=3, epoch=1, op="put", payload=b"new")
    # Equal logical versions from different epochs remain distinct records.
    assert encode_envelope(old_env) != encode_envelope(new_env)
    assert decode_envelope(encode_envelope(old_env)).epoch == 0
