from __future__ import annotations

import pytest

from kv_migration.envelope import (
    OP_DELETE,
    OP_PUT,
    Envelope,
    decode_envelope,
    encode_envelope,
)
from kv_migration.errors import EnvelopeDecodeError


def test_round_trip_put_with_arbitrary_bytes() -> None:
    env = Envelope(version=7, epoch=1, op=OP_PUT, payload=b"\x00\xff{quota:3}")
    again = decode_envelope(encode_envelope(env))
    assert again == env
    assert again.payload == b"\x00\xff{quota:3}"
    assert not again.is_tombstone


def test_round_trip_tombstone() -> None:
    env = Envelope(version=4, epoch=0, op=OP_DELETE, payload=b"")
    again = decode_envelope(encode_envelope(env))
    assert again == env
    assert again.is_tombstone


def test_tombstone_rejects_payload() -> None:
    with pytest.raises(ValueError):
        Envelope(version=1, epoch=0, op=OP_DELETE, payload=b"x")


@pytest.mark.parametrize("raw", [b"", b"\x09{}", b"1notjson", b"\x01[]"])
def test_reject_garbage(raw: bytes) -> None:
    with pytest.raises(EnvelopeDecodeError):
        decode_envelope(raw)


def test_equal_version_distinct_epoch_are_distinct_records() -> None:
    old = Envelope(version=5, epoch=0, op=OP_PUT, payload=b"A")
    new = Envelope(version=5, epoch=1, op=OP_PUT, payload=b"B")
    assert old.version == new.version
    assert old.epoch != new.epoch
    assert old != new
