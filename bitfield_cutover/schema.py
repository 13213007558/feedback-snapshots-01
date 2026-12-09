"""Pure-Python model of Redis BITFIELD packed integer semantics.

The metering service packs several short counters into one Redis string per
device number.  A single ``BITFIELD`` command carries several operations that
share the same backing bytes: every operation observes the result of the
earlier operations in the same command.  This module reproduces Redis 7.x
encoding, overflow and reply rules so that receipts returned by Redis can be
checked against an independent oracle instead of trusting the client.

Verified against Redis 7.4.12:

* ``SET`` replies with the field value *before* the write;
* ``INCRBY`` replies with the field value *after* the increment and the
  configured overflow resolution;
* ``OVERFLOW FAIL`` makes the offending operation reply ``nil`` and performs
  no write, while later operations in the same command still execute;
* ``OVERFLOW SAT`` clamps to the encoding range and ``WRAP`` keeps the low
  bits (two's complement for signed encodings).
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Sequence

_FMT_RE = re.compile(r"^([ui])([0-9]+)$")


def parse_fmt(fmt: str) -> tuple[bool, int]:
    """Return ``(signed, bit_width)`` for a BITFIELD encoding such as ``u8``."""
    match = _FMT_RE.match(fmt)
    if match is None:
        raise ValueError(f"unsupported BITFIELD encoding: {fmt!r}")
    bits = int(match.group(2))
    if not 1 <= bits <= 64:
        raise ValueError(f"BITFIELD width must be in 1..64, got {bits}")
    return match.group(1) == "i", bits


@dataclass(frozen=True)
class FieldSpec:
    """One packed counter inside a device bit-field key.

    ``offset`` is the BITFIELD bit offset using Redis convention: bit 0 is
    the most significant bit of the first byte.  The production layout is
    byte aligned; the model below also handles unaligned offsets.
    """

    name: str
    fmt: str
    offset: int

    def __post_init__(self) -> None:
        if self.offset < 0:
            raise ValueError("bit offset must be non-negative")
        parse_fmt(self.fmt)

    @property
    def signed(self) -> bool:
        return parse_fmt(self.fmt)[0]

    @property
    def bits(self) -> int:
        return parse_fmt(self.fmt)[1]

    @property
    def minimum(self) -> int:
        return -(1 << (self.bits - 1)) if self.signed else 0

    @property
    def maximum(self) -> int:
        return (1 << (self.bits - 1)) - 1 if self.signed else (1 << self.bits) - 1


#: Production layout for every device number: four short counters in one key.
#: offsets are bit positions: u16 total at byte 0, u8 alarm at byte 2,
#: u8 batch at byte 3 and the signed i8 boundary counter at byte 4.
DEVICE_FIELDS: tuple[FieldSpec, ...] = (
    FieldSpec("total", "u16", 0),
    FieldSpec("alarm", "u8", 16),
    FieldSpec("batch", "u8", 24),
    FieldSpec("signed", "i8", 32),
)

FIELD_BY_NAME = {spec.name: spec for spec in DEVICE_FIELDS}


class BitPacker:
    """Mutable packed bit string with Redis MSB-first bit addressing."""

    def __init__(self, data: bytes | bytearray | None = None):
        self._data = bytearray(data or b"")

    def _ensure(self, bit_end: int) -> None:
        byte_count = (bit_end + 7) // 8
        if len(self._data) < byte_count:
            self._data.extend(b"\x00" * (byte_count - len(self._data)))

    def read_bits(self, offset: int, width: int) -> int:
        value = 0
        for index in range(width):
            bit_pos = offset + index
            byte_index = bit_pos // 8
            bit_in_byte = 7 - (bit_pos % 8)
            if byte_index < len(self._data):
                value = (value << 1) | ((self._data[byte_index] >> bit_in_byte) & 1)
            else:
                value <<= 1
        return value

    def write_bits(self, offset: int, width: int, raw_value: int) -> None:
        self._ensure(offset + width)
        mask = (1 << width) - 1
        raw_value = raw_value & mask
        for index in range(width):
            bit_pos = offset + (width - 1 - index)
            byte_index = bit_pos // 8
            bit_in_byte = 7 - (bit_pos % 8)
            bit = (raw_value >> index) & 1
            if bit:
                self._data[byte_index] |= 1 << bit_in_byte
            else:
                self._data[byte_index] &= ~(1 << bit_in_byte)

    def read_field(self, fmt: str, offset: int) -> int:
        signed, bits = parse_fmt(fmt)
        raw = self.read_bits(offset, bits)
        if signed and raw & (1 << (bits - 1)):
            raw -= 1 << bits
        return raw

    def write_field_value(self, fmt: str, offset: int, logical_value: int) -> None:
        _, bits = parse_fmt(fmt)
        self.write_bits(offset, bits, logical_value)

    def bytes(self) -> bytes:
        return bytes(self._data)


def resolve_overflow(
    current: int,
    argument: int,
    kind: str,
    fmt: str,
    overflow: str,
) -> tuple[str, int | None, int]:
    """Resolve one write operation against the field range.

    Returns ``(outcome, reply, new_logical_value)`` where ``outcome`` is
    ``"ok"`` or ``"failed"`` (OVERFLOW FAIL), ``reply`` is the value Redis
    returns for the operation (``None`` for a failed op) and
    ``new_logical_value`` is the stored decoded value (unchanged on fail).
    """
    signed, bits = parse_fmt(fmt)
    minimum = -(1 << (bits - 1)) if signed else 0
    maximum = (1 << (bits - 1)) - 1 if signed else (1 << bits) - 1
    policy = (overflow or "WRAP").upper()
    width_mask = (1 << bits) - 1
    sign_bit = 1 << (bits - 1)

    def decode_raw(raw: int) -> int:
        raw &= width_mask
        if signed and raw & sign_bit:
            return raw - (1 << bits)
        return raw

    if kind == "INCRBY":
        candidate = current + argument
        # INCRBY replies with the post-operation decoded value.
        if policy == "FAIL" and not minimum <= candidate <= maximum:
            return "failed", None, current
        if policy == "SAT":
            stored = min(maximum, max(minimum, candidate))
            return "ok", stored, stored
        # WRAP keeps the low bits; the reply is the value decoded with the
        # encoding's signedness (e.g. u8 250 + 10 -> 4, i8 127 + 1 -> -128).
        return "ok", decode_raw(candidate), candidate
    if kind == "SET":
        # SET replies with the previous value; the overflow policy still
        # governs how the assigned value is encoded on Redis 7.x.
        if policy == "FAIL" and not minimum <= argument <= maximum:
            return "failed", None, current
        if policy == "SAT":
            stored = min(maximum, max(minimum, argument))
            return "ok", current, stored
        # WRAP: the write path masks to the field width; the reply is old.
        return "ok", current, argument
    raise ValueError(f"unsupported write kind: {kind}")


def evaluate_ops(
    ops: Sequence["object"],
    initial: bytes | bytearray | None = None,
) -> tuple[list[int | None], bytes]:
    """Evaluate typed operations sequentially against a packed bit string.

    Each op must expose ``kind``, ``fmt``, ``offset``, ``value`` and
    ``overflow``.  The returned reply list follows Redis BITFIELD reply
    ordering (one element per GET/SET/INCRBY op; OVERFLOW tokens produce no
    reply element).
    """
    packer = BitPacker(initial)
    replies: list[int | None] = []
    for op in ops:
        if op.kind == "GET":
            replies.append(packer.read_field(op.fmt, op.offset))
            continue
        current = packer.read_field(op.fmt, op.offset)
        outcome, reply, new_value = resolve_overflow(
            current, op.value, op.kind, op.fmt, op.overflow or "WRAP"
        )
        replies.append(reply)
        if outcome == "ok":
            packer.write_field_value(op.fmt, op.offset, new_value)
    return replies, packer.bytes()


def decode_device_fields(
    raw: bytes, specs: Sequence[FieldSpec] = DEVICE_FIELDS
) -> dict[str, int]:
    """Decode every production counter from a raw Redis string."""
    packer = BitPacker(raw)
    return {spec.name: packer.read_field(spec.fmt, spec.offset) for spec in specs}


def model_device_state(
    envelopes: Sequence["object"],
    specs: Sequence[FieldSpec] = DEVICE_FIELDS,
) -> dict[str, int]:
    """Replay a device's canonical request sequence through the oracle.

    ``envelopes`` are :class:`bitfield_cutover.protocol.BatchRequest` objects
    already in global acceptance order for one device.
    """
    packer = BitPacker()
    for envelope in envelopes:
        for op in envelope.ops:
            if op.kind == "GET":
                continue
            current = packer.read_field(op.fmt, op.offset)
            _, _, new_value = resolve_overflow(
                current,
                op.value,
                op.kind,
                op.fmt,
                (op.overflow or envelope.overflow or "WRAP"),
            )
            packer.write_field_value(op.fmt, op.offset, new_value)
    return {spec.name: packer.read_field(spec.fmt, spec.offset) for spec in specs}


def replay_device_sequence(
    envelopes: Sequence["object"],
    initial: bytes | bytearray | None = None,
) -> tuple[bytes, list[list[int | None]]]:
    """Replay ordered envelopes for one key.

    Returns the final packed bytes and, for every envelope, the oracle
    predicted BITFIELD reply list evaluated against the state produced by
    all earlier envelopes (and earlier ops inside the same batch).
    """
    packer = BitPacker(initial)
    predicted_replies: list[list[int | None]] = []
    for envelope in envelopes:
        replies, next_bytes = evaluate_ops(envelope.ops, packer.bytes())
        predicted_replies.append(replies)
        packer = BitPacker(next_bytes)
    return packer.bytes(), predicted_replies
