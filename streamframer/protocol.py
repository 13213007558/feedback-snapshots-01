"""Binary record protocol used by both device generations.

Two firmware generations of the same device emit frames that share an
identical prefix::

    magic   : 2 bytes, always MAGIC
    version : 1 byte,  VERSION_V1 (1) or VERSION_V2 (2)
    length  : 2 bytes big-endian, number of *body* bytes that follow

The frame then continues with ``length`` body bytes.  The two generations
disagree about what those body bytes mean:

``V1`` (legacy)
    kind/Int8 + payload, with no end-of-record confirmation.

``V2`` (current)
    sequence/Int32 + kind/Int8 + payload + crc/Int16.  The trailing CRC is the
    end-of-record confirmation; it is computed over every body byte that
    precedes it.

Because a V1 frame is shorter than a V2 frame carrying the same payload, a
truncated V2 frame whose CRC bytes have not arrived yet is byte-for-byte a
*healthy* V1 frame.  Nothing inside the legacy body says "more bytes belong
to this record", so the legacy parser happily terminates early.  That is the
short-read ambiguity the reader must refuse to act on.
"""

import binascii

from construct import (
    Bytes,
    Checksum,
    Check,
    Const,
    Int8ub,
    Int16ub,
    Int32ub,
    Pointer,
    Struct,
    Terminated,
)

MAGIC = b"\xA5\x5A"
VERSION_V1 = 1
VERSION_V2 = 2

HEADER_SIZE = 5
MAX_PAYLOAD = 1024

# A V2 body always carries seq(4) + kind(1) + crc(2) on top of the payload.
V2_FIXED_OVERHEAD = 4 + 1 + 2


def _crc16(data):
    return binascii.crc_hqx(bytes(data), 0) & 0xFFFF


# The shared prefix.  Parsing this is the only thing the reader does before it
# knows how many more bytes the record needs.
header = Struct(
    "magic" / Const(MAGIC),
    "version" / Int8ub,
    "length" / Int16ub,
)


# Legacy body: self-terminating, no confirmation field.  Terminated makes the
# "this frame is exactly length bytes" expectation explicit so an over-long
# slice is rejected instead of being silently ignored.
v1_body = Struct(
    "kind" / Int8ub,
    "payload" / Bytes(lambda ctx: ctx._params.body_length - 1),
    Terminated,
)


# Current body.  The CRC sits at the end and covers seq+kind+payload, i.e. the
# whole body except the two CRC bytes themselves.  A Pointer re-reads the kind
# field as an end-of-record integrity cross-check; the addressing it performs
# (seek back to the field, then seek to the resume point) is journaled.
v2_body = Struct(
    "seq" / Int32ub,
    "kind" / Int8ub,
    "payload" / Bytes(lambda ctx: ctx._params.body_length - V2_FIXED_OVERHEAD),
    "kind_confirm" / Pointer(4, Int8ub),
    "crc" / Checksum(
        Int16ub,
        _crc16,
        lambda ctx: ctx.seq.to_bytes(4, "big")
        + bytes((ctx.kind,))
        + ctx.payload,
    ),
    Check(lambda ctx: ctx.kind_confirm == ctx.kind),
    Terminated,
)


def frame_size(version, body_length):
    """Total on-the-wire size for a frame given its declared body length."""

    return HEADER_SIZE + body_length


def build_v1(kind, payload):
    payload = bytes(payload)
    body = bytes((kind,)) + payload
    return MAGIC + bytes((VERSION_V1,)) + len(body).to_bytes(2, "big") + body


def build_v2(sequence, kind, payload):
    payload = bytes(payload)
    covered = sequence.to_bytes(4, "big") + bytes((kind,)) + payload
    body = covered + _crc16(covered).to_bytes(2, "big")
    return MAGIC + bytes((VERSION_V2,)) + len(body).to_bytes(2, "big") + body
