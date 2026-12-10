"""Shared building blocks for the framed archive verifier.

An archive is a sequence of length-prefixed records, using the exact same
wire layout as :class:`~thriftpy2.transport.framed.TFramedTransport`: a
4 byte, big-endian (signed) 32 bit size header followed by that many body
bytes.  The synchronous and asynchronous verifier entries share the constants,
result types and framing helpers defined here so that the two stay
interchangeable at every request boundary.
"""
from __future__ import annotations

import struct
from dataclasses import dataclass, field
from enum import Enum

from thriftpy2.transport.base import TTransportException

#: Number of bytes occupied by the record size header.
HEADER_SIZE = 4

#: Largest record body (declared size) accepted unless overridden.  Bounding
#: the declared size keeps memory proportional to the bytes that actually
#: arrive rather than the (possibly hostile) advertised size.
DEFAULT_MAX_RECORD_SIZE = 64 * 1024 * 1024

#: Header struct used for every record, matching the framed transport ``!i``.
_HEADER = struct.Struct("!i")


class RecordStatus(Enum):
    """Outcome of a single ``read_record`` request.

    The same values are produced by the sync and async entries, which is what
    makes the two entry points interchangeable on the client side.
    """

    #: A full record was delivered; ``payload`` holds its body.
    RECORD = "record"
    #: The stream ended cleanly on a record boundary; nothing was consumed.
    END = "end"
    #: The stream ended in the middle of a record; delivered bytes are kept.
    TRUNCATED = "truncated"
    #: The declared size is negative and cannot describe a real record.
    INVALID_SIZE = "invalid_size"
    #: The declared size exceeds the configured ``max_record_size``.
    OVERSIZE = "oversize"


@dataclass(frozen=True)
class RecordResult:
    """The verifier's answer for one request, independent of sync/async I/O.

    ``offset`` always refers to the position in the original byte stream where
    the answer becomes meaningful: the start of a delivered or incomplete
    record, or the boundary at which a clean end was observed.  For a
    truncated record ``payload`` contains exactly the bytes already received
    and is never rewritten or rolled back by the later error.
    """

    status: RecordStatus
    offset: int
    declared_size: int = 0
    payload: bytes = field(default=b"")


def encode_record(payload: bytes) -> bytes:
    """Frame ``payload`` the way the framed transport writes a record."""
    return _HEADER.pack(len(payload)) + payload


def unpack_header(header: bytes) -> int:
    """Decode a size header, returning the signed declared record size."""
    (declared,) = _HEADER.unpack(header)
    return declared


def is_end_of_file(exc: BaseException) -> bool:
    """Return whether ``exc`` is a transport end-of-file signal.

    Socket transports report a clean peer shutdown by raising
    :data:`TTransportException.END_OF_FILE`, while in-memory transports return
    an empty buffer.  Both represent the same condition and must yield the
    same verifier status, so the readers normalise them through this helper.
    """
    return (
        isinstance(exc, TTransportException)
        and exc.type == TTransportException.END_OF_FILE
    )
