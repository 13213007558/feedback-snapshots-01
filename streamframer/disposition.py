"""The three stable answers the reader owes its caller.

A poll of the stream always resolves to exactly one of:

* ``WAIT``     - an unfinished record is in flight; keep reading, do not try
                 the other format.
* ``DELIVERED``- one whole record was validated and handed over.
* ``REJECTED`` - a complete record was framed but failed validation; the error
                 belongs to a specific record and the stream position is left
                 at the next record so parsing can continue.

An end of stream while a record is still incomplete is reported as a rejected
record with reason ``INCOMPLETE_AT_EOF``, never as a delivery.
"""

from dataclasses import dataclass
from enum import Enum
from typing import Any, Optional


class Status(str, Enum):
    WAIT = "wait"
    DELIVERED = "delivered"
    REJECTED = "rejected"


# Rejection reasons.  Every rejected record carries the absolute byte offset
# where it started so the caller knows exactly which record is at fault.
class Reason(str, Enum):
    INCOMPLETE_AT_EOF = "incomplete_at_eof"
    BAD_MAGIC = "bad_magic"
    UNKNOWN_VERSION = "unknown_version"
    LENGTH_TOO_SMALL = "length_too_small"
    PAYLOAD_TOO_LARGE = "payload_too_large"
    V2_STRUCTURE = "v2_structure_error"
    CRC_MISMATCH = "crc_mismatch"


@dataclass(slots=True)
class Disposition:
    status: Status
    record_offset: Optional[int] = None
    version: Optional[int] = None
    size: Optional[int] = None
    value: Any = None
    reason: Optional[Reason] = None
    detail: str = ""

    @property
    def ok(self):
        return self.status is Status.DELIVERED

    @property
    def waiting(self):
        return self.status is Status.WAIT

    @property
    def rejected(self):
        return self.status is Status.REJECTED
