from typing import Any, Optional

from mcap.opcode import Opcode


class McapError(Exception):
    pass


class InvalidMagic(McapError):
    def __init__(self, bad_magic: Any):
        super().__init__(f"not a valid MCAP file, invalid magic: {bad_magic}")


class DecoderNotFoundError(McapError):
    pass


class EndOfFile(McapError):
    """Raised when a record or field declares more bytes than the source contains."""


class TruncatedRecordError(EndOfFile):
    """A record at a known file offset is shorter than its framing or fields declare.

    The offset is the physical identity of the damaged record, which lets a caller
    attribute the failure to exactly one record even when several records share a
    name (for example two same-named attachments at different device times).
    """

    def __init__(
        self,
        opcode: int,
        offset: Optional[int],
        message: str,
        declared_length: Optional[int] = None,
        available: Optional[int] = None,
    ):
        super().__init__(message)
        self.opcode = opcode
        self.offset = offset
        self.declared_length = declared_length
        self.available = available

    def __str__(self) -> str:
        location = (
            f"offset {self.offset}" if self.offset is not None else "unknown offset"
        )
        try:
            opcode_name = Opcode(self.opcode).name
        except ValueError:
            opcode_name = f"opcode {self.opcode}"
        return f"{opcode_name} record truncated at {location}: {super().__str__()}"


class AttachmentLengthError(TruncatedRecordError):
    """An Attachment record's declared data length runs past the bytes available in
    its own record (or in the source). ``declared_length`` is the trusted length from
    the attachment's data-length field / attachment index and ``available`` is the
    number of data bytes actually reachable for that record."""

    def __init__(
        self,
        offset: Optional[int],
        declared_length: int,
        available: int,
        name: Optional[str] = None,
    ):
        self.name = name
        super().__init__(
            int(Opcode.ATTACHMENT),
            offset,
            f"attachment {name!r} at offset {offset} declares {declared_length} data "
            f"bytes but only {available} are available",
            declared_length=declared_length,
            available=available,
        )


class AttachmentCrcError(McapError):
    """An Attachment record's trailing CRC32 does not match its fields and data."""

    def __init__(
        self,
        expected: int,
        actual: int,
        offset: Optional[int] = None,
        name: Optional[str] = None,
    ):
        self.expected = expected
        self.actual = actual
        self.offset = offset
        self.name = name
        location = f" at offset {offset}" if offset is not None else ""
        super().__init__(
            f"attachment {name!r}{location} CRC validation failed: "
            f"record CRC {expected:#010x}, calculated {actual:#010x}"
        )


class RecordLengthLimitExceeded(McapError):
    def __init__(self, opcode: int, length: int, limit: int):
        opcode_name = f"unknown (opcode {opcode})"
        try:
            opcode_name = Opcode(opcode).name
        except ValueError:
            # unknown opcode will trigger a ValueError
            pass
        super().__init__(
            f"{opcode_name} record has length {length} that exceeds limit {limit}",
        )


class UnsupportedCompressionError(McapError):
    def __init__(self, compression: str):
        super().__init__(f"unsupported compression type {compression}")
