from typing import Any, Optional

from mcap.opcode import Opcode


class McapError(Exception):
    pass


class InvalidMagic(McapError):
    def __init__(self, bad_magic: Any):
        super().__init__(f"not a valid MCAP file, invalid magic: {bad_magic}")


class DecoderNotFoundError(McapError):
    pass


class NeedMoreData(McapError):
    """The source has no more bytes available *right now*, but it has not ended.

    A non-blocking pipe or socket signals "would block" instead of returning end-of-file.
    That is not a truncation and not a clean finish: the caller should wait for the source
    to become readable and continue with the same reader. Keeping this separate from
    :class:`EndOfFile` is what stops a late segment from closing a healthy stream early.
    Bytes already received are retained by the reader, so resuming loses nothing.
    """


class EndOfFile(McapError):
    """The end of the input was reached before the record or field was complete.

    This is the base class for every "the input stopped" condition, so existing callers that
    catch it keep working. It is also raised by low-level field reads that ask for more bytes
    than the source returned; the reader wraps those with a more specific subclass so a caller
    can tell a complete file that ended normally from one that was cut short.
    """


class TruncatedRecord(EndOfFile):
    """The input ended partway through a record.

    ``opcode`` is the record type whose framing was being read (or the record whose body ran
    short), ``offset`` is the record's start when the source can report it, and ``declared`` /
    ``available`` are the byte counts from the record's length prefix and what actually arrived.
    Raising a distinct type keeps a truncated record from being mistaken for a file that simply
    had nothing more to say.
    """

    def __init__(
        self,
        opcode: int,
        offset: Optional[int],
        declared: Optional[int] = None,
        available: Optional[int] = None,
    ):
        self.opcode = opcode
        self.offset = offset
        self.declared = declared
        self.available = available
        super().__init__(self._describe())

    def _describe(self) -> str:
        try:
            name = Opcode(self.opcode).name
        except ValueError:
            name = f"opcode {self.opcode}"
        where = f" at offset {self.offset}" if self.offset is not None else ""
        detail = ""
        if self.declared is not None:
            detail = f" declares {self.declared} bytes"
            if self.available is not None:
                detail += f" but only {self.available} are available"
        return f"{name} record{where} is truncated{detail}"


class TruncatedFile(EndOfFile):
    """The input ended at a record boundary without a Footer and trailing magic.

    This is an incomplete MCAP, not a cleanly finished one. Distinct from
    :class:`TruncatedRecord` so a caller can report "the file stops early" separately from
    "the last record is cut in half", and distinct from a normal end, which only a Footer
    followed by the trailing magic produces.
    """

    def __init__(self, offset: Optional[int] = None, expected: str = "end of file"):
        self.offset = offset
        self.expected = expected
        where = f" at offset {offset}" if offset is not None else ""
        super().__init__(f"input ended{where} before the {expected}")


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
