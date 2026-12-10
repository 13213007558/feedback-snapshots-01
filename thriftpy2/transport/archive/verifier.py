"""Synchronous verifier for a framed archive of length-prefixed records."""
from __future__ import annotations

from typing import Protocol, runtime_checkable

from thriftpy2.transport.base import TTransportException

from .common import (
    DEFAULT_MAX_RECORD_SIZE,
    HEADER_SIZE,
    RecordResult,
    RecordStatus,
    is_end_of_file,
    unpack_header,
)


@runtime_checkable
class _ReadableSource(Protocol):
    def read(self, sz: int) -> bytes:
        ...


class TArchiveVerifier:
    """Read framed records from a synchronous source one at a time.

    The source only needs a ``read(int) -> bytes`` method, so a plain
    :class:`io.BytesIO`, a :class:`~thriftpy2.transport.memory.TMemoryBuffer`
    or a :class:`~thriftpy2.transport.socket.TSocket` all work.  Healthy short
    reads are simply retried; a clean end of stream, a genuinely truncated
    record and an oversized or invalid declared size each produce a distinct,
    terminal :class:`RecordStatus`.

    Memory grows only with the bytes actually received and is capped by
    ``max_record_size`` regardless of how large the advertised size is.
    """

    def __init__(
        self,
        trans: _ReadableSource,
        max_record_size: int = DEFAULT_MAX_RECORD_SIZE,
    ) -> None:
        if max_record_size < 0:
            raise ValueError("max_record_size must not be negative")
        self._trans = trans
        self._max_record_size = max_record_size
        # Number of source bytes consumed so far; doubles as the offset of the
        # next record (and therefore of any clean end of stream).
        self._consumed = 0
        self._terminal: RecordStatus | None = None

    @property
    def offset(self) -> int:
        """Bytes consumed from the source up to the current boundary."""
        return self._consumed

    @property
    def is_terminal(self) -> bool:
        """Whether the archive has reached a final, non-record status."""
        return self._terminal is not None

    @property
    def terminal_status(self) -> RecordStatus | None:
        """The terminal status once reached, otherwise ``None``."""
        return self._terminal

    def _read_chunk(self, sz: int) -> bytes:
        """Read up to ``sz`` bytes, normalising EOF to an empty buffer."""
        try:
            return self._trans.read(sz)
        except TTransportException as exc:
            if is_end_of_file(exc):
                return b""
            raise

    def _read_exact(self, wanted: int) -> tuple[bytes, bool]:
        """Collect up to ``wanted`` bytes via healthy short reads.

        Returns the collected bytes and whether the stream ended cleanly
        before ``wanted`` bytes were available.
        """
        chunks: list[bytes] = []
        have = 0
        while have < wanted:
            chunk = self._read_chunk(wanted - have)
            if not chunk:
                return b"".join(chunks), True
            chunks.append(chunk)
            have += len(chunk)
            self._consumed += len(chunk)
        return b"".join(chunks), False

    def read_record(self) -> RecordResult:
        """Read the next record, or return a terminal status result."""
        if self._terminal is not None:
            raise RuntimeError(
                f"archive already terminated with {self._terminal.value}"
            )

        record_offset = self._consumed
        header, ended = self._read_exact(HEADER_SIZE)
        if ended:
            if not header:
                return self._finish(
                    RecordResult(RecordStatus.END, record_offset)
                )
            self._consumed = record_offset + len(header)
            return self._finish(
                RecordResult(
                    RecordStatus.TRUNCATED,
                    record_offset,
                    declared_size=-1,
                )
            )

        declared = unpack_header(header)
        if declared < 0:
            return self._finish(
                RecordResult(
                    RecordStatus.INVALID_SIZE,
                    record_offset,
                    declared_size=declared,
                )
            )
        if declared > self._max_record_size:
            return self._finish(
                RecordResult(
                    RecordStatus.OVERSIZE,
                    record_offset,
                    declared_size=declared,
                )
            )

        if declared == 0:
            return RecordResult(
                RecordStatus.RECORD, record_offset, declared_size=0
            )

        body, ended = self._read_exact(declared)
        if ended:
            return self._finish(
                RecordResult(
                    RecordStatus.TRUNCATED,
                    record_offset,
                    declared_size=declared,
                    payload=body,
                )
            )
        return RecordResult(
            RecordStatus.RECORD,
            record_offset,
            declared_size=declared,
            payload=body,
        )

    def _finish(self, result: RecordResult) -> RecordResult:
        self._terminal = result.status
        return result

    def read_all(self) -> list[RecordResult]:
        """Drain the archive, returning every result including the terminal."""
        results: list[RecordResult] = []
        while True:
            result = self.read_record()
            results.append(result)
            if result.status is not RecordStatus.RECORD:
                return results


__all__ = ["TArchiveVerifier", "_ReadableSource"]
