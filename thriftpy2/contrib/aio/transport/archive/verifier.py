"""Asynchronous verifier for a framed archive of length-prefixed records."""
from __future__ import annotations

from typing import Protocol, runtime_checkable

from thriftpy2.transport.archive.common import (
    DEFAULT_MAX_RECORD_SIZE,
    HEADER_SIZE,
    RecordResult,
    RecordStatus,
    is_end_of_file,
    unpack_header,
)
from thriftpy2.transport.base import TTransportException


@runtime_checkable
class _AsyncReadableSource(Protocol):
    async def read(self, sz: int) -> bytes:
        ...


class TAsyncArchiveVerifier:
    """Async counterpart of :class:`TArchiveVerifier`.

    The state machine, statuses and offsets are intentionally identical to the
    synchronous verifier; only the ``await`` on the source differs, so the two
    entries are interchangeable at every request boundary.
    """

    def __init__(
        self,
        trans: _AsyncReadableSource,
        max_record_size: int = DEFAULT_MAX_RECORD_SIZE,
    ) -> None:
        if max_record_size < 0:
            raise ValueError("max_record_size must not be negative")
        self._trans = trans
        self._max_record_size = max_record_size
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

    async def _read_chunk(self, sz: int) -> bytes:
        """Read up to ``sz`` bytes, normalising EOF to an empty buffer."""
        try:
            return await self._trans.read(sz)
        except TTransportException as exc:
            if is_end_of_file(exc):
                return b""
            raise

    async def _read_exact(self, wanted: int) -> tuple[bytes, bool]:
        """Collect up to ``wanted`` bytes via healthy short reads."""
        chunks: list[bytes] = []
        have = 0
        while have < wanted:
            chunk = await self._read_chunk(wanted - have)
            if not chunk:
                return b"".join(chunks), True
            chunks.append(chunk)
            have += len(chunk)
            self._consumed += len(chunk)
        return b"".join(chunks), False

    async def read_record(self) -> RecordResult:
        """Read the next record, or return a terminal status result."""
        if self._terminal is not None:
            raise RuntimeError(
                f"archive already terminated with {self._terminal.value}"
            )

        record_offset = self._consumed
        header, ended = await self._read_exact(HEADER_SIZE)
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

        body, ended = await self._read_exact(declared)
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

    async def read_all(self) -> list[RecordResult]:
        """Drain the archive, returning every result including the terminal."""
        results: list[RecordResult] = []
        while True:
            result = await self.read_record()
            results.append(result)
            if result.status is not RecordStatus.RECORD:
                return results


__all__ = ["TAsyncArchiveVerifier", "_AsyncReadableSource"]
