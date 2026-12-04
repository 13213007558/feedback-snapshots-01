"""In-memory body stream adapters for tests and proxy-style scenarios.

The :class:`ChunkedMemoryStream` is the "in-memory adapter" used by the
acceptance scenario: it keeps a request body in memory and returns it one
segment per ``read`` call, recording every underlying read so the exact
read sequence can be verified.

The same object is the original reader held by the caller (a proxy or a
later handler). A headers-only validation entry never calls ``read`` on it,
so the original reader can take the first segment afterwards from the
beginning of the same stream.
"""

from dataclasses import dataclass
from typing import Iterable
from typing import List
from typing import Optional
from typing import Union


@dataclass(frozen=True)
class BodyReadRecord:
    """One underlying ``read`` observation."""

    sequence: int
    requested_size: int
    returned: bytes


class ChunkedMemoryStream:
    """Sequential in-memory reader that delivers the body in fixed segments.

    Args:
        body: Full body bytes (or bytearray). Split into ``chunk_size``
            segments when ``segments`` is not given.
        chunk_size: Maximum segment size for a bytes body.
        segments: Explicit segment list. When provided, every ``read`` call
            returns the next segment atomically, whatever ``size`` hint is
            passed (the adapter controls the chunked returns).
    """

    def __init__(
        self,
        body: Union[bytes, bytearray, Iterable[bytes]] = b"",
        chunk_size: int = 4,
        segments: Optional[Iterable[bytes]] = None,
    ):
        if segments is not None:
            segment_source: Iterable[bytes] = segments
        elif isinstance(body, (bytes, bytearray)):
            data = bytes(body)
            if chunk_size <= 0:
                raise ValueError("chunk_size must be a positive integer")
            self.chunk_size = chunk_size
            segment_source = [
                data[index : index + chunk_size]
                for index in range(0, len(data), chunk_size)
            ]
        elif isinstance(body, (list, tuple)) and all(
            isinstance(part, (bytes, bytearray)) for part in body
        ):
            # Convenience: a list of byte segments is the explicit chunked
            # return sequence of the in-memory adapter.
            segment_source = body
        else:
            raise TypeError(
                "body must be bytes/bytearray or an iterable of byte segments"
            )

        self._segments: List[bytes] = [
            bytes(segment) for segment in segment_source
        ]
        if segments is not None or not isinstance(body, (bytes, bytearray)):
            self.chunk_size = (
                max((len(segment) for segment in self._segments), default=0)
                or chunk_size
            )
        self._body = b"".join(self._segments)
        self._segment_index = 0
        self._position = 0
        self.read_log: List[BodyReadRecord] = []

    @property
    def body(self) -> bytes:
        """The complete buffered body."""
        return self._body

    @property
    def segments(self) -> List[bytes]:
        """The configured segments as a new list."""
        return list(self._segments)

    @property
    def position(self) -> int:
        """Number of bytes handed out so far."""
        return self._position

    @property
    def read_count(self) -> int:
        """Number of non-empty underlying reads performed."""
        return len(self.read_log)

    @property
    def read_payloads(self) -> List[bytes]:
        """Returned payload of every recorded read, in order."""
        return [record.returned for record in self.read_log]

    def read(self, size: int = -1) -> bytes:
        """Return the next body segment; ``b""`` once the stream is exhausted."""
        requested_size = -1 if size is None else size
        if self._segment_index >= len(self._segments):
            return b""

        segment = self._segments[self._segment_index]
        self._segment_index += 1
        self._position += len(segment)
        self.read_log.append(
            BodyReadRecord(
                sequence=len(self.read_log) + 1,
                requested_size=requested_size,
                returned=segment,
            )
        )
        return segment

    def read_segment(self) -> bytes:
        """Read the next segment using the original reader API."""
        return self.read()

    def read_all_segments(self) -> bytes:
        """Drain all remaining segments and reassemble the body suffix."""
        chunks: List[bytes] = []
        while True:
            chunk = self.read()
            if not chunk:
                break
            chunks.append(chunk)
        return b"".join(chunks)

    def reset(self) -> None:
        """Rewind the stream to the first segment (keeps the read log)."""
        self._segment_index = 0
        self._position = 0
