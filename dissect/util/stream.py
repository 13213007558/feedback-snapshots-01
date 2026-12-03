from __future__ import annotations

import io
import os
import sys
import zlib
from bisect import bisect_left, bisect_right
from contextvars import ContextVar
from dataclasses import dataclass, field
from threading import Lock
from typing import TYPE_CHECKING, Any, BinaryIO

if TYPE_CHECKING:
    from collections.abc import Mapping

STREAM_BUFFER_SIZE = int(os.getenv("DISSECT_STREAM_BUFFER_SIZE", io.DEFAULT_BUFFER_SIZE))


# ---------------------------------------------------------------------------
# Optional forensic read evidence
# ---------------------------------------------------------------------------
#
# The forensic read API is opt-in: ``AlignedStream.read_forensic`` runs the exact same
# read machinery as ``AlignedStream.read`` and returns a :class:`ForensicReadResult` that
# anchors every returned byte range to either a concrete backing original (and the interval
# inside it) or a synthesized hole. While a forensic read is in progress, the read path also
# records the actual I/O actions that happened, classified as aligned fetches (which may read
# more than requested because of alignment), deliveries from the alignment cache and
# zero-fills for sparse holes.

FORENSIC_SEGMENT_SOURCE: str = "source"
"""A segment backed by bytes read from a concrete original file-like object."""

FORENSIC_SEGMENT_HOLE: str = "hole"
"""A segment synthesized as zero bytes because the view maps an uncovered gap."""

FORENSIC_SEGMENT_DERIVED: str = "derived"
"""A segment whose ultimate origin can not be resolved to a physical original."""

FORENSIC_OP_ALIGNED_READ: str = "aligned_read"
"""An actual aligned backing read; alignment can make it fetch more than requested."""

FORENSIC_OP_CACHE_DELIVERY: str = "cache_delivery"
"""Bytes delivered from the stream's alignment buffer without a new backing read."""

FORENSIC_OP_HOLE_FILL: str = "hole_zero_fill"
"""Zero bytes synthesized for a sparse run or an unmapped gap."""


@dataclass(frozen=True)
class SourceAnchor:
    """Physical anchor of a provenance segment inside one of the original sources."""

    source: str
    """Stable label of the original source (the ``name`` given to a mapping run)."""

    offset: int
    """Offset of the segment inside the original source."""

    length: int
    """Length of the segment in bytes."""

    def to_dict(self) -> dict[str, Any]:
        """Return a JSON-safe dictionary representation."""
        return {"source": self.source, "offset": self.offset, "length": self.length}


@dataclass
class ProvenanceSegment:
    """One contiguous part of a forensic read result and where its bytes come from."""

    start: int
    """Start offset of this segment within :attr:`ForensicReadResult.data`."""

    length: int
    """Length of this segment in bytes."""

    kind: str
    """One of the ``FORENSIC_SEGMENT_*`` constants."""

    logical_offset: int
    """Absolute offset in the forensic stream where this segment starts."""

    anchor: SourceAnchor | None = None
    """Physical anchor for ``source`` segments; ``None`` for holes and derived segments."""

    @property
    def end(self) -> int:
        """Exclusive end offset within the result data."""
        return self.start + self.length

    def to_dict(self) -> dict[str, Any]:
        """Return a JSON-safe dictionary representation."""
        return {
            "start": self.start,
            "length": self.length,
            "end": self.end,
            "kind": self.kind,
            "logical_offset": self.logical_offset,
            "anchor": self.anchor.to_dict() if self.anchor is not None else None,
        }


@dataclass
class ForensicOperation:
    """A single I/O action observed while satisfying a forensic read."""

    seq: int
    """Sequence number of the operation within one :class:`ForensicReadResult`."""

    kind: str
    """One of the ``FORENSIC_OP_*`` constants."""

    layer: str
    """Name (or :attr:`AlignedStream.forensic_label`) of the stream layer where it occurred."""

    offset: int
    """Layer-local logical offset the action is associated with."""

    length: int
    """Primary byte count: fetched length for aligned reads, delivered length otherwise."""

    source: str | None = None
    """Label of the terminal original touched by this action, when resolvable."""

    source_offset: int | None = None
    """Offset in the terminal original for a single-source action."""

    detail: dict[str, Any] = field(default_factory=dict)
    """Additional structured evidence (purpose, resolved anchors, buffer position, ...)."""

    def to_dict(self) -> dict[str, Any]:
        """Return a JSON-safe dictionary representation."""
        return {
            "seq": self.seq,
            "kind": self.kind,
            "layer": self.layer,
            "offset": self.offset,
            "length": self.length,
            "source": self.source,
            "source_offset": self.source_offset,
            "detail": self.detail,
        }


@dataclass
class ForensicReadResult:
    """Bytes returned by :meth:`AlignedStream.read_forensic` plus their provenance.

    The ``data`` attribute is exactly what a plain ``read(n)`` call would return for the same
    stream position and arguments. ``segments`` partition ``data`` in order and each source
    segment can be checked against the original sources with :meth:`verify` or with the
    :meth:`to_dict` serialization together with the original bytes.
    """

    data: bytes
    """The returned bytes, identical to a regular ``read`` result."""

    offset: int
    """Stream position at which the read started."""

    requested: int
    """The ``n`` argument passed to the read (``-1`` means read to EOF)."""

    segments: list[ProvenanceSegment]
    """Ordered provenance segments covering :attr:`data`."""

    operations: list[ForensicOperation]
    """Actual I/O actions observed while producing this result, across all nested layers."""

    sources: dict[str, dict[str, Any]] = field(default_factory=dict)
    """Metadata about the original sources referenced by the segments."""

    def segments_of(self, kind: str) -> list[ProvenanceSegment]:
        """Return only the segments of the given kind."""
        return [segment for segment in self.segments if segment.kind == kind]

    def operations_of(self, kind: str) -> list[ForensicOperation]:
        """Return only the recorded operations of the given kind."""
        return [operation for operation in self.operations if operation.kind == kind]

    def to_dict(self) -> dict[str, Any]:
        """Serialize to a JSON-safe dictionary (bytes are represented as hex)."""
        return {
            "data_hex": self.data.hex(),
            "offset": self.offset,
            "requested": self.requested,
            "length": len(self.data),
            "segments": [segment.to_dict() for segment in self.segments],
            "operations": [operation.to_dict() for operation in self.operations],
            "sources": self.sources,
        }

    def verify(self, originals: Mapping[str, bytes | BinaryIO]) -> list[str]:
        """Independently verify every segment against the supplied original sources.

        Args:
            originals: Mapping from source labels (the ``name`` values used with
                :meth:`MappingStream.add`) to the original ``bytes`` or seekable binary file.

        Returns:
            A list of human-readable discrepancies. An empty list means every returned byte is
            reproduced by the anchors and every hole segment is zero-filled.
        """
        problems: list[str] = []

        if sum(segment.length for segment in self.segments) != len(self.data):
            problems.append("provenance segments do not cover the full returned data")

        for segment in self.segments:
            actual = self.data[segment.start : segment.end]

            if segment.kind == FORENSIC_SEGMENT_HOLE:
                if actual != b"\x00" * segment.length:
                    problems.append(f"hole segment at data[{segment.start}:{segment.end}] is not zero-filled")
                continue

            anchor = segment.anchor
            if anchor is None:
                problems.append(f"segment at data[{segment.start}:{segment.end}] has no physical anchor")
                continue

            if anchor.source not in originals:
                problems.append(f"anchor source {anchor.source!r} is not among the supplied originals")
                continue

            original = originals[anchor.source]
            if isinstance(original, bytes):
                expected = original[anchor.offset : anchor.offset + anchor.length]
            else:
                current_position = original.tell()
                try:
                    original.seek(anchor.offset)
                    expected = original.read(anchor.length)
                finally:
                    original.seek(current_position)

            if expected != actual:
                problems.append(
                    f"data[{segment.start}:{segment.end}] does not match {anchor.source!r} at offset {anchor.offset}"
                )

        return problems


@dataclass
class ForensicLog:
    """Accumulator for forensic results of a multi-step read sequence."""

    results: list[ForensicReadResult] = field(default_factory=list)

    @property
    def operations(self) -> list[ForensicOperation]:
        """All operations from every recorded result, in read order."""
        return [operation for result in self.results for operation in result.operations]

    def add(self, result: ForensicReadResult) -> ForensicReadResult:
        """Record a :class:`ForensicReadResult` and return it for convenient chaining."""
        self.results.append(result)
        return result

    def operations_of(self, kind: str) -> list[ForensicOperation]:
        """Return all accumulated operations of the given kind."""
        return [operation for operation in self.operations if operation.kind == kind]

    def to_dict(self) -> dict[str, Any]:
        """Serialize the whole sequence to a JSON-safe dictionary."""
        return {
            "results": [result.to_dict() for result in self.results],
            "operations": [operation.to_dict() for operation in self.operations],
        }


@dataclass(frozen=True)
class _OriginSpan:
    """A pure provenance interval in terminal-source coordinates (internal)."""

    length: int
    kind: str
    source: str | None = None
    source_offset: int | None = None
    info: dict[str, Any] | None = None

    def anchor_dict(self) -> dict[str, Any]:
        """Return the anchor information embedded in a forensic operation."""
        return {
            "kind": self.kind,
            "length": self.length,
            "source": self.source,
            "source_offset": self.source_offset,
        }


_forensic_session: ContextVar[_ForensicSession | None] = ContextVar("dissect_util_forensic_session", default=None)


class _ForensicSession:
    """Collects operations and source metadata for one top-level forensic read tree."""

    def __init__(self, target: AlignedStream):
        self.target = target
        self.operations: list[ForensicOperation] = []
        self.sources: dict[str, dict[str, Any]] = {}
        self._seq = 0

    def next_seq(self) -> int:
        self._seq += 1
        return self._seq

    def record(self, kind: str, layer: str, offset: int, length: int, **detail: Any) -> ForensicOperation:
        """Append an operation and return it."""
        operation = ForensicOperation(
            seq=self.next_seq(),
            kind=kind,
            layer=layer,
            offset=offset,
            length=length,
            detail=detail,
        )

        anchors = detail.get("anchors")
        if isinstance(anchors, list) and len(anchors) == 1:
            anchor = anchors[0]
            if isinstance(anchor, dict) and anchor.get("kind") == FORENSIC_SEGMENT_SOURCE:
                operation.source = anchor.get("source")
                operation.source_offset = anchor.get("source_offset")

        self.operations.append(operation)
        return operation

    def register_source(self, label: str, info: dict[str, Any]) -> None:
        """Register metadata for a terminal source label."""
        self.sources.setdefault(label, info)

    def record_backing(self, stream: AlignedStream, offset: int, length: int, data: bytes, purpose: str) -> None:
        """Record an aligned backing ``_read`` call together with its resolved origin spans."""
        if length == -1:
            resolve_length = len(data)
        elif data:
            resolve_length = min(length, len(data))
        else:
            resolve_length = 0

        anchors = (
            [span.anchor_dict() for span in stream._resolve_provenance(offset, resolve_length)]
            if resolve_length > 0
            else []
        )

        self.record(
            FORENSIC_OP_ALIGNED_READ,
            stream._forensic_layer_name(),
            offset,
            length,
            purpose=purpose,
            requested_length=length,
            actual_length=len(data),
            anchors=anchors,
        )


def _source_label(fh: BinaryIO) -> str:
    """Return a stable label for a plain file-like source without an explicit name."""
    name = getattr(fh, "name", None)
    if isinstance(name, str) and name:
        return name
    return f"{type(fh).__name__}-{id(fh):x}"


class AlignedStream(io.RawIOBase):
    """Basic buffered stream that provides aligned reads.

    Must be subclassed for various stream implementations. Subclasses can implement:
        - :meth:`~AlignedStream._read`
        - :meth:`~AlignedStream._seek`

    The offset and length for ``_read`` are guaranteed to be aligned for streams of a known size.
    If your stream has an unknown size (i.e. ``size == None``), reads of length ``-1`` (i.e. read until EOF) will be
    passed through to your implementation of ``_read``.
    The only time that overriding ``_seek`` would make sense is if there's no known size of your stream,
    but still want to provide ``SEEK_END`` functionality.

    Most subclasses of ``AlignedStream`` take one or more file-like objects as source.
    Operations on these subclasses, like reading, will modify the source file-like object as a side effect.

    Args:
        size: The size of the stream. This is used in read and seek operations. ``None`` if unknown.
        align: The alignment size. Read operations are aligned on this boundary. Also determines buffer size.

    .. automethod:: _read
    .. automethod:: _seek
    """

    def __init__(self, size: int | None = None, align: int = STREAM_BUFFER_SIZE):
        super().__init__()
        self.size = size
        self.align = align

        self._pos = 0
        self._pos_align = 0

        self._buf = None
        self._lock = Lock()

        # Optional human-readable layer name used in :class:`ForensicOperation` records.
        self.forensic_label: str | None = None

    def readable(self) -> bool:
        """Indicate that the stream is readable."""
        return True

    def seekable(self) -> bool:
        """Indicate that the stream is seekable."""
        return True

    def seek(self, pos: int, whence: int = io.SEEK_SET) -> int:
        """Seek the stream to the specified position.

        Returns:
            The new stream position after seeking.
        """
        with self._lock:
            pos = self._seek(pos, whence)
            self._set_pos(pos)

            return pos

    def _seek(self, pos: int, whence: int = io.SEEK_SET) -> int:
        """Calculate and return the new stream position after a seek."""
        if whence == io.SEEK_SET:
            if pos < 0:
                raise ValueError(f"negative seek position {pos}")
        elif whence == io.SEEK_CUR:
            pos = max(0, self._pos + pos)
        elif whence == io.SEEK_END:
            if self.size is None:
                raise IOError("invalid whence value for stream with no size")
            pos = max(0, self.size + pos)
        else:
            raise IOError("invalid whence value")

        return pos

    def _set_pos(self, pos: int) -> None:
        """Update the position and aligned position within the stream."""
        new_pos_align = pos - (pos % self.align)

        if self._pos_align != new_pos_align:
            self._pos_align = new_pos_align
            self._buf = None

        self._pos = pos

    def tell(self) -> int:
        """Return current stream position."""
        return self._pos

    def _fill_buf(self) -> bool:
        """Fill the alignment buffer if we can.

        Returns:
            ``True`` if a backing read was issued to fill the buffer, ``False`` when the
            buffer was already present or filling was skipped because the stream is at EOF.
        """
        if self._buf or (self.size is not None and (self.size <= self._pos or self.size <= self._pos_align)):
            # Don't fill the buffer if:
            # - We already have a buffer
            # - The stream position is at the end (or beyond) the stream size
            return False

        self._buf = self._forensic_read(self._pos_align, self.align, purpose="aligned_buffer")
        return True

    def _forensic_layer_name(self) -> str:
        """Return the label used for this layer in forensic operation records."""
        return self.forensic_label or type(self).__name__

    def _forensic_record(self, kind: str, offset: int, length: int, **detail: Any) -> None:
        """Record a forensic operation if a forensic read session is active."""
        session = _forensic_session.get()
        if session is not None:
            session.record(kind, self._forensic_layer_name(), offset, length, **detail)

    def _forensic_read(self, offset: int, length: int, *, purpose: str) -> bytes:
        """Call :meth:`_read` and log the aligned backing fetch during a forensic read."""
        data = self._read(offset, length)
        session = _forensic_session.get()
        if session is not None:
            session.record_backing(self, offset, length, data, purpose)
        return data

    def _forensic_cache_slice(
        self, logical_offset: int, length: int, buffer_offset: int, *, freshly_filled: bool
    ) -> None:
        """Record a cache delivery for bytes sliced from the alignment buffer.

        A slice taken from a buffer that was just filled by the same read is accounted for as
        the corresponding aligned backing read (including its alignment over-read), so it is
        not duplicated as a cache delivery.
        """
        if freshly_filled or length <= 0:
            return

        self._forensic_record(
            FORENSIC_OP_CACHE_DELIVERY,
            logical_offset,
            length,
            buffer_offset=buffer_offset,
            buffer_start=self._pos_align,
        )

    def _resolve_provenance(self, offset: int, length: int) -> list[_OriginSpan]:
        """Map a local logical interval to ordered terminal-origin spans.

        This is a pure coordinate mapping with no I/O. Subclasses that wrap sources or mappings
        override it to translate the interval through their layers. The default reports the whole
        interval as derived from this stream without a resolvable physical original.
        """
        if length <= 0:
            return []
        return [_OriginSpan(length=length, kind=FORENSIC_SEGMENT_DERIVED)]

    def read_forensic(self, n: int = -1) -> ForensicReadResult:
        """Read and return up to ``n`` bytes together with optional forensic provenance.

        This runs the exact same read path as :meth:`read`, so ``result.data`` is always the
        bytes a regular ``read(n)`` would return. The result additionally provides:

        - :attr:`ForensicReadResult.segments`, an ordered partition of the returned bytes where
          each segment either anchors to a concrete original source and interval or marks a
          synthesized hole;
        - :attr:`ForensicReadResult.operations`, the actual I/O actions observed across all
          nested stream layers, classified as ``aligned_read`` (alignment over-read included),
          ``cache_delivery`` or ``hole_zero_fill``;
        - :meth:`ForensicReadResult.verify`, which checks every segment against the original
          sources using only the result and those originals.

        Args:
            n: Number of bytes to read, or ``-1`` to read to the end of the stream.
        """
        if n is not None and n < -1:
            raise ValueError("invalid number of bytes to read")

        start = self._pos
        session = _ForensicSession(self)
        token = _forensic_session.set(session)
        try:
            data = self.read(n)
            spans = self._resolve_provenance(start, len(data))
        finally:
            _forensic_session.reset(token)

        segments: list[ProvenanceSegment] = []
        cursor = 0
        for span in spans:
            anchor = None
            if span.kind == FORENSIC_SEGMENT_SOURCE and span.source is not None and span.source_offset is not None:
                anchor = SourceAnchor(span.source, span.source_offset, span.length)
                if span.info:
                    session.register_source(span.source, span.info)

            segments.append(
                ProvenanceSegment(
                    start=cursor,
                    length=span.length,
                    kind=span.kind,
                    logical_offset=start + cursor,
                    anchor=anchor,
                )
            )
            cursor += span.length

        return ForensicReadResult(
            data=data,
            offset=start,
            requested=n,
            segments=segments,
            operations=session.operations,
            sources=dict(session.sources),
        )

    def read(self, n: int = -1) -> bytes:
        """Read and return up to ``n`` bytes, or read to the end of the stream if ``n`` is ``-1``.

        Returns an empty bytes object on EOF.
        """
        if n is not None and n < -1:
            raise ValueError("invalid number of bytes to read")

        r = []
        size = self.size
        align = self.align

        with self._lock:
            if size is None and n == -1:
                r = []
                if self._buf:
                    buffer_pos = self._pos - self._pos_align
                    buffer_piece = self._buf[buffer_pos:]
                    r.append(buffer_piece)
                    self._forensic_cache_slice(self._pos, len(buffer_piece), buffer_pos, freshly_filled=False)
                    self._set_pos(self._pos_align + align)

                r.append(self._forensic_read(self._pos_align, -1, purpose="read_to_eof"))

                buf = b"".join(r)
                self._set_pos(self._pos + len(buf))
                return buf

            # If we know the stream size, adjust n
            if size is not None:
                remaining = size - self._pos
                n = remaining if n == -1 else min(n, remaining)

            # Short path for when it turns out we don't need to read anything
            if n == 0 or (size is not None and size <= self._pos):
                return b""

            # Read misaligned start from buffer
            if self._pos != self._pos_align:
                buffer_filled = self._fill_buf()

                buffer_pos = self._pos - self._pos_align
                remaining = align - buffer_pos
                buffer_len = min(n, remaining)

                r.append(self._buf[buffer_pos : buffer_pos + buffer_len])
                self._forensic_cache_slice(self._pos, buffer_len, buffer_pos, freshly_filled=buffer_filled)

                n -= buffer_len
                self._set_pos(self._pos + buffer_len)

            # Aligned blocks
            if n >= align:
                count, n = divmod(n, align)

                read_len = count * align
                r.append(self._forensic_read(self._pos, read_len, purpose="aligned_blocks"))

                self._set_pos(self._pos + read_len)

            # Misaligned remaining bytes
            if n > 0:
                buffer_filled = self._fill_buf()
                r.append(self._buf[:n])
                self._forensic_cache_slice(self._pos, n, 0, freshly_filled=buffer_filled)
                self._set_pos(self._pos + n)

            return b"".join(r)

    def readinto(self, b: bytearray) -> int:
        """Read bytes into a pre-allocated bytes-like object b.

        Returns an int representing the number of bytes read (0 for EOF).
        """
        buf = self.read(len(b))
        length = len(buf)
        b[:length] = buf
        return length

    def _read(self, offset: int, length: int) -> bytes:
        """Read method that backs this aligned stream."""
        raise NotImplementedError("_read needs to be implemented by subclass")

    def readall(self) -> bytes:
        """Read until end of stream."""
        return self.read()

    def readoffset(self, offset: int, length: int) -> bytes:
        """Convenience method to read from a given offset.

        Args:
            offset: The offset in the stream to read from.
            length: The number of bytes to read.
        """
        self.seek(offset)
        return self.read(length)

    def peek(self, n: int) -> bytes:
        """Convenience method to peek from the current offset without advancing the stream position.

        Args:
            n: The number of bytes to peek.
        """
        pos = self._pos
        data = self.read(n)
        self._set_pos(pos)
        return data

    def close(self) -> None:
        """Close the stream. Does nothing by default."""


class RangeStream(AlignedStream):
    """Create a stream with a specific range from another file-like object.

    ASCII representation::

        Source file-like object
        |................................................|
                RangeStream with offset and size
                |............................|

    Args:
        fh: The source file-like object.
        offset: The offset the stream should start from on the source file-like object.
        size: The size the stream should be.
        align: The alignment size.
    """

    def __init__(self, fh: BinaryIO, offset: int, size: int | None, align: int = STREAM_BUFFER_SIZE):
        super().__init__(size, align)
        self._fh = fh
        self.offset = offset

    def _seek(self, pos: int, whence: int = io.SEEK_SET) -> int:
        if self.size is None and whence == io.SEEK_END:
            if (pos := self._fh.seek(pos, whence)) is None:
                pos = self._fh.tell()
            return max(0, pos - self.offset)
        return super()._seek(pos, whence)

    def _read(self, offset: int, length: int) -> bytes:
        read_length = min(length, self.size - offset) if self.size else length
        self._fh.seek(self.offset + offset)
        return self._fh.read(read_length)

    def _resolve_provenance(self, offset: int, length: int) -> list[_OriginSpan]:
        # A local offset maps to ``self.offset + offset`` in the wrapped source's coordinates.
        child_offset = self.offset + offset
        child = self._fh

        resolver = getattr(child, "_resolve_provenance", None)
        if callable(resolver):
            return resolver(child_offset, length)

        # The wrapped source is a plain file-like object: the interval anchors directly to it.
        label = _source_label(child)
        return [
            _OriginSpan(
                length=length,
                kind=FORENSIC_SEGMENT_SOURCE,
                source=label,
                source_offset=child_offset,
                info={"type": type(child).__name__, "name": getattr(child, "name", None)},
            )
        ]


class RelativeStream(RangeStream):
    """Create a relative stream from another file-like object.

    ASCII representation::

        Source file-like object
        |................................................|
                RelativeStream with offset
                |........................................|

    Args:
        fh: The source file-like object.
        offset: The offset the stream should start from on the source file-like object.
        size: Optional size the stream should be.
        align: The alignment size.
    """

    def __init__(self, fh: BinaryIO, offset: int, size: int | None = None, align: int = STREAM_BUFFER_SIZE):
        super().__init__(fh, offset, size, align)


class BufferedStream(RelativeStream):
    """Create a buffered stream from another file-like object.

    Optionally start from a specific offset.

    Args:
        fh: The source file-like object.
        offset: The offset the stream should start from.
        size: The size the stream should be.
        align: The alignment size.
    """

    def __init__(self, fh: BinaryIO, offset: int = 0, size: int | None = None, align: int = STREAM_BUFFER_SIZE):
        super().__init__(fh, offset, size, align)


class MappingStream(AlignedStream):
    """Create a stream from multiple mapped file-like objects.

    Runs may leave gaps between their mapped offsets. Such gaps are sparse holes and are
    delivered as zero bytes (and recorded as ``hole_zero_fill`` forensic operations), so a
    mapping of several short originals can present one contiguous logical view with holes.

    Args:
        size: The size the stream should be.
        align: The alignment size.
    """

    def __init__(self, size: int | None = None, align: int = STREAM_BUFFER_SIZE):
        super().__init__(size, align)
        self._runs: list[tuple[int, int, BinaryIO, int, str]] = []

    def add(
        self,
        offset: int,
        size: int,
        fh: BinaryIO,
        file_offset: int = 0,
        name: str | None = None,
    ) -> None:
        """Add a file-like object to the stream.

        Args:
            offset: The offset in the stream this fh maps to.
            size: The size that this mapped fh spans in the stream.
            fh: The file-like object to map.
            file_offset: The offset in the fh to start from.
            name: Optional stable label for this original source used by forensic provenance.
                Defaults to the fh's ``name`` attribute or a generated label.

        Note that there is no check on overlapping offsets and/or sizes.
        """
        if isinstance(name, str) and name:
            label = name
        elif isinstance(getattr(fh, "name", None), str) and fh.name:
            label = fh.name
        else:
            label = f"mapping-source-{len(self._runs)}"

        self._runs.append((offset, size, fh, file_offset, label))
        self._runs = sorted(self._runs, key=lambda run: run[0])
        self._buf = None
        self.size = self._runs[-1][0] + self._runs[-1][1]

    def _get_run_idx(self, offset: int) -> int:
        """Find a mapping run for a given offset.

        Args:
            offset: The offset to find a mapping for.

        Returns:
            The index of the run tuple if found.

        Raises:
            EOFError: If no mapping covers the given offset.
        """
        for idx, run in enumerate(self._runs):
            if run[0] <= offset < run[0] + run[1]:
                return idx

        raise EOFError(f"No mapping for offset {offset}")

    def _locate_run_idx(self, offset: int) -> int:
        """Return the index of the first run whose coverage extends past ``offset``.

        Unlike :meth:`_get_run_idx`, this tolerates offsets that land in a gap so the gap can
        be handled as a sparse hole instead of raising.
        """
        for idx, run in enumerate(self._runs):
            if run[0] + run[1] > offset:
                return idx
        return len(self._runs)

    def _read(self, offset: int, length: int) -> bytes:
        result: list[bytes] = []

        pos = offset
        remaining = length
        run_idx = self._locate_run_idx(pos)
        runlist_len = len(self._runs)
        size = self.size

        while remaining > 0:
            if run_idx >= runlist_len:
                # Unmapped tail: present the uncovered range as a sparse zero hole.
                fill = remaining if size is None else min(remaining, max(0, size - pos))
                if fill <= 0:
                    # We somehow requested more data than we have runs for
                    break

                self._forensic_record(FORENSIC_OP_HOLE_FILL, pos, fill, reason="unmapped_tail")
                result.append(b"\x00" * fill)
                pos += fill
                remaining -= fill
                continue

            run_offset, run_size, run_fh, run_file_offset, _label = self._runs[run_idx]

            if pos < run_offset:
                # We landed in a gap between mapped runs: synthesize a zero-filled hole.
                gap = min(remaining, run_offset - pos)
                if size is not None:
                    gap = min(gap, max(0, size - pos))

                if gap <= 0:
                    break

                self._forensic_record(
                    FORENSIC_OP_HOLE_FILL, pos, gap, reason="gap_between_runs", next_run_offset=run_offset
                )
                result.append(b"\x00" * gap)

                pos += gap
                remaining -= gap
                continue

            run_pos = pos - run_offset
            run_remaining = run_size - run_pos

            if run_remaining < 0:
                break

            read_count = min(remaining, run_remaining)
            if size is not None:
                read_count = min(read_count, size - pos)

            if read_count <= 0:
                break

            run_fh.seek(run_file_offset + run_pos)
            chunk = run_fh.read(read_count)
            result.append(chunk)

            pos += read_count
            remaining -= read_count
            run_idx += 1

            if len(chunk) < read_count:
                # Short read from the backing source; avoid spinning on the same run.
                break

        return b"".join(result)

    def _resolve_provenance(self, offset: int, length: int) -> list[_OriginSpan]:
        spans: list[_OriginSpan] = []
        if length <= 0:
            return spans

        end = offset + length
        pos = offset
        run_idx = self._locate_run_idx(pos)

        while pos < end:
            if run_idx >= len(self._runs):
                spans.append(_OriginSpan(length=end - pos, kind=FORENSIC_SEGMENT_HOLE))
                break

            run_offset, run_size, run_fh, run_file_offset, label = self._runs[run_idx]
            run_end = run_offset + run_size

            if pos < run_offset:
                gap_end = min(end, run_offset)
                spans.append(_OriginSpan(length=gap_end - pos, kind=FORENSIC_SEGMENT_HOLE))
                pos = gap_end
                continue

            overlap_start = max(pos, run_offset)
            overlap_end = min(end, run_end)

            if overlap_end > overlap_start:
                source_offset = run_file_offset + (overlap_start - run_offset)
                spans.append(
                    _OriginSpan(
                        length=overlap_end - overlap_start,
                        kind=FORENSIC_SEGMENT_SOURCE,
                        source=label,
                        source_offset=source_offset,
                        info={"type": type(run_fh).__name__, "name": getattr(run_fh, "name", None)},
                    )
                )
                pos = overlap_end

            run_idx += 1

        return spans


class RunlistStream(AlignedStream):
    """Create a stream from multiple runs on another file-like object.

    This is common in filesystems, where file data information is stored in "runs".
    A run is a ``(block_offset, block_count)`` tuple, meaning the amount of consecutive blocks from a
    specific starting block. A block_offset of ``None`` represents a sparse run, meaning it must simply
    return all ``\\x00`` bytes.

    Args:
        fh: The source file-like object.
        runlist: The runlist for this stream in block units.
        size: The size of the stream. This can be smaller than the total sum of blocks (to account for slack space).
        block_size: The block size in bytes.
        align: Optional alignment that differs from the block size, otherwise ``block_size`` is used as alignment.
        name: Optional stable label for the backing original used by forensic provenance.
    """

    def __init__(
        self,
        fh: BinaryIO,
        runlist: list[tuple[int, int]],
        size: int,
        block_size: int,
        align: int | None = None,
        name: str | None = None,
    ):
        super().__init__(size, align or block_size)

        if isinstance(fh, RunlistStream):
            self._fh = fh._fh
        else:
            self._fh = fh

        self._runlist = []
        self._runlist_offsets = []
        self._source_name = name

        self.runlist = runlist
        self.block_size = block_size

    @property
    def runlist(self) -> list[tuple[int, int]]:
        return self._runlist

    @runlist.setter
    def runlist(self, runlist: list[tuple[int, int]]) -> None:
        self._runlist = runlist
        self._runlist_offsets = []

        offset = 0
        # Create a list of starting offsets for each run so we can bisect that quickly when reading
        for _, block_count in self._runlist:
            if offset != 0:
                self._runlist_offsets.append(offset)
            offset += block_count

        self._buf = None

    def _read(self, offset: int, length: int) -> bytes:
        r = []

        block_offset = offset // self.block_size

        run_idx = bisect_right(self._runlist_offsets, block_offset)
        runlist_len = len(self.runlist)
        size = self.size

        while length > 0:
            if run_idx >= runlist_len:
                # We somehow requested more data than we have runs for
                break

            # If run_idx == 0, we only have a single run
            run_block_pos = 0 if run_idx == 0 else self._runlist_offsets[run_idx - 1]
            run_block_offset, run_block_count = self.runlist[run_idx]

            run_size = run_block_count * self.block_size
            run_pos = offset - run_block_pos * self.block_size
            run_remaining = run_size - run_pos

            # Sometimes the self.size is way larger than what we actually have runs for?
            # Stop reading if we reach a negative run_remaining
            if run_remaining < 0:
                break

            read_count = min(size - offset, min(run_remaining, length))

            # Sparse run
            if run_block_offset is None:
                self._forensic_record(FORENSIC_OP_HOLE_FILL, offset, read_count, reason="sparse_run", run_index=run_idx)
                r.append(b"\x00" * read_count)
            else:
                self._fh.seek(run_block_offset * self.block_size + run_pos)
                r.append(self._fh.read(read_count))

            offset += read_count
            length -= read_count
            run_idx += 1

        return b"".join(r)

    def _resolve_provenance(self, offset: int, length: int) -> list[_OriginSpan]:
        spans: list[_OriginSpan] = []
        if length <= 0:
            return spans

        end = offset + length
        pos = offset
        block_size = self.block_size
        run_idx = bisect_right(self._runlist_offsets, pos // block_size)
        source_label = self._source_name or _source_label(self._fh)

        while pos < end:
            if run_idx >= len(self.runlist):
                spans.append(_OriginSpan(length=end - pos, kind=FORENSIC_SEGMENT_HOLE))
                break

            run_block_pos = 0 if run_idx == 0 else self._runlist_offsets[run_idx - 1]
            run_block_offset, run_block_count = self.runlist[run_idx]
            run_start = run_block_pos * block_size
            run_end = run_start + run_block_count * block_size

            if pos < run_start:
                gap_end = min(end, run_start)
                spans.append(_OriginSpan(length=gap_end - pos, kind=FORENSIC_SEGMENT_HOLE))
                pos = gap_end
                continue

            overlap_start = max(pos, run_start)
            overlap_end = min(end, run_end)

            if overlap_end > overlap_start:
                span_length = overlap_end - overlap_start
                if run_block_offset is None:
                    spans.append(_OriginSpan(length=span_length, kind=FORENSIC_SEGMENT_HOLE))
                else:
                    source_offset = run_block_offset * block_size + (overlap_start - run_start)
                    spans.append(
                        _OriginSpan(
                            length=span_length,
                            kind=FORENSIC_SEGMENT_SOURCE,
                            source=source_label,
                            source_offset=source_offset,
                            info={"type": type(self._fh).__name__},
                        )
                    )
                pos = overlap_end

            run_idx += 1

        return spans


class OverlayStream(AlignedStream):
    """Create a stream from another file-like object with the ability to overlay other streams or bytes.

    Useful for patching large file-like objects without having to cache the entire contents.
    First wrap the original stream in this class, and then call ``add()`` with the offset and data to overlay.

    Args:
        fh: The source file-like object.
        size: The size the stream should be.
        align: The alignment size.
    """

    def __init__(self, fh: BinaryIO, size: int | None = None, align: int = STREAM_BUFFER_SIZE):
        super().__init__(size, align)
        self._fh = fh
        self.overlays: dict[int, tuple[int, BinaryIO]] = {}
        self._lookup: list[int] = []

    def add(self, offset: int, data: bytes | BinaryIO, size: int | None = None) -> None:
        """Add an overlay at the given offset.

        Args:
            offset: The offset in bytes to add an overlay at.
            data: The bytes or file-like object to overlay.
            size: Optional size specification of the overlay, if it can't be inferred.
        """
        if not hasattr(data, "read"):
            size = size or len(data)
            data = io.BytesIO(data)
        elif size is None:
            size = data.size if hasattr(data, "size") else data.seek(0, io.SEEK_END)

        if not size:
            return None

        if size < 0:
            raise ValueError("Size must be positive")

        # Check if there are overlapping overlays
        for other_offset, (other_size, _) in self.overlays.items():
            if other_offset < offset + size and offset < other_offset + other_size:
                raise ValueError(f"Overlap with existing overlay: ({other_offset, other_size})")

        self.overlays[offset] = (size, data)
        self._lookup.append(offset)
        self._lookup.sort()

        # Clear the buffer if we add an overlay at our current position
        if self._buf and (self._pos_align <= offset + size and offset <= self._pos_align + len(self._buf)):
            self._buf = None

        return self

    def _read(self, offset: int, length: int) -> bytes:
        result = []

        fh = self._fh
        overlays = self.overlays
        lookup = self._lookup

        overlay_len = len(overlays)
        overlay_idx = bisect_left(lookup, offset)

        while length > 0:
            prev_overlay_offset = None if overlay_idx == 0 else lookup[overlay_idx - 1]
            next_overlay_offset = None if overlay_idx >= overlay_len else lookup[overlay_idx]

            if prev_overlay_offset is not None:
                prev_overlay_size, prev_overlay_data = overlays[prev_overlay_offset]
                prev_overlay_end = prev_overlay_offset + prev_overlay_size

                if prev_overlay_end > offset:
                    # Currently in an overlay
                    offset_in_prev_overlay = offset - prev_overlay_offset
                    prev_overlay_remaining = prev_overlay_size - offset_in_prev_overlay
                    prev_overlay_read_size = min(length, prev_overlay_remaining)

                    prev_overlay_data.seek(offset_in_prev_overlay)
                    result.append(prev_overlay_data.read(prev_overlay_read_size))

                    offset += prev_overlay_read_size
                    length -= prev_overlay_read_size

            if length == 0:
                break

            if next_overlay_offset is not None:
                next_overlay_size, next_overlay_data = overlays[next_overlay_offset]
                gap_to_next_overlay = next_overlay_offset - offset

                if 0 <= gap_to_next_overlay < length:
                    if gap_to_next_overlay:
                        fh.seek(offset)
                        result.append(fh.read(gap_to_next_overlay))

                    # read remaining from overlay
                    next_overlay_read_size = min(next_overlay_size, length - gap_to_next_overlay)
                    next_overlay_data.seek(0)
                    result.append(next_overlay_data.read(next_overlay_read_size))

                    offset += next_overlay_read_size + gap_to_next_overlay
                    length -= next_overlay_read_size + gap_to_next_overlay
                else:
                    # Next overlay is too far away, complete read
                    fh.seek(offset)
                    result.append(fh.read(length))
                    break
            else:
                # No next overlay, complete read
                fh.seek(offset)
                result.append(fh.read(length))
                break

            overlay_idx += 1

        return b"".join(result)


class ZlibStream(AlignedStream):
    """Create a zlib stream from another file-like object.

    Basically the same as ``gzip.GzipFile`` but for raw zlib streams.
    Due to the nature of zlib streams, seeking backwards requires resetting the decompression context.

    Args:
        fh: The source file-like object.
        size: The size the stream should be.
    """

    def __init__(self, fh: BinaryIO, size: int | None = None, align: int = STREAM_BUFFER_SIZE, **kwargs):
        self._fh = fh

        self._zlib = None
        self._zlib_args = kwargs
        self._zlib_offset = 0
        self._zlib_prepend = b""
        self._zlib_prepend_offset = None
        self._rewind()

        super().__init__(size, align)

    def _rewind(self) -> None:
        self._fh.seek(0)
        self._zlib = zlib.decompressobj(**self._zlib_args)
        self._zlib_offset = 0
        self._zlib_prepend = b""
        self._zlib_prepend_offset = None

    def _seek_zlib(self, offset: int) -> None:
        if offset < self._zlib_offset:
            self._rewind()

        while self._zlib_offset < offset:
            read_size = min(offset - self._zlib_offset, self.align)
            if self._read_zlib(read_size) == b"":
                break

    def _read_fh(self, length: int) -> bytes:
        if self._zlib_prepend_offset is None:
            return self._fh.read(length)

        if self._zlib_prepend_offset + length <= len(self._zlib_prepend):
            offset = self._zlib_prepend_offset
            self._zlib_prepend_offset += length
            return self._zlib_prepend[offset : self._zlib_prepend_offset]

        offset = self._zlib_prepend_offset
        self._zlib_prepend_offset = None
        return self._zlib_prepend[offset:] + self._fh.read(length - len(self._zlib_prepend) + offset)

    def _read_zlib(self, length: int) -> bytes:
        if length < 0:
            return self.readall()

        result = []
        while length > 0:
            buf = self._read_fh(io.DEFAULT_BUFFER_SIZE)
            decompressed = self._zlib.decompress(buf, length)

            if self._zlib.unconsumed_tail != b"":
                self._zlib_prepend = self._zlib.unconsumed_tail
                self._zlib_prepend_offset = 0

            if buf == b"":
                break

            result.append(decompressed)
            length -= len(decompressed)

        buf = b"".join(result)
        self._zlib_offset += len(buf)
        return buf

    def _read(self, offset: int, length: int) -> bytes:
        self._seek_zlib(offset)
        return self._read_zlib(length)

    def readall(self) -> bytes:
        self._seek_zlib(self.tell())

        chunks = []
        # sys.maxsize means the max length of output buffer is unlimited,
        # so that the whole input buffer can be decompressed within one
        # .decompress() call.
        while data := self._read_zlib(sys.maxsize):
            chunks.append(data)

        return b"".join(chunks)


class BitStream:
    """Bit-level stream reader.

    Bits are read MSB first from words of ``word_size`` bytes.

    Args:
        fh: File-like object to read bits from.
        word_size: The size of a word in bytes.
        byteorder: The byte order of a word, either ``"big"`` or ``"little"``.
    """

    def __init__(self, fh: BinaryIO, word_size: int = 1, byteorder: str = "big"):
        self.fh = fh
        self.word_size = word_size
        self.byteorder = byteorder
        self._byte_offset = fh.tell()

        self.buffer = 0
        self.bits = 0

    def readable(self) -> bool:
        """Indicate that the stream is readable."""
        return True

    def seekable(self) -> bool:
        """Indicate that the stream is seekable."""
        return True

    def writable(self) -> bool:
        """Indicate that the stream is not writable."""
        return False

    def seek(self, pos: int, whence: int = io.SEEK_SET) -> int:
        """Seek the stream to the specified position in bits.

        Returns:
            The new stream position after seeking.
        """
        word_bits = self.word_size * 8

        if whence == io.SEEK_SET:
            word_pos, bit_pos = divmod(pos, word_bits)
        elif whence == io.SEEK_CUR:
            current_pos = self.tell()
            word_pos, bit_pos = divmod(current_pos + pos, word_bits)
        elif whence == io.SEEK_END:
            self.fh.seek(0, io.SEEK_END)
            end_pos = self.fh.tell() * 8
            word_pos, bit_pos = divmod(end_pos + pos, word_bits)
        else:
            raise IOError("invalid whence value")

        self._byte_offset = word_pos * self.word_size
        self.bits = 0
        self.buffer = 0

        if bit_pos > 0:
            self.read(bit_pos)

        return self.tell()

    def tell(self) -> int:
        """Get the current position in the stream in bits."""
        return (self._byte_offset * 8) - self.bits

    def read(self, n: int) -> int:
        """Read n bits from the stream.

        Args:
            n: Number of bits to read.
        """
        value = self.peek(n)
        self.remove(n)
        return value

    def read_bytes(self, n: int) -> bytes:
        """Read n bytes from the underlying stream, directly following the buffered bits.

        The buffered bits are not affected, which allows reading formats that interleave bytes with the bit stream.

        Args:
            n: Number of bytes to read.
        """
        self.fh.seek(self._byte_offset)
        buf = self.fh.read(n)
        self._byte_offset += len(buf)
        return buf

    def ensure(self, n: int) -> None:
        """Ensure at least n bits are buffered, reading whole words from the underlying stream.

        Args:
            n: Number of bits to buffer.
        """
        word_bits = self.word_size * 8

        while self.bits < n:
            num_words = (n - self.bits + word_bits - 1) // word_bits
            self.fh.seek(self._byte_offset)
            if not (buf := self.fh.read(num_words * self.word_size)):
                break

            if len(buf) % self.word_size:
                # Pad a partial word at the end of the stream with zero bytes
                buf = buf.ljust(len(buf) + self.word_size - len(buf) % self.word_size, b"\x00")

            if self.byteorder == "big" or self.word_size == 1:
                new_bits = int.from_bytes(buf, "big")
            else:
                new_bits = 0
                for i in range(0, len(buf), self.word_size):
                    new_bits = (new_bits << word_bits) | int.from_bytes(buf[i : i + self.word_size], self.byteorder)

            num_new_bits = len(buf) * 8
            self.buffer = (self.buffer << num_new_bits) | new_bits
            self.bits += num_new_bits
            self._byte_offset += len(buf)

    def peek(self, n: int) -> int:
        """Peek n bits from the stream without advancing.

        Args:
            n: Number of bits to peek.
        """
        if n == 0:
            return 0

        self.ensure(n)

        if n > self.bits:
            # Pad with zero bits when peeking past the end of the stream
            return self.buffer << (n - self.bits)

        return self.buffer >> (self.bits - n)

    def remove(self, n: int) -> None:
        """Remove n bits from the stream.

        Args:
            n: Number of bits to remove.
        """
        self.bits -= min(n, self.bits)
        self.buffer &= (1 << (self.bits)) - 1
