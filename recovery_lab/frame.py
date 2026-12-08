"""Segment frame codec for the append-only source log.

The source file is a concatenation of self-describing segment frames.  Every
frame carries its own sequence number, exact byte range, record count and a
CRC-32 of its JSON Lines payload, so a reader can tell a complete, verifiable
segment from a torn tail without any external offset file.

Wire layout (all integers big-endian)::

    magic   4 bytes  b"RSG1"
    seq     u64      monotonic segment sequence, 1-based
    seg_id  u64      stable logical segment id (equal to seq in this lab)
    plen    u32      payload length in bytes
    rows    u32      number of JSON Lines records in the payload
    crc     u32      CRC-32 (zlib) of the payload
    flags   u32      reserved, always zero

The fixed header is 36 bytes; a frame spans ``[start, start + 36 + plen)``.
A tail that ends before a complete header/payload is a *partial tail*: it is
never a committable segment and can never reach a reader snapshot.
"""

from __future__ import annotations

import hashlib
import io
import json
import os
import struct
import zlib
from dataclasses import dataclass, field
from typing import Any, Iterator

MAGIC = b"RSG1"
HEADER_STRUCT = struct.Struct(">4sQQIIII")
HEADER_SIZE = HEADER_STRUCT.size  # 36
FLAG_NONE = 0

BODY_KINDS = ("login", "click", "order", "heartbeat")


class FrameError(Exception):
    """Base class for frame decoding problems."""


class FrameFormatError(FrameError):
    """The bytes at a frame boundary do not start with the expected magic."""


class FrameChecksumError(FrameError):
    """A complete frame fails its payload CRC (corruption, not a torn tail)."""


class PartialTail(FrameError):
    """The file ends inside a frame; the frame is incomplete and uncommittable.

    The stream position has been reset to the frame start so a tailing reader
    can retry after more bytes are appended (or after the tail is repaired).
    """

    def __init__(
        self,
        *,
        kind: str,
        start: int,
        available: int,
        declared: int | None = None,
        seq: int | None = None,
    ) -> None:
        self.kind = kind  # "header" | "payload"
        self.start = start
        self.available = available
        self.declared = declared
        self.seq = seq
        super().__init__(
            f"partial tail ({kind}) at offset {start}: "
            f"{available} bytes available, declared {declared}, seq={seq}"
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "kind": self.kind,
            "start": self.start,
            "available": self.available,
            "declared": self.declared,
            "seq": self.seq,
        }


@dataclass(frozen=True)
class Frame:
    """A fully present, CRC-verified segment frame."""

    seq: int
    seg_id: int
    start: int
    payload_len: int
    row_count: int
    crc32: int
    flags: int
    payload: bytes

    @property
    def header_end(self) -> int:
        return self.start + HEADER_SIZE

    @property
    def end(self) -> int:
        return self.header_end + self.payload_len

    def payload_sha256(self) -> str:
        return hashlib.sha256(self.payload).hexdigest()

    def records(self) -> Iterator[dict[str, Any]]:
        """Yield the JSON records of the payload one line at a time."""
        for raw_line in io.BytesIO(self.payload):
            line = raw_line.strip()
            if not line:
                continue
            record = json.loads(line)
            if not isinstance(record, dict):
                raise FrameFormatError(f"segment {self.seq} contains a non-object record")
            yield record


@dataclass(frozen=True)
class FrameInfo:
    """Offset/index metadata for a frame found while scanning a source file."""

    seq: int
    seg_id: int
    start: int
    end: int
    payload_len: int
    row_count: int
    crc32: int
    crc_ok: bool

    def to_dict(self) -> dict[str, Any]:
        return {
            "seq": self.seq,
            "seg_id": self.seg_id,
            "start": self.start,
            "end": self.end,
            "payload_len": self.payload_len,
            "row_count": self.row_count,
            "crc32": self.crc32,
            "crc_ok": self.crc_ok,
        }


@dataclass(frozen=True)
class TailInfo:
    kind: str
    offset: int
    available: int
    declared: int | None = None
    seq: int | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "kind": self.kind,
            "offset": self.offset,
            "available": self.available,
            "declared": self.declared,
            "seq": self.seq,
        }


@dataclass
class SourceInspection:
    path: str
    size: int
    frames: list[FrameInfo] = field(default_factory=list)
    tail: TailInfo | None = None

    @property
    def valid_frame_count(self) -> int:
        return len(self.frames)

    @property
    def last_seq(self) -> int:
        return self.frames[-1].seq if self.frames else 0

    @property
    def last_end(self) -> int:
        return self.frames[-1].end if self.frames else 0

    def to_dict(self) -> dict[str, Any]:
        return {
            "path": self.path,
            "size": self.size,
            "valid_frame_count": self.valid_frame_count,
            "last_seq": self.last_seq,
            "last_end": self.last_end,
            "frames": [frame.to_dict() for frame in self.frames],
            "tail": self.tail.to_dict() if self.tail else None,
        }


def make_records(
    seq: int,
    rows_per_segment: int,
    body_chars: int = 160,
) -> Iterator[dict[str, Any]]:
    """Deterministic records for segment ``seq``.

    Record ``id`` values are globally unique and stable across re-appends of the
    same logical segment, which makes input/DB reconciliation exact.
    """
    base = (seq - 1) * rows_per_segment
    for index in range(rows_per_segment):
        record_id = base + index + 1
        suffix = f"#{record_id:010d}"
        pad = max(0, body_chars - len(suffix))
        body = ("r" * pad) + suffix
        hour = (seq * 3 + index) % 24
        minute = (index * 17) % 60
        second = (index * 41) % 60
        yield {
            "id": record_id,
            "seg_seq": seq,
            "line_idx": index,
            "ts": f"2026-12-08T{hour:02d}:{minute:02d}:{second:02d}Z",
            "kind": BODY_KINDS[index % len(BODY_KINDS)],
            "body": body,
        }


def encode_payload(records: Iterator[dict[str, Any]] | list[dict[str, Any]]) -> tuple[bytes, int]:
    """Encode records as JSON Lines, returning ``(payload, row_count)``."""
    buffer = bytearray()
    row_count = 0
    for record in records:
        buffer.extend(
            json.dumps(record, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
        )
        buffer.extend(b"\n")
        row_count += 1
    return bytes(buffer), row_count


def build_frame(
    seq: int,
    records: Iterator[dict[str, Any]] | list[dict[str, Any]],
    seg_id: int | None = None,
    flags: int = FLAG_NONE,
) -> bytes:
    """Build a complete frame byte string for ``seq``."""
    payload, row_count = encode_payload(records)
    return build_frame_from_payload(
        seq, payload, row_count, seg_id=seg_id, flags=flags
    )


def build_frame_from_payload(
    seq: int,
    payload: bytes,
    row_count: int,
    seg_id: int | None = None,
    flags: int = FLAG_NONE,
) -> bytes:
    crc = zlib.crc32(payload) & 0xFFFFFFFF
    header = HEADER_STRUCT.pack(
        MAGIC,
        seq,
        seq if seg_id is None else seg_id,
        len(payload),
        row_count,
        crc,
        flags,
    )
    return header + payload


def _read_exact(stream: Any, size: int) -> bytes:
    """Read up to ``size`` bytes, looping past short reads.

    Returns fewer than ``size`` bytes (possibly ``b""``) at EOF.
    """
    chunks: list[bytes] = []
    remaining = size
    while remaining > 0:
        chunk = stream.read(remaining)
        if not chunk:
            break
        chunks.append(chunk)
        remaining -= len(chunk)
    return b"".join(chunks)


def read_next_frame(stream: Any, *, verify_crc: bool = True) -> Frame | None:
    """Read the next complete frame at the current stream position.

    Returns ``None`` at a clean boundary EOF.  Raises :class:`PartialTail` when
    the file ends inside a frame (the position is reset to the frame start),
    :class:`FrameFormatError` on a bad magic and :class:`FrameChecksumError`
    when a complete frame has a bad CRC.
    """
    start = stream.tell()
    header_bytes = _read_exact(stream, HEADER_SIZE)
    if len(header_bytes) == 0:
        return None
    if len(header_bytes) < HEADER_SIZE:
        stream.seek(start)
        raise PartialTail(kind="header", start=start, available=len(header_bytes))

    magic, seq, seg_id, payload_len, row_count, crc_value, flags = HEADER_STRUCT.unpack(
        header_bytes
    )
    if magic != MAGIC:
        raise FrameFormatError(
            f"bad magic {magic!r} at offset {start}: expected {MAGIC!r}"
        )

    payload = _read_exact(stream, payload_len) if payload_len else b""
    if len(payload) < payload_len:
        stream.seek(start)
        raise PartialTail(
            kind="payload",
            start=start,
            available=HEADER_SIZE + len(payload),
            declared=HEADER_SIZE + payload_len,
            seq=seq,
        )

    if verify_crc and (zlib.crc32(payload) & 0xFFFFFFFF) != crc_value:
        raise FrameChecksumError(
            f"segment {seq} at offset {start}: crc mismatch "
            f"(header={crc_value:08x}, computed={zlib.crc32(payload) & 0xFFFFFFFF:08x})"
        )

    return Frame(
        seq=seq,
        seg_id=seg_id,
        start=start,
        payload_len=payload_len,
        row_count=row_count,
        crc32=crc_value,
        flags=flags,
        payload=payload,
    )


def inspect_source(path: str | os.PathLike[str]) -> SourceInspection:
    """Scan a source file without retaining payloads.

    Records every complete frame with CRC status and describes any trailing
    partial/corrupt tail.
    """
    source_path = os.fspath(path)
    with open(source_path, "rb") as stream:
        size = os.fstat(stream.fileno()).st_size
        frames: list[FrameInfo] = []
        tail: TailInfo | None = None
        while True:
            position = stream.tell()
            header_bytes = _read_exact(stream, HEADER_SIZE)
            if len(header_bytes) == 0:
                break
            if len(header_bytes) < HEADER_SIZE:
                tail = TailInfo("header", position, len(header_bytes))
                break
            magic, seq, seg_id, payload_len, row_count, crc_value, _flags = (
                HEADER_STRUCT.unpack(header_bytes)
            )
            if magic != MAGIC:
                tail = TailInfo("bad-magic", position, len(header_bytes))
                break
            payload = _read_exact(stream, payload_len) if payload_len else b""
            if len(payload) < payload_len:
                tail = TailInfo(
                    "payload",
                    position,
                    HEADER_SIZE + len(payload),
                    declared=HEADER_SIZE + payload_len,
                    seq=seq,
                )
                break
            crc_ok = (zlib.crc32(payload) & 0xFFFFFFFF) == crc_value
            frames.append(
                FrameInfo(
                    seq=seq,
                    seg_id=seg_id,
                    start=position,
                    end=position + HEADER_SIZE + payload_len,
                    payload_len=payload_len,
                    row_count=row_count,
                    crc32=crc_value,
                    crc_ok=crc_ok,
                )
            )
        return SourceInspection(path=source_path, size=size, frames=frames, tail=tail)


@dataclass
class ParsedFrame:
    frame: Frame
    records: list[dict[str, Any]]


@dataclass
class ParsedSource:
    path: str
    frames: list[ParsedFrame]
    tail: TailInfo | None

    def expected_rows(self) -> int:
        return sum(len(parsed.records) for parsed in self.frames)

    def expected_ids_by_seq(self) -> dict[int, list[int]]:
        return {
            parsed.frame.seq: [record["id"] for record in parsed.records]
            for parsed in self.frames
        }


def parse_source(path: str | os.PathLike[str]) -> ParsedSource:
    """Parse every complete, CRC-valid frame and its JSON records.

    Used by reconciliation (drill inputs are small).  A checksum failure on a
    complete frame is a hard error; a truncated tail is reported, not raised.
    """
    inspection = inspect_source(path)
    parsed_frames: list[ParsedFrame] = []
    with open(os.fspath(path), "rb") as stream:
        for info in inspection.frames:
            stream.seek(info.start)
            frame = read_next_frame(stream)
            if frame is None:  # pragma: no cover - inspection just proved presence
                raise FrameError(f"frame {info.seq} disappeared while parsing {path}")
            records = list(frame.records())
            if len(records) != frame.row_count:
                raise FrameFormatError(
                    f"segment {frame.seq}: header row_count={frame.row_count} "
                    f"but {len(records)} JSON records parsed"
                )
            parsed_frames.append(ParsedFrame(frame=frame, records=records))
    return ParsedSource(path=os.fspath(path), frames=parsed_frames, tail=inspection.tail)
