"""CPIO inventory service: exact stream boundaries and read-delivery evidence.

This module implements the "inventory service" for a pair of CPIO artifacts
held by an investigation team: the uncompressed original and a gzip-compressed
copy of the exact same CPIO byte stream.

For every member the service reports the half-open byte intervals of the four
physical parts of a newc (``070701``/``070702``) CPIO member in the archive
stream:

- the 110-byte member header (``header``),
- the file name field including its terminating NUL (``name``, length is the
  ``c_namesize`` header value),
- the alignment padding after the name and after the body
  (``name_padding`` / ``data_padding``, zero to three bytes each),
- the member body (``data``, empty for zero-size members).

A :class:`CountingStream` wraps the stream handed to the stock
:class:`dissect.util.cpio.CpioFile` / :func:`dissect.util.cpio.open` entry
points and records every ``read``/``seek``.  Reads that touch a body interval
while the catalog is being listed are separated from the bytes the reviewer
actually receives through ``extractfile()``: parser probe reads (such as
``tarfile.TarFile.next()`` advancing to ``next_header - 1`` and reading one
byte as an EOF check) prove that I/O happened, but those bytes are never
delivered to the reviewer.

For the compressed copy the parser coordinates are decompressed CPIO offsets.
They equal the original offsets only after the gzip payload is verified to be
byte-identical to the original.  Physical offsets inside the ``.gz`` file are
DEFLATE stream positions and cannot be mapped segment-by-segment back to the
original without a gzip index; the manifest marks that mapping as
unverifiable instead of inventing offsets.
"""

from __future__ import annotations

import dataclasses
import gzip
import hashlib
import json
import os
import stat
import struct
from collections.abc import Sequence
from pathlib import Path
from typing import Any, BinaryIO

from dissect.util import cpio

SCHEMA_VERSION = "cpio-inventory-manifest/v1"

NEWC_MAGIC = b"070701"
NEWC_CRC_MAGIC = b"070702"
NEWC_HEADER_SIZE = 110
NEWC_ALIGNMENT = 4
SECTOR_SIZE = 512
TRAILER_NAME = "TRAILER!!!"

KIND_HEADER = "header"
KIND_NAME = "name"
KIND_NAME_PADDING = "name_padding"
KIND_DATA = "data"
KIND_DATA_PADDING = "data_padding"
KIND_ARCHIVE_TAIL = "archive_tail"

ROLE_EMPTY_MEMBER = "empty_member"
ROLE_ODD_LENGTH_NAME = "odd_length_name"
ROLE_NORMAL_BODY = "normal_body"

DEFAULT_REVIEW_NAME = "case-evidence.txt"
DEFAULT_CHUNK_SIZE = 4096

_NEWC_HEADER_STRUCT = struct.Struct("<6s8s8s8s8s8s8s8s8s8s8s8s8s8s")


class CpioInventoryError(RuntimeError):
    """Raised when a CPIO stream cannot be inventoried."""


@dataclasses.dataclass(frozen=True)
class ByteRange:
    """A half-open ``[start, end)`` byte interval in a stream."""

    start: int
    end: int

    @property
    def length(self) -> int:
        """Number of bytes in the interval."""
        return max(0, self.end - self.start)

    def overlaps(self, start: int, end: int) -> bool:
        """Return whether this interval overlaps ``[start, end)``."""
        return start < self.end and self.start < end

    def contains(self, offset: int) -> bool:
        """Return whether ``offset`` lies inside this interval."""
        return self.start <= offset < self.end

    def to_dict(self) -> dict[str, int]:
        """Serialize the range as a plain dictionary."""
        return {"start": self.start, "end": self.end, "length": self.length}


@dataclasses.dataclass
class IORecord:
    """One observed ``read`` or ``seek`` on a :class:`CountingStream`."""

    seq: int
    phase: str
    op: str
    requested: int | None
    returned: int | None
    position_before: int | None
    position_after: int | None
    whence: int | None = None
    preview_hex: str | None = None

    def to_dict(self) -> dict[str, Any]:
        """Serialize the record as a plain dictionary."""
        return dataclasses.asdict(self)


class CountingStream:
    """File-like wrapper that counts and records every read and seek.

    The wrapper delegates all operations to ``fh`` and is safe to pass as the
    ``fileobj`` of :class:`tarfile.TarFile` / :class:`dissect.util.cpio.CpioFile`.
    Each record is tagged with the current :attr:`phase` (for example
    ``"catalog"`` or ``"review"``), so catalog-time pre-reads can be separated
    from reviewer-driven reads after the fact.
    """

    def __init__(self, fh: BinaryIO, *, label: str = "counting-stream", preview_bytes: int = 16) -> None:
        self._fh = fh
        self.label = label
        self.preview_bytes = preview_bytes
        self.phase = "open"
        self.events: list[IORecord] = []
        self._seq = 0
        self._total_read_bytes = 0

    def set_phase(self, phase: str) -> None:
        """Tag all subsequently recorded I/O with ``phase``."""
        self.phase = phase

    def _next_seq(self) -> int:
        self._seq += 1
        return self._seq

    def _tell(self) -> int | None:
        try:
            return int(self._fh.tell())
        except (OSError, ValueError, AttributeError):
            return None

    def read(self, size: int = -1) -> bytes:
        """Read up to ``size`` bytes from the wrapped stream and record the call."""
        if size is None:
            size = -1
        seq = self._next_seq()
        before = self._tell()
        data = self._fh.read(size) if size >= 0 else self._fh.read()
        after = self._tell()
        data_len = len(data) if data is not None else 0
        self._total_read_bytes += data_len
        preview = data[: self.preview_bytes].hex() if data else None
        self.events.append(
            IORecord(
                seq=seq,
                phase=self.phase,
                op="read",
                requested=size,
                returned=data_len,
                position_before=before,
                position_after=after,
                preview_hex=preview,
            )
        )
        return data if data is not None else b""

    def readinto(self, buffer: bytearray) -> int:
        """Read bytes into ``buffer`` and record the underlying read."""
        data = self.read(len(buffer))
        buffer[: len(data)] = data
        return len(data)

    def seek(self, offset: int, whence: int = os.SEEK_SET) -> int:
        """Seek the wrapped stream and record the seek."""
        seq = self._next_seq()
        result = self._fh.seek(offset, whence)
        after = self._tell()
        self.events.append(
            IORecord(
                seq=seq,
                phase=self.phase,
                op="seek",
                requested=offset,
                returned=int(result) if result is not None else None,
                position_before=None,
                position_after=after,
                whence=whence,
            )
        )
        return result

    def tell(self) -> int:
        """Return the wrapped stream position."""
        return self._fh.tell()

    def readable(self) -> bool:
        """Return whether the wrapped stream is readable."""
        return self._fh.readable()

    def seekable(self) -> bool:
        """Return whether the wrapped stream is seekable."""
        return self._fh.seekable()

    def writable(self) -> bool:
        """Return whether the wrapped stream is writable (always False here)."""
        return False

    def close(self) -> None:
        """Close the wrapped stream."""
        self._fh.close()

    @property
    def total_read_bytes(self) -> int:
        """Total number of bytes returned by recorded reads."""
        return self._total_read_bytes

    def summary(self) -> dict[str, Any]:
        """Return a JSON-serializable summary grouped by phase with all events."""
        phases: dict[str, dict[str, Any]] = {}
        for event in self.events:
            phase_summary = phases.setdefault(
                event.phase,
                {"read_calls": 0, "read_bytes": 0, "seek_calls": 0, "events": []},
            )
            if event.op == "read":
                phase_summary["read_calls"] += 1
                phase_summary["read_bytes"] += event.returned or 0
            elif event.op == "seek":
                phase_summary["seek_calls"] += 1
            phase_summary["events"].append(event.to_dict())

        return {
            "label": self.label,
            "total_read_bytes": self._total_read_bytes,
            "event_count": len(self.events),
            "phases": phases,
        }

    def __getattr__(self, name: str) -> Any:
        return getattr(self._fh, name)


@dataclasses.dataclass(frozen=True)
class FixtureMember:
    """One fixture member: name, deterministic body and forensic role."""

    name: str
    payload: bytes
    role: str
    mode: int = stat.S_IFREG | 0o644


@dataclasses.dataclass(frozen=True)
class FixtureBundle:
    """Paths and metadata for a generated fixture pair."""

    directory: Path
    raw_path: Path
    gz_path: Path
    archive_bytes: bytes
    members: list[FixtureMember]
    raw_sha256: str
    gz_sha256: str


@dataclasses.dataclass
class MemberLayout:
    """Exact segment intervals of one CPIO member in the stream."""

    index: int
    name: str
    name_bytes: bytes
    namesize: int
    mode: int
    size: int
    ino: int
    magic: int
    is_trailer: bool
    header: ByteRange
    name_field: ByteRange
    name_terminator_offset: int
    name_padding: ByteRange
    data: ByteRange
    data_padding: ByteRange
    next_header: int

    def segment_items(self) -> list[tuple[str, ByteRange]]:
        """Return the ordered ``(kind, range)`` pairs covering the member."""
        return [
            (KIND_HEADER, self.header),
            (KIND_NAME, self.name_field),
            (KIND_NAME_PADDING, self.name_padding),
            (KIND_DATA, self.data),
            (KIND_DATA_PADDING, self.data_padding),
        ]

    def to_dict(self, role: str | None = None) -> dict[str, Any]:
        """Serialize the layout to a JSON-friendly dictionary."""
        return {
            "index": self.index,
            "name": self.name,
            "role": role,
            "is_trailer": self.is_trailer,
            "mode": self.mode,
            "mode_octal": f"{self.mode:06o}",
            "ino": self.ino,
            "magic": f"{self.magic:07o}",
            "namesize": self.namesize,
            "name_length": len(self.name_bytes),
            "body_size": self.size,
            "header": self.header.to_dict(),
            "name_field": self.name_field.to_dict(),
            "name_nul_offset": self.name_terminator_offset,
            "name_padding": self.name_padding.to_dict(),
            "data": self.data.to_dict(),
            "data_padding": self.data_padding.to_dict(),
            "next_header": self.next_header,
            "segments": [
                {"kind": kind, "range": segment_range.to_dict()} for kind, segment_range in self.segment_items()
            ],
        }


@dataclasses.dataclass
class InvestigationReport:
    """Result of :func:`run_investigation`."""

    manifest: dict[str, Any]
    review_body: bytes
    failures: list[str]

    @property
    def ok(self) -> bool:
        """Return True when every verification check passed."""
        return not self.failures


def align4(offset: int) -> int:
    """Round ``offset`` up to the next four-byte boundary (newc alignment)."""
    return (offset + NEWC_ALIGNMENT - 1) & ~(NEWC_ALIGNMENT - 1)


def fixture_members(*, body_size: int = 12344) -> list[FixtureMember]:
    """Build the required fixture cast.

    The cast covers the three mandated cases:

    - ``empty``: a zero-size member (empty body and empty body padding),
    - ``odd-name-01``: an 11-byte (odd) file name whose ``namesize`` field is
      12 bytes, producing two bytes of name alignment padding,
    - ``case-evidence.txt``: a normal deterministic body of ``body_size``
      bytes, deliberately a multiple of four so the stock catalog probe reads
      the final body byte while advancing to the trailer.
    """
    body = bytes((index * 7 + 3) & 0xFF for index in range(body_size))
    return [
        FixtureMember(name="empty", payload=b"", role=ROLE_EMPTY_MEMBER),
        FixtureMember(name="odd-name-01", payload=b"odd-name member body\n", role=ROLE_ODD_LENGTH_NAME),
        FixtureMember(name=DEFAULT_REVIEW_NAME, payload=body, role=ROLE_NORMAL_BODY),
    ]


def encode_newc_header(
    *,
    name: str,
    size: int,
    mode: int,
    ino: int,
    magic: bytes = NEWC_MAGIC,
) -> bytes:
    """Encode one 110-byte newc header for ``name`` and ``size``."""
    name_bytes = name.encode("utf-8")
    namesize = len(name_bytes) + 1
    values: list[bytes] = [
        magic,
        f"{ino:08X}".encode("ascii"),
        f"{mode:08X}".encode("ascii"),
        b"00000000",  # uid
        b"00000000",  # gid
        b"00000001",  # nlink
        b"00000000",  # mtime
        f"{size:08X}".encode("ascii"),
        b"00000000",  # devmajor
        b"00000000",  # devminor
        b"00000000",  # rdevmajor
        b"00000000",  # rdevminor
        f"{namesize:08X}".encode("ascii"),
        b"00000000",  # checksum
    ]
    return _NEWC_HEADER_STRUCT.pack(*values)


def build_newc_archive(members: Sequence[FixtureMember], *, pad_sector: bool = True) -> bytes:
    """Serialize ``members`` plus a ``TRAILER!!!`` entry as a newc CPIO stream."""
    stream = bytearray()

    for index, member in enumerate(members):
        stream += encode_newc_header(
            name=member.name,
            size=len(member.payload),
            mode=member.mode,
            ino=0x1000 + index,
        )
        stream += member.name.encode("utf-8") + b"\x00"
        while len(stream) % NEWC_ALIGNMENT:
            stream += b"\x00"

        stream += member.payload
        while len(stream) % NEWC_ALIGNMENT:
            stream += b"\x00"

    stream += encode_newc_header(name=TRAILER_NAME, size=0, mode=0, ino=0)
    stream += TRAILER_NAME.encode("ascii") + b"\x00"
    while len(stream) % NEWC_ALIGNMENT:
        stream += b"\x00"

    if pad_sector:
        while len(stream) % SECTOR_SIZE:
            stream += b"\x00"

    return bytes(stream)


def build_fixture(directory: str | Path, members: Sequence[FixtureMember] | None = None) -> FixtureBundle:
    """Create ``inventory.cpio`` and deterministic ``inventory.cpio.gz`` in ``directory``."""
    fixture_members_list = list(members) if members is not None else fixture_members()
    directory_path = Path(directory)
    directory_path.mkdir(parents=True, exist_ok=True)

    raw_path = directory_path / "inventory.cpio"
    gz_path = directory_path / "inventory.cpio.gz"

    archive_bytes = build_newc_archive(fixture_members_list)
    raw_path.write_bytes(archive_bytes)

    with gz_path.open("wb") as compressed_file, gzip.GzipFile(
        filename="",
        mode="wb",
        compresslevel=9,
        fileobj=compressed_file,
        mtime=0,
    ) as gzip_file:
        gzip_file.write(archive_bytes)

    gz_bytes = gz_path.read_bytes()
    return FixtureBundle(
        directory=directory_path,
        raw_path=raw_path,
        gz_path=gz_path,
        archive_bytes=archive_bytes,
        members=fixture_members_list,
        raw_sha256=hashlib.sha256(archive_bytes).hexdigest(),
        gz_sha256=hashlib.sha256(gz_bytes).hexdigest(),
    )


def parse_newc_layout(fh: BinaryIO) -> list[MemberLayout]:
    """Walk a newc CPIO stream and compute every member's segment intervals.

    Only headers and name fields are read; body and padding ranges are derived
    from the header values and the four-byte alignment rules, then the stream
    is seeked to the next header.  The returned list includes the terminal
    ``TRAILER!!!`` entry.
    """
    layouts: list[MemberLayout] = []
    index = 0

    while True:
        header_start = fh.tell()
        header_buf = fh.read(NEWC_HEADER_SIZE)
        if not header_buf:
            break
        if len(header_buf) != NEWC_HEADER_SIZE:
            raise CpioInventoryError(
                f"truncated CPIO header at stream offset {header_start}: "
                f"wanted {NEWC_HEADER_SIZE}, got {len(header_buf)}"
            )

        unpacked = _NEWC_HEADER_STRUCT.unpack(header_buf)
        magic_bytes = unpacked[0]
        if magic_bytes not in (NEWC_MAGIC, NEWC_CRC_MAGIC):
            raise CpioInventoryError(
                f"invalid newc magic {magic_bytes!r} at stream offset {header_start}"
            )

        magic = int(magic_bytes, 8)
        (
            ino,
            mode,
            _uid,
            _gid,
            _nlink,
            _mtime,
            size,
            _devmajor,
            _devminor,
            _rdevmajor,
            _rdevminor,
            namesize,
            _checksum,
        ) = (int(field, 16) for field in unpacked[1:])

        name_start = header_start + NEWC_HEADER_SIZE
        name_field = fh.read(namesize)
        if len(name_field) != namesize:
            raise CpioInventoryError(
                f"truncated name field at stream offset {name_start}: "
                f"wanted {namesize}, got {len(name_field)}"
            )

        name_bytes = name_field[:-1]
        name = name_bytes.decode("utf-8", errors="surrogateescape")
        name_field_range = ByteRange(name_start, name_start + namesize)
        name_end = name_field_range.end
        data_start = align4(name_end)
        name_padding_range = ByteRange(name_end, data_start)

        data_range = ByteRange(data_start, data_start + size)
        next_header = align4(data_range.end)
        data_padding_range = ByteRange(data_range.end, next_header)

        layout = MemberLayout(
            index=index,
            name=name,
            name_bytes=name_bytes,
            namesize=namesize,
            mode=mode,
            size=size,
            ino=ino,
            magic=magic,
            is_trailer=(name == TRAILER_NAME),
            header=ByteRange(header_start, header_start + NEWC_HEADER_SIZE),
            name_field=name_field_range,
            name_terminator_offset=name_field_range.end - 1,
            name_padding=name_padding_range,
            data=data_range,
            data_padding=data_padding_range,
            next_header=next_header,
        )
        layouts.append(layout)
        index += 1

        if layout.is_trailer:
            break

        if hasattr(fh, "seekable") and fh.seekable():
            fh.seek(next_header)
        else:
            remaining = next_header - fh.tell()
            while remaining > 0:
                chunk = fh.read(min(remaining, 65536))
                if not chunk:
                    raise CpioInventoryError(f"unexpected EOF while skipping to offset {next_header}")
                remaining -= len(chunk)

    return layouts


def _type_name(type_value: Any) -> str:
    """Normalize a TarInfo type marker (bytes or str) to a string."""
    if isinstance(type_value, bytes):
        return type_value.decode("ascii", errors="replace")
    return str(type_value)


def catalog_entries(archive: cpio.tarfile.TarFile) -> list[dict[str, Any]]:
    """Extract a JSON-friendly catalog from a loaded ``cpio`` TarFile."""
    entries: list[dict[str, Any]] = []
    for info in archive.getmembers():
        if info.name == TRAILER_NAME:
            continue
        entries.append(
            {
                "name": info.name,
                "size": info.size,
                "mode": stat.S_IMODE(info.mode),
                "type": _type_name(info.type),
                "header_offset": info.offset,
                "data_offset": info.offset_data,
            }
        )
    return entries


def catalog_via_open(path: str | Path) -> list[dict[str, Any]]:
    """List a CPIO archive through the path-based :func:`dissect.util.cpio.open` entry."""
    archive = cpio.open(Path(path))
    try:
        return catalog_entries(archive)
    finally:
        archive.close()


def verify_layout_segments(
    fh: BinaryIO,
    layouts: Sequence[MemberLayout],
    payloads: dict[str, bytes] | None = None,
) -> list[dict[str, Any]]:
    """Re-read every segment interval and verify its bytes.

    The stream ``fh`` is expected to be a counting stream (or any seekable
    binary file).  Returns one check record per segment plus structural
    tiling checks.  Failing checks carry ``ok=False``.
    """
    payloads = payloads or {}
    checks: list[dict[str, Any]] = []

    def record(
        *,
        member: str,
        kind: str,
        segment_range: ByteRange,
        ok: bool,
        detail: str,
        sha256: str | None = None,
    ) -> None:
        checks.append(
            {
                "member": member,
                "segment": kind,
                "range": segment_range.to_dict(),
                "ok": ok,
                "detail": detail,
                "sha256": sha256,
            }
        )

    for layout in layouts:
        member_label = layout.name

        fh.seek(layout.header.start)
        header_bytes = fh.read(layout.header.length)
        header_ok = len(header_bytes) == NEWC_HEADER_SIZE
        header_detail = f"read {len(header_bytes)} header bytes"
        if header_ok:
            unpacked = _NEWC_HEADER_STRUCT.unpack(header_bytes)
            header_ok = unpacked[0] in (NEWC_MAGIC, NEWC_CRC_MAGIC)
            if header_ok:
                header_namesize = int(unpacked[12], 16)
                header_size = int(unpacked[7], 16)
                header_ok = header_namesize == layout.namesize and header_size == layout.size
                header_detail = (
                    f"magic={unpacked[0].decode('ascii', 'replace')} "
                    f"namesize={header_namesize} size={header_size} matches layout"
                )
            else:
                header_detail = f"unexpected magic {unpacked[0]!r}"
        record(member=member_label, kind=KIND_HEADER, segment_range=layout.header, ok=header_ok, detail=header_detail)

        fh.seek(layout.name_field.start)
        name_bytes = fh.read(layout.name_field.length)
        expected_name_field = layout.name_bytes + b"\x00"
        name_ok = name_bytes == expected_name_field
        record(
            member=member_label,
            kind=KIND_NAME,
            segment_range=layout.name_field,
            ok=name_ok,
            detail="name bytes plus NUL terminator match" if name_ok else "name field bytes mismatch",
            sha256=hashlib.sha256(name_bytes).hexdigest(),
        )

        for kind, padding_range in (
            (KIND_NAME_PADDING, layout.name_padding),
            (KIND_DATA_PADDING, layout.data_padding),
        ):
            fh.seek(padding_range.start)
            padding_bytes = fh.read(padding_range.length) if padding_range.length else b""
            padding_ok = padding_bytes == b"\x00" * padding_range.length
            record(
                member=member_label,
                kind=kind,
                segment_range=padding_range,
                ok=padding_ok,
                detail=f"{padding_range.length} alignment padding byte(s) are zero",
            )

        fh.seek(layout.data.start)
        body_bytes = fh.read(layout.data.length) if layout.data.length else b""
        body_sha = hashlib.sha256(body_bytes).hexdigest()
        if layout.name in payloads:
            expected_body = payloads[layout.name]
            body_ok = body_bytes == expected_body
            body_detail = (
                f"body re-read ({len(body_bytes)} bytes) equals fixture payload; sha256={body_sha[:16]}..."
            )
        else:
            body_ok = len(body_bytes) == layout.size
            body_detail = f"body re-read {len(body_bytes)}/{layout.size} bytes; sha256={body_sha}"
        record(
            member=member_label,
            kind=KIND_DATA,
            segment_range=layout.data,
            ok=body_ok,
            detail=body_detail,
            sha256=body_sha,
        )

    for previous, current in zip(layouts, layouts[1:], strict=False):
        tiling_ok = previous.next_header == current.header.start
        checks.append(
            {
                "member": f"{previous.name} -> {current.name}",
                "segment": "layout_tiling",
                "range": ByteRange(previous.next_header, current.header.start).to_dict(),
                "ok": tiling_ok,
                "detail": f"next header {previous.next_header} == header start {current.header.start}",
                "sha256": None,
            }
        )

    return checks


def classify_body_reads(
    counter: CountingStream,
    layouts: Sequence[MemberLayout],
    *,
    phase: str,
    handed_to_reviewer: bool,
    reason: str,
) -> list[dict[str, Any]]:
    """Return counter read events in ``phase`` whose returned bytes touch a body interval.

    Each result records the exact overlapping range and whether those bytes
    were delivered to the reviewer through a member file object.
    """
    body_layouts = [
        (layout.name, layout.data)
        for layout in layouts
        if not layout.is_trailer and layout.data.length > 0
    ]
    findings: list[dict[str, Any]] = []

    for event in counter.events:
        if event.op != "read" or event.phase != phase:
            continue
        if event.position_before is None or not event.returned:
            continue
        touched = ByteRange(event.position_before, event.position_before + event.returned)
        for member_name, body_range in body_layouts:
            if not touched.overlaps(body_range.start, body_range.end):
                continue
            overlap_start = max(touched.start, body_range.start)
            overlap_end = min(touched.end, body_range.end)
            findings.append(
                {
                    "seq": event.seq,
                    "phase": event.phase,
                    "member": member_name,
                    "segment": KIND_DATA,
                    "read_range": touched.to_dict(),
                    "overlap_range": ByteRange(overlap_start, overlap_end).to_dict(),
                    "length": overlap_end - overlap_start,
                    "preview_hex": event.preview_hex,
                    "handed_to_reviewer": handed_to_reviewer,
                    "reason": reason,
                }
            )

    return findings


def _read_reviewer_selection(
    archive: cpio.tarfile.TarFile,
    member_name: str,
    chunk_size: int,
    copy_label: str,
) -> dict[str, Any]:
    """Open ``member_name`` from ``archive`` and record every delivered chunk."""
    info = archive.getmember(member_name)
    if not info.isfile():
        raise CpioInventoryError(f"review target {member_name!r} is not a regular file")

    body_start = int(info.offset_data)
    body_size = int(info.size)
    member_file = archive.extractfile(info)
    deliveries: list[dict[str, Any]] = []
    chunks: list[bytes] = []
    delivered_total = 0
    index = 0

    try:
        while True:
            chunk = member_file.read(chunk_size)
            if not chunk:
                break
            body_start_relative = delivered_total
            delivered_total += len(chunk)
            deliveries.append(
                {
                    "index": index,
                    "requested_chunk_size": chunk_size,
                    "delivered": len(chunk),
                    "body_range": [body_start_relative, delivered_total],
                    "archive_range": [body_start + body_start_relative, body_start + delivered_total],
                    "sha256": hashlib.sha256(chunk).hexdigest(),
                }
            )
            chunks.append(chunk)
            index += 1
    finally:
        member_file.close()

    body = b"".join(chunks)
    return {
        "copy": copy_label,
        "entry_point": "cpio.CpioFile(fileobj=CountingStream(...)) -> extractfile()",
        "member": member_name,
        "body_start": body_start,
        "body_size_header": body_size,
        "chunk_size": chunk_size,
        "deliveries": deliveries,
        "delivered_bytes": len(body),
        "sha256": hashlib.sha256(body).hexdigest(),
        "body": body,
    }


def _catalog_from_counted_fileobj(fileobj: BinaryIO) -> tuple[list[dict[str, Any]], cpio.tarfile.TarFile]:
    archive = cpio.CpioFile(fileobj=fileobj)  # type: ignore[arg-type]
    return catalog_entries(archive), archive


def _build_offset_mapping(
    *,
    raw_path: Path,
    gz_path: Path | None,
    raw_bytes: bytes,
    layouts: Sequence[MemberLayout],
    gz_identity: bool,
) -> dict[str, Any]:
    """Build the honest offset-mapping manifest for original and compressed copies."""
    original_segments: list[dict[str, Any]] = []
    compressed_segments: list[dict[str, Any]] = []

    for layout in layouts:
        role_member = layout.name
        for kind, segment_range in layout.segment_items():
            original_segments.append(
                {
                    "member": role_member,
                    "segment": kind,
                    "stream_range": segment_range.to_dict(),
                    "original_range": segment_range.to_dict(),
                    "status": "confirmed_identity",
                }
            )
            compressed_segments.append(
                {
                    "member": role_member,
                    "segment": kind,
                    "logical_range": segment_range.to_dict(),
                    "original_range": segment_range.to_dict() if gz_identity else None,
                    "logical_status": (
                        "confirmed_equal_after_decompression_identity"
                        if gz_identity
                        else "unconfirmed_content_mismatch"
                    ),
                    "compressed_physical_range": None,
                    "physical_to_original_status": "unverifiable_segment_reverse_mapping",
                }
            )

    mapping: dict[str, Any] = {
        "original": {
            "file": raw_path.name,
            "coordinate": "physical byte offset in the uncompressed CPIO file; identical to the CPIO stream offset",
            "status": "identity_confirmed",
            "segments": original_segments,
        },
        "compressed": None,
    }

    if gz_path is None:
        return mapping

    gz_bytes = gz_path.read_bytes()
    decompressed = gzip.decompress(gz_bytes)
    decompressed_sha = hashlib.sha256(decompressed).hexdigest()
    raw_sha = hashlib.sha256(raw_bytes).hexdigest()
    identity_confirmed = decompressed == raw_bytes and decompressed_sha == raw_sha

    review_layout = next(
        (layout for layout in layouts if layout.name == DEFAULT_REVIEW_NAME and not layout.is_trailer),
        None,
    )
    probe_offset = review_layout.data.start if review_layout is not None else 0
    probe_length = 16
    with gz_path.open("rb") as probe_file:
        probe_file.seek(probe_offset)
        compressed_probe_bytes = probe_file.read(probe_length)
    original_probe_bytes = raw_bytes[probe_offset : probe_offset + probe_length]

    mapping["compressed"] = {
        "file": gz_path.name,
        "compression": "gzip (DEFLATE stream)",
        "coordinates": {
            "logical": "offset in the decompressed CPIO stream, as reported by GzipFile.tell()/CountingStream",
            "physical": "byte offset inside the .gz container file",
        },
        "decompression": {
            "sha256_decompressed": decompressed_sha,
            "sha256_original": raw_sha,
            "identity_confirmed": identity_confirmed,
        },
        "logical_offsets_as_original_positions": (
            "confirmed_equal" if identity_confirmed else "not_usable_content_mismatch"
        ),
        "physical_segment_reverse_mapping": "not_available",
        "reason": (
            "gzip is a sequential DEFLATE stream with no per-segment index. A physical offset in the .gz "
            "depends on the compressed bytes preceding it and cannot be converted to an original CPIO offset "
            "segment-by-segment without decompressing the whole stream. Only the decompressed (logical) offsets "
            "are confirmed to equal the original offsets here, and only because full decompression was verified "
            "byte-identical to the original. Physical compressed offsets are therefore recorded as unverifiable."
        ),
        "segments": compressed_segments,
        "physical_probe": {
            "offset": probe_offset,
            "length": probe_length,
            "compressed_bytes_hex": compressed_probe_bytes.hex(),
            "original_bytes_hex": original_probe_bytes.hex(),
            "matches_original_segment": compressed_probe_bytes == original_probe_bytes,
            "conclusion": (
                "Seeking the .gz to the logical body offset lands inside compressed DEFLATE payload (or gzip "
                "framing), not at the CPIO body; this directly shows physical compressed offsets are not "
                "original archive positions."
            ),
        },
    }
    return mapping


def run_investigation(
    *,
    raw_path: str | Path,
    members: Sequence[FixtureMember],
    gz_path: str | Path | None = None,
    review_name: str = DEFAULT_REVIEW_NAME,
    chunk_size: int = DEFAULT_CHUNK_SIZE,
    artifact_dir: str | Path | None = None,
) -> InvestigationReport:
    """Run the full inventory scenario and return the manifest plus reviewer bytes.

    The sequence matches the acceptance scenario:

    1. parse exact segment layouts from the uncompressed original with a
       counting stream and re-read/verify every segment;
    2. list the catalog through both public entries (``cpio.open`` path entry
       and ``cpio.CpioFile`` over a :class:`CountingStream`) for the original
       and, when given, the gzip copy;
    3. open the selected regular member and record the reviewer's actual
       delivered body chunks;
    4. classify catalog-phase body pre-reads and state whether those bytes
       were handed to the reviewer;
    5. build the compressed-offset mapping with explicit confidence levels.

    When ``artifact_dir`` is given the manifest JSON and the reviewer-delivered
    body bytes are written there.
    """
    raw_path_obj = Path(raw_path)
    gz_path_obj = Path(gz_path) if gz_path is not None else None
    payloads = {member.name: member.payload for member in members}
    role_by_name = {member.name: member.role for member in members}
    failures: list[str] = []

    raw_bytes = raw_path_obj.read_bytes()
    raw_sha = hashlib.sha256(raw_bytes).hexdigest()

    # --- Phase 1: independent layout walk + re-read verification -------------
    layout_counter = CountingStream(raw_path_obj.open("rb", buffering=0), label="original-layout-walk")
    layout_counter.set_phase("layout")
    layouts = parse_newc_layout(layout_counter)
    layout_counter.close()

    reread_counter = CountingStream(raw_path_obj.open("rb", buffering=0), label="original-segment-reread")
    reread_counter.set_phase("reread")
    segment_checks = verify_layout_segments(reread_counter, layouts, payloads)
    reread_counter.close()

    failed_checks = [check for check in segment_checks if not check["ok"]]
    for check in failed_checks:
        failures.append(f"segment verification failed: {check['member']}/{check['segment']}: {check['detail']}")

    file_size = len(raw_bytes)
    tail_layout = layouts[-1]
    tail_start = tail_layout.next_header
    tail_bytes = raw_bytes[tail_start:file_size]
    tail_ok = tail_bytes == b"\x00" * len(tail_bytes)
    if not tail_ok:
        failures.append("archive tail padding after TRAILER!!! is not all zero")

    # --- Phase 2a: path entry (cpio.open) catalogs ---------------------------
    open_catalog_raw = catalog_via_open(raw_path_obj)
    open_catalog_gz = catalog_via_open(gz_path_obj) if gz_path_obj is not None else None

    # --- Phase 2b + 3: counted CpioFile entry on the original ----------------
    raw_counter = CountingStream(raw_path_obj.open("rb", buffering=0), label="original-catalog-review")
    raw_counter.set_phase("catalog")
    raw_catalog, raw_archive = _catalog_from_counted_fileobj(raw_counter)
    raw_preread = classify_body_reads(
        raw_counter,
        layouts,
        phase="catalog",
        handed_to_reviewer=False,
        reason=(
            "Catalog listing advances TarFile to the next member with "
            "seek(next_header - 1) followed by read(1) as an EOF probe; the "
            "touched body byte is consumed by the parser and is never returned "
            "through extractfile() to the reviewer."
        ),
    )
    raw_counter.set_phase("review")
    raw_review = _read_reviewer_selection(raw_archive, review_name, chunk_size, "inventory.cpio")
    raw_archive.close()
    raw_counter.close()

    raw_review_body = raw_review["body"]
    expected_review_payload = payloads[review_name]
    raw_review_matches = raw_review_body == expected_review_payload
    if not raw_review_matches:
        failures.append(
            f"reviewed member {review_name!r} bytes do not match fixture payload "
            f"({len(raw_review_body)} vs {len(expected_review_payload)})"
        )
    if raw_review["delivered_bytes"] != raw_review["body_size_header"]:
        failures.append(
            f"review delivery length {raw_review['delivered_bytes']} != header size {raw_review['body_size_header']}"
        )

    # --- Phase 4: compressed copy counted pass + mapping ----------------------
    gz_block: dict[str, Any] | None = None
    gz_preread: list[dict[str, Any]] = []
    gz_identity = False
    gz_mapping: dict[str, Any] | None = None

    if gz_path_obj is not None:
        gz_bytes = gz_path_obj.read_bytes()
        gz_identity = gzip.decompress(gz_bytes) == raw_bytes

        physical_counter = CountingStream(gz_path_obj.open("rb", buffering=0), label="compressed-physical-file")
        physical_counter.set_phase("catalog")
        gzip_file = gzip.GzipFile(filename="", mode="rb", fileobj=physical_counter)
        logical_counter = CountingStream(gzip_file, label="compressed-decompressed-cpio")
        logical_counter.set_phase("catalog")

        gz_catalog, gz_archive = _catalog_from_counted_fileobj(logical_counter)
        gz_preread = classify_body_reads(
            logical_counter,
            layouts,
            phase="catalog",
            handed_to_reviewer=False,
            reason=(
                "Same catalog EOF-probe mechanism as the original, observed in the decompressed logical "
                "stream; GzipFile seek/discard additionally pulls compressed bytes at the physical layer."
            ),
        )

        logical_counter.set_phase("review")
        physical_counter.set_phase("review")
        gz_review = _read_reviewer_selection(gz_archive, review_name, chunk_size, gz_path_obj.name)
        gz_archive.close()
        logical_counter.close()
        physical_counter.close()

        gz_review_body = gz_review.pop("body")
        gz_review_matches = gz_review_body == expected_review_payload
        if not gz_review_matches:
            failures.append(f"compressed copy review of {review_name!r} did not yield identical body bytes")

        gz_review_record: dict[str, Any] = {key: value for key, value in gz_review.items() if key != "body"}
        gz_review_record["matches_fixture"] = gz_review_matches
        gz_review_record["delivered_sha256_matches_payload"] = (
            gz_review["sha256"] == hashlib.sha256(expected_review_payload).hexdigest()
        )

        gz_mapping = _build_offset_mapping(
            raw_path=raw_path_obj,
            gz_path=gz_path_obj,
            raw_bytes=raw_bytes,
            layouts=layouts,
            gz_identity=gz_identity,
        )

        gz_block = {
            "catalog_via_cpio_open": open_catalog_gz,
            "catalog_via_counted_cpio_file": gz_catalog,
            "counting": {
                "logical_decompressed_stream": logical_counter.summary(),
                "physical_gz_file": physical_counter.summary(),
            },
            "counter_labels": {
                "logical": logical_counter.label,
                "physical": physical_counter.label,
            },
            "reviewer_selection": gz_review_record,
            "preread_body_events": gz_preread,
            "decompression_identity_confirmed": gz_identity,
        }

    # --- Catalog consistency across all entries/copies ------------------------
    expected_catalog = [
        {"name": layout.name, "size": layout.size, "mode": stat.S_IMODE(layout.mode)}
        for layout in layouts
        if not layout.is_trailer
    ]

    def _catalog_key(catalog: list[dict[str, Any]]) -> list[dict[str, Any]]:
        return [{"name": entry["name"], "size": entry["size"], "mode": entry["mode"]} for entry in catalog]

    listings: dict[str, Any] = {
        "original": {
            "cpio.open": {
                "description": "cpio.open(path) path entry with format autodetection",
                "catalog": open_catalog_raw,
            },
            "cpio.CpioFile+CountingStream": {
                "description": (
                    "cpio.CpioFile(fileobj=CountingStream(open(inventory.cpio, 'rb', buffering=0)))"
                ),
                "catalog": raw_catalog,
                "counter_label": raw_counter.label,
            },
        },
    }
    if gz_block is not None and open_catalog_gz is not None:
        listings["compressed"] = {
            "cpio.open": {
                "description": "cpio.open(inventory.cpio.gz) path entry; tarfile/gzip autodetection",
                "catalog": open_catalog_gz,
            },
            "cpio.CpioFile+CountingStream": {
                "description": (
                    "cpio.CpioFile(fileobj=CountingStream(GzipFile(fileobj="
                    "CountingStream(open(.gz, 'rb', buffering=0)))))"
                ),
                "catalog": gz_block["catalog_via_counted_cpio_file"],
                "counter_label": gz_block["counter_labels"]["logical"],
            },
        }

    consistency_listings: dict[str, Any] = {}
    all_match = True
    for copy_name, entries in listings.items():
        for entry_name, payload in entries.items():
            actual_key = _catalog_key(payload["catalog"])
            match = actual_key == expected_catalog
            all_match &= match
            consistency_listings[f"{copy_name}/{entry_name}"] = {
                "names_match": [entry["name"] for entry in payload["catalog"]]
                == [item["name"] for item in expected_catalog],
                "metadata_match": match,
                "entry_count": len(payload["catalog"]),
            }
    if not all_match:
        failures.append("catalogs from the two entry points (and the compressed copy) disagree")

    raw_preread_bytes = sum(event["length"] for event in raw_preread)
    raw_review_counter_body_bytes = sum(
        event.returned or 0
        for event in raw_counter.events
        if event.op == "read" and event.phase == "review"
        and event.position_before is not None
        and any(
            ByteRange(event.position_before, event.position_before + (event.returned or 0)).overlaps(
                layout.data.start, layout.data.end
            )
            for layout in layouts
            if layout.name == review_name and not layout.is_trailer
        )
    )

    io_ledger: dict[str, Any] = {
        "layout_parse_walk": layout_counter.summary(),
        "segment_reread_verification": reread_counter.summary(),
        "original_catalog_and_review": raw_counter.summary(),
    }
    if gz_block is not None:
        io_ledger["compressed"] = gz_block["counting"]

    manifest: dict[str, Any] = {
        "schema_version": SCHEMA_VERSION,
        "service": "dissect.util.cpio_inventory",
        "verdict": "pass" if not failures else "fail",
        "fixture": {
            "format": "newc",
            "magic": "070701",
            "header_size": NEWC_HEADER_SIZE,
            "alignment": NEWC_ALIGNMENT,
            "sector_padding": SECTOR_SIZE,
            "members": [
                {
                    "name": member.name,
                    "role": member.role,
                    "size": len(member.payload),
                    "mode": member.mode,
                    "name_length": len(member.name.encode("utf-8")),
                }
                for member in members
            ],
            "files": {
                "original": {"path": raw_path_obj.name, "size": len(raw_bytes), "sha256": raw_sha},
                **(
                    {
                        "compressed": {
                            "path": gz_path_obj.name,
                            "size": gz_path_obj.stat().st_size,
                            "compression": "gzip",
                            "sha256": hashlib.sha256(gz_path_obj.read_bytes()).hexdigest(),
                        }
                    }
                    if gz_path_obj is not None
                    else {}
                ),
            },
        },
        "stream_layout": {
            "coordinate": "half-open byte offsets in the uncompressed newc CPIO stream",
            "members": [layout.to_dict(role=role_by_name.get(layout.name)) for layout in layouts],
            "archive_tail": {
                "range": ByteRange(tail_start, file_size).to_dict(),
                "all_zero": tail_ok,
            },
        },
        "catalog_listings": listings,
        "catalog_consistency": {
            "expected": expected_catalog,
            "listings": consistency_listings,
            "all_match": all_match,
        },
        "reviewer_selection": {
            **{key: value for key, value in raw_review.items() if key != "body"},
            "matches_fixture": raw_review_matches,
            "delivered_sha256_matches_payload": (
                raw_review["sha256"] == hashlib.sha256(payloads[review_name]).hexdigest()
            ),
            "delivery_channel": "tarfile.ExFileObject read() calls performed by the reviewer after opening the member",
            "ledger_note": (
                "This section is the separate record of body bytes the reviewer actually selected and received; "
                "catalog-time pre-reads are recorded under preread and are not part of this delivery ledger."
            ),
        },
        "compressed_reviewer_selection": gz_block["reviewer_selection"] if gz_block is not None else None,
        "io_ledger": io_ledger,
        "preread": {
            "definition": (
                "Body-intersecting bytes observed on the counting stream during the catalog-listing phase, "
                "before the reviewer opened the selected member."
            ),
            "original": {
                "body_touching_events": raw_preread,
                "counter_body_bytes_during_catalog": raw_preread_bytes,
                "body_bytes_handed_to_reviewer_during_catalog": 0,
                "review_phase_counter_body_bytes": raw_review_counter_body_bytes,
                "reviewer_delivered_body_bytes": raw_review["delivered_bytes"],
                "statement": (
                    "计数流证明列目录阶段发生了正文读取: tarfile 下一个成员探针读到正文末字节; "
                    "这些字节只被解析器消费, 没有经 extractfile 交给复核员。"
                    "复核员实际选读并收到的正文以 reviewer_selection 为准。"
                ),
            },
            "compressed": {
                "body_touching_events": gz_preread,
                "body_bytes_handed_to_reviewer_during_catalog": 0,
                "physical_layer_note": (
                    "The physical .gz counting stream records compressed-file reads; those coordinates are "
                    "DEFLATE positions and are not segment-mappable to the original (see offset_mapping)."
                ),
            },
        },
        "offset_mapping": gz_mapping or _build_offset_mapping(
            raw_path=raw_path_obj,
            gz_path=None,
            raw_bytes=raw_bytes,
            layouts=layouts,
            gz_identity=False,
        ),
        "verification": {
            "segment_checks": segment_checks,
            "checks_passed": sum(1 for check in segment_checks if check["ok"]),
            "checks_failed": len(failed_checks),
            "archive_tail_all_zero": tail_ok,
        },
        "notes": [
            "All offsets are zero-based half-open intervals [start, end).",
            "The name range includes the CPIO NUL terminator; name_length excludes it.",
            "newc aligns the position after the name field and after the body to four bytes.",
            "Compressed-copy logical offsets are original offsets only when decompression is verified identical; "
            "physical .gz offsets are never claimed as original positions.",
        ],
    }

    if artifact_dir is not None:
        artifact_path = Path(artifact_dir)
        artifact_path.mkdir(parents=True, exist_ok=True)
        manifest_path = artifact_path / "cpio-inventory-manifest.json"
        manifest_path.write_text(json_dumps(manifest), encoding="utf-8")
        (artifact_path / "reviewer-selected-body.bin").write_bytes(raw_review_body)

    return InvestigationReport(manifest=manifest, review_body=raw_review_body, failures=failures)


def json_dumps(value: Any) -> str:
    """Serialize the manifest with stable formatting and non-ASCII characters."""
    return json.dumps(value, ensure_ascii=False, indent=2, sort_keys=False) + "\n"


def describe_archive(path: str | Path) -> dict[str, Any]:
    """Return the segment-interval description of a newc CPIO file (the core inventory query)."""
    with Path(path).open("rb") as fh:
        layouts = parse_newc_layout(fh)
    return {
        "schema_version": SCHEMA_VERSION,
        "file": str(path),
        "members": [layout.to_dict() for layout in layouts],
    }
