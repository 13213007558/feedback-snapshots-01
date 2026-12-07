from __future__ import annotations

import enum
import stat
import struct
import tarfile
from collections import defaultdict
from collections.abc import Iterable
from dataclasses import dataclass
from tarfile import InvalidHeaderError
from typing import BinaryIO

FORMAT_CPIO_BIN = 10
FORMAT_CPIO_ODC = 11
FORMAT_CPIO_NEWC = 12
FORMAT_CPIO_CRC = 13
FORMAT_CPIO_HPBIN = 16
FORMAT_CPIO_HPODC = 17
FORMAT_CPIO_UNKNOWN = 18

HEADER_SIZE = {
    FORMAT_CPIO_BIN: 26,
    FORMAT_CPIO_HPBIN: 26,
    FORMAT_CPIO_ODC: 76,
    FORMAT_CPIO_HPODC: 76,
    FORMAT_CPIO_NEWC: 110,
    FORMAT_CPIO_CRC: 110,
}

CPIO_MAGIC_OLD = 0o070707
CPIO_MAGIC_NEW = 0o070701
CPIO_MAGIC_CRC = 0o070702

TYPE_MAP = {
    stat.S_IFREG: tarfile.REGTYPE,
    stat.S_IFDIR: tarfile.DIRTYPE,
    stat.S_IFIFO: tarfile.FIFOTYPE,
    stat.S_IFLNK: tarfile.SYMTYPE,
    stat.S_IFCHR: tarfile.CHRTYPE,
    stat.S_IFBLK: tarfile.BLKTYPE,
}


class CpioInfo(tarfile.TarInfo):
    """Custom ``TarInfo`` implementation for reading cpio archives.

    Examples::

        tarfile.open(..., tarinfo=CpioInfo)
        # or
        tarfile.TarFile(..., tarinfo=CpioInfo)

    """

    @classmethod
    def fromtarfile(cls, tarfile: tarfile.TarFile) -> CpioInfo:
        if tarfile.format not in HEADER_SIZE:
            # Avoid seeking backwards on a forward-only stream just to detect the format
            magic = tarfile.fileobj.read(6)
            detected = detect_magic(magic)
            if detected not in HEADER_SIZE:
                raise InvalidHeaderError("Unknown cpio type")
            tarfile.format = detected
            buf = magic + tarfile.fileobj.read(HEADER_SIZE[detected] - len(magic))
        else:
            buf = tarfile.fileobj.read(HEADER_SIZE[tarfile.format])

        obj = cls.frombuf(buf, tarfile.format, tarfile.encoding, tarfile.errors)
        obj.format = tarfile.format
        obj.offset = tarfile.fileobj.tell() - len(buf)
        return obj._proc_member(tarfile)

    @classmethod
    def frombuf(cls, buf: bytes, format: int, encoding: str, errors: str) -> CpioInfo:
        if format in (FORMAT_CPIO_BIN, FORMAT_CPIO_ODC, FORMAT_CPIO_HPBIN, FORMAT_CPIO_HPODC):
            obj = cls._old_frombuf(buf, format)
        elif format in (FORMAT_CPIO_NEWC, FORMAT_CPIO_CRC):
            obj = cls._new_frombuf(buf, format)

        # Common postprocessing
        ftype = stat.S_IFMT(obj._mode)
        obj.type = TYPE_MAP.get(ftype, ftype)
        obj.mode = stat.S_IMODE(obj._mode)

        return obj

    @classmethod
    def _old_frombuf(cls, buf: bytes, format: int) -> CpioInfo:
        if format in (FORMAT_CPIO_BIN, FORMAT_CPIO_HPBIN):
            values = list(struct.unpack("<13H", buf))
            if values[0] == _swap16(CPIO_MAGIC_OLD):
                values = [_swap16(v) for v in values]

            mtime = (values.pop(8) << 16) | values.pop(8)
            size = (values.pop(9) << 16) | values.pop(9)
            values.insert(8, mtime)
            values.append(size)
        else:
            values = [int(v, 8) for v in struct.unpack("<6s6s6s6s6s6s6s6s11s6s11s", buf)]

        if values[0] != CPIO_MAGIC_OLD:
            raise InvalidHeaderError(f"Invalid (old) ASCII/binary cpio header magic: {oct(values[0])}")

        obj = cls()
        obj.devmajor = values[1] >> 8
        obj.devminor = values[1] & 0xFF
        obj._mode = values[3]
        obj.uid = values[4]
        obj.gid = values[5]
        obj.mtime = values[8]
        obj.size = values[10]

        # Extra fields
        obj.magic = values[0]
        obj.ino = values[2]
        obj.nlink = values[6]
        obj.rdevmajor = values[7] >> 8
        obj.rdevminor = values[7] & 0xFF
        obj.namesize = values[9]

        # This is a specific case for HP/UX cpio archives, which I'll let this comment from the original source explain:
        # HP/UX cpio creates archives that look just like ordinary archives,
        # but for devices it sets major = 0, minor = 1, and puts the
        # actual major/minor number in the filesize field.  See if this
        # is an HP/UX cpio archive, and if so fix it.  We have to do this
        # here because process_copy_in() assumes filesize is always 0
        # for devices.
        if (
            stat.S_IFMT(obj.mode) in (stat.S_IFCHR, stat.S_IFBLK, stat.S_IFSOCK, stat.S_IFIFO)
            and obj.size != 0
            and obj.rdevmajor == 0
            and obj.rdevminor == 1
        ):
            obj.rdevmajor = (obj.size >> 8) & 0xFF
            obj.rdevminor = obj.size & 0xFF
            obj.size = 0

        return obj

    @classmethod
    def _new_frombuf(cls, buf: bytes, format: int) -> CpioInfo:
        values = struct.unpack("<6s8s8s8s8s8s8s8s8s8s8s8s8s8s", buf)
        values = [int(values[0], 8)] + [int(v, 16) for v in values[1:]]
        if values[0] not in (CPIO_MAGIC_NEW, CPIO_MAGIC_CRC):
            raise InvalidHeaderError(f"Invalid (new) ASCII cpio header magic: {oct(values[0])}")

        obj = cls()
        obj._mode = values[2]
        obj.uid = values[3]
        obj.gid = values[4]
        obj.mtime = values[6]
        obj.size = values[7]
        obj.devmajor = values[8]
        obj.devminor = values[9]
        obj.chksum = values[13]

        # Extra fields
        obj.magic = values[0]
        obj.ino = values[1]
        obj.nlink = values[5]
        obj.rdevmajor = values[10]
        obj.rdevminor = values[11]
        obj.namesize = values[12]

        return obj

    def _proc_member(self, tarfile: tarfile.TarFile) -> CpioInfo | None:
        self.name = tarfile.fileobj.read(self.namesize - 1).decode(tarfile.encoding, tarfile.errors)
        if self.name == "TRAILER!!!":
            # The last entry in a cpio file has the special name ``TRAILER!!!``, indicating the end of the archive
            return None

        offset = tarfile.fileobj.tell() + 1
        self.offset_data = self._round_word(offset)
        tarfile.offset = self._round_word(self.offset_data + self.size)

        if self.issym():
            tarfile.fileobj.seek(self.offset_data)
            self.linkname = tarfile.fileobj.read(self.size).decode(tarfile.encoding, tarfile.errors)
            self.size = 0

        return self

    def _round_word(self, offset: int) -> int:
        if self.format in (FORMAT_CPIO_BIN, FORMAT_CPIO_HPBIN):
            return (offset + 1) & ~0x01

        if self.format in (FORMAT_CPIO_NEWC, FORMAT_CPIO_CRC):
            return (offset + 3) & ~0x03

        return offset

    def issocket(self) -> bool:
        """Return True if it is a socket."""
        return self.type == stat.S_IFSOCK


def detect_magic(magic: bytes) -> int:
    """Map the first header bytes of a cpio archive to its format."""
    result = FORMAT_CPIO_UNKNOWN
    if magic == b"070701":
        result = FORMAT_CPIO_NEWC
    elif magic == b"070707":
        result = FORMAT_CPIO_ODC
    elif magic == b"070702":
        result = FORMAT_CPIO_CRC
    elif magic[:2] in (b"\x71\xc7", b"\xc7\x71"):
        # 0o070707 in little and big endian
        result = FORMAT_CPIO_BIN

    return result


def detect_header(fh: BinaryIO) -> int:
    """Detect a cpio format on a file-like object."""
    offset = fh.tell()
    magic = fh.read(6)
    fh.seek(offset)

    return detect_magic(magic)


def _swap16(value: int) -> int:
    return ((value & 0xFF) << 8) | (value >> 8)


class MemberKind(enum.Enum):
    """How a directory member relates to its content.

    cpio hard links share one inode between several names. Only one member of the group, the
    carrier, stores the body; the other members repeat the name with a zero-length record. A
    name-only record therefore does not prove that the file itself is empty.
    """

    FILE = "file"
    """A regular file with independent content."""

    EMPTY = "empty"
    """A regular file with no hard link group and a zero-length record."""

    CARRIER = "carrier"
    """A regular file member that physically holds the body for a hard link group."""

    NAME_ONLY = "name_only"
    """A hard link group member without a body; content belongs to another member."""

    LINK = "link"
    """A symlink or another non-regular member."""


class BodyStatus(enum.Enum):
    """Whether the body of a member was made available to the reader."""

    PRESENT = "present"
    """The body was read and delivered, possibly from a different group member."""

    EMPTY = "empty"
    """The member is an independent zero-length file; emptiness is confirmed."""

    UNCONFIRMED = "unconfirmed"
    """The body could not be reached by this reader yet."""

    ABSENT = "absent"
    """The archive contains no member carrying the body for this group."""


@dataclass(frozen=True)
class ExtractionEvidence:
    """What one extraction request was able to establish.

    Attributes:
        name: Name that was requested.
        kind: Relationship of that member to its content, see :class:`MemberKind`.
        body: Outcome for the body, see :class:`BodyStatus`.
        data: Bytes handed to the caller, or ``None`` when no body was available.
        source: Member whose bytes were delivered, which may differ from ``name``.
        offset: Archive offset of the delivered bytes.
        size: Number of delivered bytes.
        ranges: Intersection of the delivered body with the underlying stream's actual reads,
            as ``(offset, length)``.
        recheck_at: Archive offset that must be reached before the body can be rechecked, if
            the current reader passed it or has not reached it yet.
        note: Explanation for a body that was not delivered.
    """

    name: str
    kind: MemberKind
    body: BodyStatus
    data: bytes | None = None
    source: str | None = None
    offset: int | None = None
    size: int = 0
    ranges: tuple[tuple[int, int], ...] = ()
    recheck_at: int | None = None
    note: str | None = None


def _group_key(member: CpioInfo) -> tuple[int, int, int] | None:
    if not member.isreg() or getattr(member, "nlink", 1) <= 1 or not getattr(member, "ino", 0):
        return None

    return (member.ino, getattr(member, "devmajor", 0), getattr(member, "devminor", 0))


def _merge_ranges(ranges: Iterable[tuple[int, int]]) -> list[tuple[int, int]]:
    merged: list[list[int]] = []
    for start, length in sorted(ranges):
        if merged and start <= merged[-1][1]:
            merged[-1][1] = max(merged[-1][1], start + length)
        else:
            merged.append([start, start + length])

    return [(start, stop - start) for start, stop in merged]


def _consumed(reads: Iterable[tuple[int, int]], offset: int, size: int) -> tuple[tuple[int, int], ...]:
    if not size:
        return ()

    stop = offset + size
    return tuple(
        (max(offset, start), min(stop, start + length) - max(offset, start))
        for start, length in reads
        if max(offset, start) < min(stop, start + length)
    )


class CpioEvidence:
    """Record what a cpio reader actually established from an archive.

    The helper observes the ``TarFile`` interface and keeps three separate statements: the
    directory identity of each member, the member that supplied each body, and the underlying
    stream ranges that were really read. A repeated name inside a hard link group is never
    treated as delivered content.

    Args:
        archive: Opened cpio archive to observe.
        reads: Mutable list of actual ``(offset, length)`` reads of the underlying stream.
        sequential: Force sequential behaviour. By default this is inferred from the file object;
            a stream that cannot seek backwards is treated as sequential.
    """

    def __init__(
        self,
        archive: tarfile.TarFile,
        reads: list[tuple[int, int]] | None = None,
        sequential: bool | None = None,
    ) -> None:
        self.archive = archive
        self.reads = [] if reads is None else reads
        self.sequential = _is_sequential(archive.fileobj) if sequential is None else sequential
        self.complete = False
        self._members: list[CpioInfo] = []
        self._by_name: dict[str, CpioInfo] = {}
        self._results: dict[str, ExtractionEvidence] = {}
        self._group_bodies: dict[tuple[int, int, int], ExtractionEvidence] = {}
        self._group_carriers: dict[tuple[int, int, int], CpioInfo] = {}
        self._buffers: dict[int, bytes] = {}
        self._requested: set[str] = set()
        self._current: CpioInfo | None = None

    def observe(self, member: CpioInfo) -> CpioInfo:
        """Register a member as seen by the directory reader."""
        if member.name not in self._by_name:
            self._members.append(member)
            self._by_name[member.name] = member
            key = _group_key(member)
            if key is not None and member.size:
                self._group_carriers.setdefault(key, member)

        return member

    def walk(self) -> Iterable[CpioInfo]:
        """Yield members in archive order, registering each as it arrives."""
        for member in self.archive:
            self._current = self.observe(member)
            if self._current is not None and self.kind(self._current) is MemberKind.CARRIER:
                # Read the body while the reader stands on the carrier, so any later alias
                # request in this pass can use the retained bytes instead of the empty record.
                retained = self._read(self._current, MemberKind.CARRIER)
                if retained.body is BodyStatus.PRESENT:
                    self._group_bodies[_group_key(self._current)] = retained
            yield self._current
        self._current = None
        self.complete = True

    def members(self) -> tuple[CpioInfo, ...]:
        """Return the observed directory members, in archive order."""
        if not self.sequential:
            for member in self.archive.getmembers():
                self.observe(member)
            self.complete = True

        return tuple(self._members)

    def kind(self, member: str | CpioInfo) -> MemberKind:
        """Classify a member without reading its body."""
        info = self._member(member)
        if not info.isreg():
            return MemberKind.LINK
        if _group_key(info) is not None:
            return MemberKind.CARRIER if info.size else MemberKind.NAME_ONLY

        return MemberKind.EMPTY if info.size == 0 else MemberKind.FILE

    def extract(self, member: str | CpioInfo) -> ExtractionEvidence:
        """Read a member and record its body provenance and consumed ranges.

        The same request is only executed once; repeated calls return the recorded evidence
        while the body remains available.
        """
        info = self.observe(self._member(member))
        self._requested.add(info.name)
        cached = self._results.get(info.name)
        if cached is not None and cached.body is not BodyStatus.UNCONFIRMED:
            return cached

        kind = self.kind(info)
        if kind is MemberKind.LINK:
            evidence = self._read(info, kind)
        elif kind is MemberKind.EMPTY:
            evidence = ExtractionEvidence(name=info.name, kind=kind, body=BodyStatus.EMPTY, data=b"")
        elif kind is MemberKind.FILE:
            evidence = self._read(info, kind)
        elif kind is MemberKind.CARRIER:
            key = _group_key(info)
            evidence = self._group_bodies.get(key) or self._read(info, kind)
            if evidence.body is BodyStatus.PRESENT:
                self._group_bodies[key] = evidence
                self._resolve_aliases(key, evidence)
        else:
            evidence = self._extract_alias(info)

        self._results[info.name] = evidence
        return evidence

    def _resolve_aliases(self, key: tuple[int, int, int], carrier: ExtractionEvidence) -> None:
        # A requested group name that was pending before its carrier arrived is now answered by
        # the carrier's actual read; keep that provenance instead of leaving it "unconfirmed".
        for name, evidence in self._results.items():
            if name == carrier.source or evidence.kind is not MemberKind.NAME_ONLY:
                continue
            member = self._by_name.get(name)
            if member is not None and _group_key(member) == key:
                self._results[name] = _alias_evidence(member, carrier)

    def summary(self) -> dict[str, object]:
        """Summarise directory groups, confirmed bodies and the remaining unconfirmed names.

        The summary only reports evidence that was already gathered by :meth:`extract`; it never
        performs an extra read. A listed-but-never-requested name is not part of the pending scope.
        A sequential pass that has not finished reports the members it has seen so far and does
        not claim that any group lacks a carrying member. Any requested group member that remains
        unconfirmed is listed together with the offset at which a fresh pass can recheck it.
        """
        members = self.members()
        groups: dict[tuple[int, int, int], list[CpioInfo]] = defaultdict(list)
        for member in members:
            key = _group_key(member)
            if key is not None:
                groups[key].append(member)

        delivered: dict[str, list[tuple[int, int]]] = defaultdict(list)
        unconfirmed = []
        for evidence in self._results.values():
            if evidence.body is BodyStatus.UNCONFIRMED:
                unconfirmed.append({"name": evidence.name, "recheck_at": evidence.recheck_at, "note": evidence.note})
            elif evidence.source is not None and evidence.body is BodyStatus.PRESENT:
                delivered[evidence.source].extend(evidence.ranges)

        return {
            "members": len(members),
            "complete": self.complete or not self.sequential,
            "empty": [member.name for member in members if self.kind(member) is MemberKind.EMPTY],
            "name_only": [member.name for member in members if self.kind(member) is MemberKind.NAME_ONLY],
            "carriers": [member.name for member in members if self.kind(member) is MemberKind.CARRIER],
            "groups": [
                {
                    "inode": key[0],
                    "names": [member.name for member in group],
                    "carriers": [member.name for member in group if member.size],
                }
                for key, group in sorted(groups.items(), key=lambda item: min(member.offset for member in item[1]))
            ],
            "delivered": {name: _merge_ranges(ranges) for name, ranges in delivered.items()},
            "unconfirmed": sorted(unconfirmed, key=lambda entry: entry["name"]),
        }

    def _extract_alias(self, member: CpioInfo) -> ExtractionEvidence:
        key = _group_key(member)
        delivered = self._group_bodies.get(key)
        if delivered is not None:
            return _alias_evidence(member, delivered)

        if self.sequential:
            # A forward-only reader cannot go back to a carrier it already passed, and must
            # not skip ahead to one it has not reached yet. Only the current member, or a
            # retained body, can resolve this name during the pass.
            carrier = self._group_carriers.get(key)
            if carrier is not None:
                return ExtractionEvidence(
                    name=member.name,
                    kind=MemberKind.NAME_ONLY,
                    body=BodyStatus.UNCONFIRMED,
                    recheck_at=carrier.offset_data,
                    note="carrier was passed before its body was requested; recheck at that offset from a "
                    "fresh pass",
                )
            if self.complete:
                return ExtractionEvidence(
                    name=member.name,
                    kind=MemberKind.NAME_ONLY,
                    body=BodyStatus.ABSENT,
                    note="the archive contains no member carrying the body for this group",
                )
            return ExtractionEvidence(
                name=member.name,
                kind=MemberKind.NAME_ONLY,
                body=BodyStatus.UNCONFIRMED,
                note="carrier may still be ahead; recheck after the walk reaches a member of this group that "
                "carries a body",
            )

        carrier = self._find_carrier(key)
        if carrier is None:
            return ExtractionEvidence(
                name=member.name,
                kind=MemberKind.NAME_ONLY,
                body=BodyStatus.ABSENT,
                note="the archive contains no member carrying the body for this group",
            )

        delivered = self._read(carrier, MemberKind.CARRIER)
        if delivered.body is not BodyStatus.PRESENT:
            return ExtractionEvidence(
                name=member.name,
                kind=MemberKind.NAME_ONLY,
                body=BodyStatus.UNCONFIRMED,
                recheck_at=carrier.offset_data,
                note="carrier exists but its body could not be read by this reader",
            )

        self._group_bodies[key] = delivered
        return _alias_evidence(member, delivered)

    def _member(self, member: str | CpioInfo) -> CpioInfo:
        if isinstance(member, CpioInfo):
            return member
        if member in self._by_name:
            return self._by_name[member]

        return self.archive.getmember(member)

    def _find_carrier(self, key: tuple[int, int, int] | None) -> CpioInfo | None:
        if key is None:
            return None

        candidates = self._members if self.sequential else self.members()
        for member in candidates:
            if _group_key(member) == key and member.size:
                return member

        return None

    def _read(self, member: CpioInfo, kind: MemberKind) -> ExtractionEvidence:
        if self.sequential:
            # A forward-only reader may read the member it currently stands on, but must not
            # skip ahead through unvisited members just to satisfy an earlier request.
            current = self._current
            if current is None or member.offset != current.offset:
                return ExtractionEvidence(
                    name=member.name,
                    kind=kind,
                    body=BodyStatus.UNCONFIRMED,
                    recheck_at=member.offset_data,
                    note="only the member the sequential reader currently stands on can be read; recheck "
                    "when the walk reaches this member, or from a fresh seekable pass",
                )

        try:
            extracted = self.archive.extractfile(member)
        except (KeyError, OSError, tarfile.StreamError) as exc:
            return ExtractionEvidence(
                name=member.name,
                kind=kind,
                body=BodyStatus.UNCONFIRMED,
                recheck_at=member.offset_data,
                note=f"could not read the carrier: {exc}",
            )

        if extracted is None:
            return ExtractionEvidence(name=member.name, kind=kind, body=BodyStatus.ABSENT)

        data = extracted.read()
        if self.sequential and data:
            self._buffers[member.offset_data] = data

        return ExtractionEvidence(
            name=member.name,
            kind=kind,
            body=BodyStatus.PRESENT if member.size else BodyStatus.ABSENT,
            data=data,
            source=member.name,
            offset=member.offset_data,
            size=len(data),
            ranges=_consumed(self.reads, member.offset_data, len(data)),
        )


def _alias_evidence(member: CpioInfo, delivered: ExtractionEvidence) -> ExtractionEvidence:
    return ExtractionEvidence(
        name=member.name,
        kind=MemberKind.NAME_ONLY,
        body=BodyStatus.PRESENT,
        data=delivered.data,
        source=delivered.source,
        offset=delivered.offset,
        size=delivered.size,
        ranges=delivered.ranges,
        note="body delivered from another member of the same hard link group",
    )


def _is_sequential(fileobj: BinaryIO) -> bool:
    # Streaming modes expose tarfile's _Stream, which cannot seek backwards even though
    # ``seek`` exists to skip forwards.
    if isinstance(fileobj, tarfile._Stream):
        return True

    seekable = getattr(fileobj, "seekable", None)
    if seekable is None:
        return False
    try:
        return not seekable()
    except TypeError:
        return False


def CpioFile(*args, **kwargs) -> tarfile.TarFile:
    """Utility wrapper around ``tarfile.TarFile`` to easily open cpio archives."""
    kwargs.setdefault("format", FORMAT_CPIO_UNKNOWN)
    return tarfile.TarFile(*args, **kwargs, tarinfo=CpioInfo)


def open(*args, **kwargs) -> tarfile.TarFile:
    """Utility wrapper around ``tarfile.open`` to easily open cpio archives."""
    kwargs.setdefault("format", FORMAT_CPIO_UNKNOWN)
    return tarfile.open(*args, **kwargs, tarinfo=CpioInfo)
