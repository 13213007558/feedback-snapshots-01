"""Optional verification records and evidence reporting for NTFS security IDs.

The review workflow modelled here separates three evidence strengths that are easy to
collapse into a single "the ACLs were checked" claim:

1. A security ID seen while browsing a directory (the ``$I30`` index plus the
   ``$STANDARD_INFORMATION`` attribute of the referenced MFT record).
2. A security ID that was located through the ``$SII`` index and for which the complete
   security descriptor was actually read and parsed from ``$SDS``.
3. A verification result that was already recorded for the same source volume and record
   identity, so the raw descriptor is not read again.

A :class:`SecurityReviewer` is bound to one :class:`~dissect.ntfs.secure.Secure`
instance, i.e. one source volume. Descriptor reads are deduplicated per volume and
security ID: two directory items sharing one descriptor cause a single raw ``$SDS``
read. A second volume gets its own reviewer, its own cache and its own counting stream,
even when it uses the exact same security IDs.

Persistent :class:`VerificationRecord` files are optional and only created when a
:class:`VerificationStore` (or ``record_dir``) is supplied. Their file names embed the
source volume identity, the reviewed record identity and the security ID, so every
record can be traced back to its concrete source volume and record identity.

The original :meth:`dissect.ntfs.secure.Secure.lookup` query is intentionally untouched
and still returns a :class:`~dissect.ntfs.secure.SecurityDescriptor`.
"""

from __future__ import annotations

import dataclasses
import hashlib
import json
import os
import re
import tempfile
import uuid
from collections.abc import Mapping
from datetime import datetime, timezone
from enum import Enum
from pathlib import Path
from typing import TYPE_CHECKING, Any, BinaryIO

from dissect.ntfs.c_ntfs import ATTRIBUTE_TYPE_CODE, c_ntfs
from dissect.ntfs.exceptions import Error
from dissect.ntfs.util import segment_reference

if TYPE_CHECKING:
    from collections.abc import Callable, Iterable, Iterator

    from dissect.ntfs.mft import MftRecord
    from dissect.ntfs.secure import Secure, SecurityDescriptor

VERIFICATION_SCHEMA = "dissect.ntfs.verification-record/1"


class EvidenceStatus(str, Enum):
    """Evidence stage reached for one reviewed directory item."""

    #: The security ID was only observed in the directory/MFT metadata listing.
    LISTED = "listed"
    #: The security ID was located in the ``$SII`` index but no descriptor was read yet.
    LOCATED = "located"
    #: The descriptor was located via the index and actually read and parsed.
    VERIFIED = "verified"
    #: The item shares a descriptor with another item on the same volume and reuses that
    #: single actual descriptor read.
    SHARED = "shared"
    #: An existing verification record for the same volume and record identity was hit.
    RECORD_HIT = "record_hit"
    #: The index lookup succeeded but reading/parsing the descriptor failed.
    FAILED = "failed"


def utc_now_iso() -> str:
    """Return the current UTC time as an ISO-8601 string."""
    return datetime.now(timezone.utc).isoformat()


def slugify(value: Any, max_length: int = 80) -> str:
    """Convert an arbitrary identity into a file-name-safe, still readable slug.

    Args:
        value: The identity to slugify (volume label, record id, ...).
        max_length: Maximum slug length before truncation.
    """
    slug = _SLUG_RE.sub("-", str(value)).strip("-._")
    if not slug:
        slug = "unknown"
    if len(slug) > max_length:
        slug = slug[:max_length].rstrip("-._") or "unknown"
    return slug


_SLUG_RE = re.compile(r"[^A-Za-z0-9._-]+")

_RECORD_FILENAME_RE = re.compile(r"^ntfs-verify__vol-(?P<volume>.+?)__rec-(?P<record>.+?)__sid-(?P<sid>\d+)\.json$")


def verification_record_filename(volume_id: str, record_id: str | int, security_id: int) -> str:
    """Build the traceable file name for a verification record.

    The name contains the source volume identity, the record identity and the security
    ID. The three parts can be recovered with
    :func:`parse_verification_record_filename`.

    Args:
        volume_id: Stable identity of the source NTFS volume.
        record_id: Identity of the reviewed directory record (MFT segment or caller id).
        security_id: The NTFS security ID the record verifies.
    """
    return f"ntfs-verify__vol-{slugify(volume_id)}__rec-{slugify(record_id)}__sid-{int(security_id)}.json"


def parse_verification_record_filename(filename: str | Path) -> dict[str, Any] | None:
    """Parse the volume, record and security ID parts out of a record file name.

    Args:
        filename: A record file name or path.

    Returns:
        A dict with ``volume_slug``, ``record_slug`` and ``security_id``, or ``None``
        when the name does not follow the verification-record naming scheme.
    """
    match = _RECORD_FILENAME_RE.match(Path(filename).name)
    if match is None:
        return None
    return {
        "volume_slug": match.group("volume"),
        "record_slug": match.group("record"),
        "security_id": int(match.group("sid")),
    }


class CountingStream:
    """Wrap a binary source stream and count every actual read operation.

    The wrapper delegates ``seek``/``tell`` and any unknown attribute to the underlying
    stream, so it can be installed as ``Secure.sds`` after a :class:`Secure` instance was
    built. Use :attr:`read_calls` and :attr:`read_bytes` to prove how many raw source
    reads a verification performed.
    """

    def __init__(self, stream: BinaryIO):
        self._stream = stream
        self.read_calls = 0
        self.read_bytes = 0
        self.seek_calls = 0
        self.read_offsets: list[int] = []

    def read(self, size: int = -1) -> bytes:
        """Read from the underlying stream and account for the read."""
        self.read_calls += 1
        self.read_offsets.append(self._stream.tell())
        data = self._stream.read(size)
        if data:
            self.read_bytes += len(data)
        return data

    def seek(self, offset: int, whence: int = os.SEEK_SET) -> int:
        """Seek the underlying stream and account for the seek."""
        self.seek_calls += 1
        return self._stream.seek(offset, whence)

    def tell(self) -> int:
        """Return the current position in the underlying stream."""
        return self._stream.tell()

    def close(self) -> None:
        """Close the underlying stream."""
        self._stream.close()

    @property
    def closed(self) -> bool:
        """Whether the underlying stream is closed."""
        return bool(getattr(self._stream, "closed", False))

    @property
    def size(self) -> int:
        """Return the underlying stream size, deriving it via seek when unavailable."""
        size = getattr(self._stream, "size", None)
        if size is not None:
            return int(size)
        position = self._stream.tell()
        end = self._stream.seek(0, os.SEEK_END)
        self._stream.seek(position)
        return int(end)

    def reset_counts(self) -> None:
        """Reset all counters and recorded read offsets."""
        self.read_calls = 0
        self.read_bytes = 0
        self.seek_calls = 0
        self.read_offsets.clear()

    def __getattr__(self, name: str) -> Any:
        return getattr(self._stream, name)

    def __repr__(self) -> str:
        return f"<CountingStream read_calls={self.read_calls} read_bytes={self.read_bytes}>"


@dataclasses.dataclass
class LocationEvidence:
    """Evidence that a security ID was located through an index."""

    security_id: int
    via: str = "$SII"
    offset: int | None = None
    length: int | None = None
    index_name: str | None = "$SII"

    def to_dict(self) -> dict[str, Any]:
        """Serialize the location evidence to a plain dict."""
        return dataclasses.asdict(self)


@dataclasses.dataclass
class DescriptorSummary:
    """Serializable summary of a parsed security descriptor."""

    security_id: int
    owner: str | None = None
    group: str | None = None
    dacl_ace_count: int | None = None
    sacl_ace_count: int | None = None
    fingerprint: str = ""

    def to_dict(self) -> dict[str, Any]:
        """Serialize the summary to a plain dict."""
        return dataclasses.asdict(self)

    @classmethod
    def from_descriptor(cls, security_id: int, descriptor: SecurityDescriptor) -> DescriptorSummary:
        """Build a summary from a fully parsed :class:`SecurityDescriptor`.

        Args:
            security_id: The security ID the descriptor was looked up for.
            descriptor: The parsed descriptor returned by ``Secure.lookup``.
        """
        owner = str(descriptor.owner) if descriptor.owner is not None else None
        group = str(descriptor.group) if descriptor.group is not None else None
        dacl = getattr(descriptor, "dacl", None)
        sacl = getattr(descriptor, "sacl", None)
        dacl_aces = list(dacl.ace) if dacl is not None else []
        sacl_aces = list(sacl.ace) if sacl is not None else []
        return cls(
            security_id=security_id,
            owner=owner,
            group=group,
            dacl_ace_count=len(dacl_aces),
            sacl_ace_count=len(sacl_aces),
            fingerprint=_descriptor_fingerprint(security_id, owner, group, dacl_aces, sacl_aces),
        )


@dataclasses.dataclass
class ReviewItem:
    """One directory entry offered for security verification.

    ``record_id`` is the stable identity of the reviewed record inside its source
    volume: the MFT segment number for real NTFS records, or any caller-provided
    identity for synthetic fixtures. It is always combined with ``volume_id`` so that
    equal security IDs on different volumes are never merged.

    Set ``verify=False`` for an entry that was only observed in the directory listing;
    it is reported as :attr:`EvidenceStatus.LISTED` without touching ``$SDS``.
    """

    security_id: int | None
    record_id: str | int
    name: str | None = None
    path: str | None = None
    volume_id: str | None = None
    source: str | None = None
    verify: bool = True
    metadata: dict[str, Any] = dataclasses.field(default_factory=dict)

    @classmethod
    def from_mft_record(
        cls,
        record: MftRecord,
        *,
        volume_id: str | None = None,
        path: str | None = None,
        verify: bool = True,
    ) -> ReviewItem:
        """Create a review item from a parsed :class:`MftRecord`.

        The security ID is read from the record's ``$STANDARD_INFORMATION`` attribute.

        Args:
            record: The MFT record referenced by a directory index entry.
            volume_id: Optional source volume identity.
            path: Optional in-volume path for display.
            verify: Whether the item should be verified (``False`` = listing only).
        """
        security_id: int | None = None
        information = record.attributes[ATTRIBUTE_TYPE_CODE.STANDARD_INFORMATION]
        if information:
            security_id = int(information[0].security_id)

        return cls(
            security_id=security_id,
            record_id=record.segment if record.segment is not None else id(record),
            name=record.filename,
            path=path or record.full_path(),
            volume_id=volume_id,
            source="directory:$I30->$STANDARD_INFORMATION",
            verify=verify,
            metadata={"mft_offset": record.offset},
        )


@dataclasses.dataclass
class VerificationRecord:
    """Persisted evidence for one reviewed item on one source volume."""

    volume_id: str
    record_id: str
    security_id: int | None
    name: str | None = None
    path: str | None = None
    source: str | None = None
    volume_serial: int | None = None
    status: str = EvidenceStatus.VERIFIED.value
    located_via: str | None = None
    sds_offset: int | None = None
    descriptor_length: int | None = None
    descriptor: dict[str, Any] | None = None
    shared: bool = False
    shared_record_ids: list[str] = dataclasses.field(default_factory=list)
    attempts: int = 1
    read_count: int = 1
    verification_id: str = ""
    verified_at: str = ""
    schema: str = VERIFICATION_SCHEMA
    notes: str | None = None

    def __post_init__(self) -> None:
        self.record_id = str(self.record_id)
        if not self.verification_id:
            digest = hashlib.sha256(
                f"{self.schema}|{self.volume_id}|{self.record_id}|{self.security_id}".encode()
            ).hexdigest()
            self.verification_id = digest[:16]
        if not self.verified_at:
            self.verified_at = utc_now_iso()

    @property
    def filename(self) -> str:
        """Return the canonical traceable file name for this record."""
        return verification_record_filename(
            self.volume_id, self.record_id, self.security_id if self.security_id is not None else 0
        )

    def to_dict(self) -> dict[str, Any]:
        """Serialize the record to a JSON-compatible dict."""
        return dataclasses.asdict(self)

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> VerificationRecord | None:
        """Reconstruct a record from a dict, returning ``None`` for foreign payloads."""
        if not isinstance(data, Mapping) or data.get("schema") != VERIFICATION_SCHEMA:
            return None
        field_names = {field.name for field in dataclasses.fields(cls)}
        kwargs = {key: value for key, value in data.items() if key in field_names}
        return cls(**kwargs)

    def write(self, directory: str | Path) -> Path:
        """Write this record into ``directory`` using the traceable file name."""
        return VerificationStore(directory).save(self)

    @classmethod
    def read(cls, path: str | Path) -> VerificationRecord | None:
        """Read a record from a JSON file."""
        with Path(path).open("r", encoding="utf-8") as file_handle:
            return cls.from_dict(json.load(file_handle))


class VerificationStore:
    """Optional directory of persisted :class:`VerificationRecord` files.

    Record file names follow :func:`verification_record_filename` and embed the source
    volume identity, the record identity and the security ID. The store also keeps an
    in-memory index keyed by ``(volume_id, record_id)`` so a repeated review can hit an
    existing result without reading the source stream again.

    A store constructed without a directory is purely in-memory.
    """

    def __init__(self, directory: str | Path | None = None):
        self.directory = Path(directory) if directory is not None else None
        self._records: dict[tuple[str, str], VerificationRecord] = {}
        if self.directory is not None:
            self.directory.mkdir(parents=True, exist_ok=True)
            self._load()

    def path_for(self, volume_id: str, record_id: str | int, security_id: int | None) -> Path:
        """Return the canonical record path for the given identities."""
        if self.directory is None:
            raise ValueError("An in-memory VerificationStore has no directory path")
        return self.directory / verification_record_filename(
            volume_id, record_id, security_id if security_id is not None else 0
        )

    def save(self, record: VerificationRecord) -> Path:
        """Persist (or update) a record and index it by volume and record identity."""
        self._records[(record.volume_id, record.record_id)] = record
        if self.directory is None:
            return Path(record.filename)

        path = self.path_for(record.volume_id, record.record_id, record.security_id)
        payload = json.dumps(record.to_dict(), ensure_ascii=False, indent=2, sort_keys=True) + "\n"
        descriptor, temporary_name = tempfile.mkstemp(prefix=f".{path.name}.", suffix=".tmp", dir=str(self.directory))
        temporary_path = Path(temporary_name)
        try:
            with os.fdopen(descriptor, "w", encoding="utf-8") as file_handle:
                file_handle.write(payload)
            temporary_path.replace(path)
        except Exception:
            temporary_path.unlink(missing_ok=True)
            raise
        return path

    def get(self, volume_id: str, record_id: str | int) -> VerificationRecord | None:
        """Return the indexed record for ``(volume_id, record_id)`` if present."""
        return self._records.get((volume_id, str(record_id)))

    def find(
        self,
        *,
        volume_id: str,
        record_id: str | int | None = None,
        security_id: int | None = None,
    ) -> list[VerificationRecord]:
        """Find records for a volume, optionally filtered by record or security ID."""
        results = [record for record in self._records.values() if record.volume_id == volume_id]
        if record_id is not None:
            results = [record for record in results if record.record_id == str(record_id)]
        if security_id is not None:
            results = [record for record in results if record.security_id == security_id]
        return results

    def all(self) -> list[VerificationRecord]:
        """Return all indexed records."""
        return list(self._records.values())

    def __len__(self) -> int:
        return len(self._records)

    def _load(self) -> None:
        assert self.directory is not None
        for path in sorted(self.directory.glob("*.json")):
            try:
                with path.open("r", encoding="utf-8") as file_handle:
                    data = json.load(file_handle)
            except (OSError, json.JSONDecodeError):
                continue
            record = VerificationRecord.from_dict(data)
            if record is not None:
                self._records[(record.volume_id, record.record_id)] = record


@dataclasses.dataclass
class ItemVerification:
    """One row of the review report for a single directory item."""

    item: ReviewItem
    volume_id: str
    status: EvidenceStatus
    security_id: int | None = None
    location: LocationEvidence | None = None
    summary: DescriptorSummary | None = None
    descriptor: SecurityDescriptor | None = dataclasses.field(default=None, repr=False, compare=False)
    record: VerificationRecord | None = None
    attempts: int = 1
    read_count: int = 0
    shared: bool = False
    shared_record_ids: list[str] = dataclasses.field(default_factory=list)
    evidence: list[str] = dataclasses.field(default_factory=list)
    error: str | None = None
    error_type: str | None = None
    error_stage: str | None = None
    updated_at: str = dataclasses.field(default_factory=utc_now_iso)

    @property
    def record_id(self) -> str:
        """The reviewed record identity as a string."""
        return str(self.item.record_id)

    @property
    def name(self) -> str | None:
        """The displayed file name from the directory listing."""
        return self.item.name

    @property
    def complete(self) -> bool:
        """Whether this item reached a terminal successful evidence state."""
        return self.status in {
            EvidenceStatus.VERIFIED,
            EvidenceStatus.SHARED,
            EvidenceStatus.RECORD_HIT,
        }

    @property
    def failed(self) -> bool:
        """Whether the last verification attempt failed."""
        return self.status == EvidenceStatus.FAILED

    def to_dict(self) -> dict[str, Any]:
        """Serialize the row to a JSON-compatible dict (live descriptor excluded)."""
        return {
            "volume_id": self.volume_id,
            "record_id": self.record_id,
            "name": self.name,
            "path": self.item.path,
            "security_id": self.security_id,
            "status": self.status.value,
            "evidence": list(self.evidence),
            "attempts": self.attempts,
            "read_count": self.read_count,
            "shared": self.shared,
            "shared_record_ids": list(self.shared_record_ids),
            "located": self.location.to_dict() if self.location is not None else None,
            "descriptor": self.summary.to_dict() if self.summary is not None else None,
            "record": self.record.to_dict() if self.record is not None else None,
            "record_filename": self.record.filename if self.record is not None else None,
            "error": self.error,
            "error_type": self.error_type,
            "error_stage": self.error_stage,
            "updated_at": self.updated_at,
        }

    def format_line(self) -> str:
        """Format the row as one traceable human-readable report line."""
        parts = [f"[{self.status.value.upper()}]", f"vol={self.volume_id}", f"record={self.record_id}"]
        if self.name:
            parts.append(f"name={self.name}")
        if self.security_id is not None:
            parts.append(f"sid={self.security_id}")
        if self.location is not None and self.location.offset is not None:
            parts.append(f"via={self.location.via}@0x{self.location.offset:x}")
        if self.status == EvidenceStatus.SHARED:
            parts.append(f"shared-with={','.join(self.shared_record_ids) or '-'}")
        if self.record is not None and self.status in {
            EvidenceStatus.VERIFIED,
            EvidenceStatus.SHARED,
            EvidenceStatus.RECORD_HIT,
        }:
            parts.append(f"record={self.record.filename}")
        if self.summary is not None and self.summary.owner is not None:
            parts.append(f"owner={self.summary.owner}")
            parts.append(f"dacl_aces={self.summary.dacl_ace_count}")
        if self.failed:
            parts.append(f"error_stage={self.error_stage}")
            parts.append(f"error={self.error_type}: {self.error}")
        return " ".join(parts)


@dataclasses.dataclass
class ReviewReport:
    """Aggregated verification result for one source volume."""

    volume_id: str
    rows: list[ItemVerification] = dataclasses.field(default_factory=list)
    generated_at: str = dataclasses.field(default_factory=utc_now_iso)
    finished_at: str | None = None

    @property
    def items(self) -> list[ItemVerification]:
        """All report rows."""
        return self.rows

    def of_status(self, status: EvidenceStatus | str) -> list[ItemVerification]:
        """Return rows with the given status."""
        value = status.value if isinstance(status, EvidenceStatus) else str(status)
        return [row for row in self.rows if row.status.value == value]

    @property
    def listed(self) -> list[ItemVerification]:
        """Rows that were only observed in the directory listing."""
        return self.of_status(EvidenceStatus.LISTED)

    @property
    def verified(self) -> list[ItemVerification]:
        """Rows whose descriptor was actually read, including shared-descriptor reuse."""
        return [row for row in self.rows if row.status in {EvidenceStatus.VERIFIED, EvidenceStatus.SHARED}]

    @property
    def fresh_verified(self) -> list[ItemVerification]:
        """Rows that triggered a fresh descriptor read for their security ID."""
        return self.of_status(EvidenceStatus.VERIFIED)

    @property
    def shared(self) -> list[ItemVerification]:
        """Rows served from a same-volume shared-descriptor read."""
        return self.of_status(EvidenceStatus.SHARED)

    @property
    def record_hits(self) -> list[ItemVerification]:
        """Rows served from an existing persisted verification record."""
        return self.of_status(EvidenceStatus.RECORD_HIT)

    @property
    def failed(self) -> list[ItemVerification]:
        """Rows whose verification attempt failed."""
        return self.of_status(EvidenceStatus.FAILED)

    @property
    def complete(self) -> bool:
        """Whether no item is still in a failed state."""
        return not self.failed

    @property
    def state(self) -> str:
        """``complete`` when all attempted checks settled, otherwise ``incomplete``."""
        return "complete" if self.complete else "incomplete"

    def by_security_id(self, security_id: int) -> list[ItemVerification]:
        """Return all rows on this volume carrying the given security ID."""
        return [row for row in self.rows if row.security_id == security_id]

    def shared_groups(self) -> dict[int, list[str]]:
        """Map each verified security ID to the record identities sharing it."""
        groups: dict[int, list[str]] = {}
        for row in self.rows:
            if row.security_id is None:
                continue
            if row.status in {EvidenceStatus.VERIFIED, EvidenceStatus.SHARED}:
                groups.setdefault(row.security_id, []).append(row.record_id)
        return groups

    def summary(self) -> dict[str, Any]:
        """Return JSON-serializable counters and shared-descriptor groups."""
        counts = {status.value: len(self.of_status(status)) for status in EvidenceStatus}
        groups = {str(sid): record_ids for sid, record_ids in self.shared_groups().items() if len(record_ids) > 1}
        return {
            "volume_id": self.volume_id,
            "state": self.state,
            "total": len(self.rows),
            "counts": counts,
            "raw_descriptor_reads": sum(row.read_count for row in self.rows),
            "shared_groups": groups,
        }

    def to_dict(self) -> dict[str, Any]:
        """Serialize the whole report to a JSON-compatible dict."""
        return {
            "schema": VERIFICATION_SCHEMA,
            "report": "ReviewReport",
            "volume_id": self.volume_id,
            "generated_at": self.generated_at,
            "finished_at": self.finished_at,
            "state": self.state,
            "summary": self.summary(),
            "items": [row.to_dict() for row in self.rows],
        }

    def to_json(self, *, indent: int = 2) -> str:
        """Serialize the report to a JSON string."""
        return json.dumps(self.to_dict(), ensure_ascii=False, indent=indent)

    def write_json(self, path: str | Path) -> Path:
        """Write the report as JSON to ``path``."""
        path = Path(path)
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(self.to_json() + "\n", encoding="utf-8")
        return path

    def render(self) -> str:
        """Render a human-readable, evidence-labelled text report."""
        lines = [
            "NTFS security verification report",
            f"volume: {self.volume_id}",
            f"generated: {self.generated_at}",
            f"state: {self.state} ({len(self.failed)} failed)",
            (
                "counts: "
                f"listed={len(self.listed)} fresh_read={len(self.fresh_verified)} "
                f"shared={len(self.shared)} record_hit={len(self.record_hits)} failed={len(self.failed)}"
            ),
            "-" * 78,
        ]
        lines.extend(row.format_line() for row in self.rows)

        groups = self.summary()["shared_groups"]
        if groups:
            lines.append("-" * 78)
            lines.append("shared descriptor groups (same volume, one raw read per group):")
            for security_id, record_ids in groups.items():
                lines.append(f"  sid={security_id}: {', '.join(record_ids)}")

        if not self.complete:
            lines.append("-" * 78)
            lines.append("FAILED items must be retried successfully before the report is complete.")
        return "\n".join(lines)

    def retry_failed(self, reviewer: SecurityReviewer) -> ReviewReport:
        """Retry every failed row using ``reviewer`` and update this report in place."""
        return reviewer.retry_failed(self)


@dataclasses.dataclass
class _CachedDescriptor:
    """A per-volume, per-security-ID descriptor read result."""

    summary: DescriptorSummary
    descriptor: SecurityDescriptor
    location: LocationEvidence | None


def locate_security_id(secure: Secure, security_id: int) -> LocationEvidence | None:
    """Locate a security ID through the ``$SII`` index of a :class:`Secure` object.

    Args:
        secure: The per-volume ``$Secure`` parser.
        security_id: The security ID to locate.

    Returns:
        :class:`LocationEvidence` with the SDS offset and entry length, or ``None`` when
        the ``Secure`` object has no ``$SII`` index (callers then scan ``$SDS``).

    Raises:
        KeyError: If the ``$SII`` index has no entry for the security ID.
    """
    sii = getattr(secure, "sii", None)
    if sii is None:
        return None
    entry = sii.search(security_id)
    header = c_ntfs._SECURITY_DESCRIPTOR_HEADER(entry.data)
    return LocationEvidence(
        security_id=security_id,
        via="$SII",
        offset=int(header.Offset),
        length=int(header.Length),
        index_name=getattr(sii, "name", "$SII"),
    )


def coerce_review_item(
    item: ReviewItem | Mapping[str, Any] | Any,
    *,
    default_volume_id: str | None = None,
) -> ReviewItem:
    """Normalize a :class:`ReviewItem`, mapping dict or duck-typed object into a ReviewItem."""
    if isinstance(item, ReviewItem):
        if item.volume_id is None:
            item.volume_id = default_volume_id
        return item

    if isinstance(item, Mapping):
        record_id = item.get("record_id", item.get("record"))
        if record_id is None:
            raise TypeError("Mapping review item requires a 'record_id' or 'record' key")
        security_id = item.get("security_id", item.get("sid"))
        return ReviewItem(
            security_id=security_id,
            record_id=record_id,
            name=item.get("name"),
            path=item.get("path"),
            volume_id=item.get("volume_id", default_volume_id),
            source=item.get("source"),
            verify=bool(item.get("verify", True)),
            metadata=dict(item.get("metadata", {})),
        )

    record_id = getattr(item, "record_id", None) or getattr(item, "record", None) or getattr(item, "segment", None)
    if record_id is None:
        raise TypeError(f"Unsupported review item without record identity: {item!r}")
    security_id = getattr(item, "security_id", None)
    if security_id is None:
        security_id = getattr(item, "sid", None)
    return ReviewItem(
        security_id=security_id,
        record_id=record_id,
        name=getattr(item, "name", None),
        path=getattr(item, "path", None),
        volume_id=getattr(item, "volume_id", default_volume_id),
        source=getattr(item, "source", None),
        verify=bool(getattr(item, "verify", True)),
        metadata=dict(getattr(item, "metadata", {}) or {}),
    )


class SecurityReviewer:
    """Verify directory items against one volume's ``$Secure`` store.

    The reviewer owns the per-volume descriptor cache that guarantees two items sharing
    a security ID cause only one actual descriptor parse/read. It optionally consults
    and writes a :class:`VerificationStore` so results already recorded for the same
    volume and record identity are reused without reading the source again.

    Args:
        secure: The :class:`~dissect.ntfs.secure.Secure` instance for one source volume,
            or a compatible double implementing ``lookup(security_id)`` and optionally
            exposing ``sii`` and ``sds``.
        volume_id: Stable identity of the source volume. Supply an explicit label for
            cross-run record reuse and cross-volume isolation; otherwise the NTFS serial
            (when reachable) or an ephemeral id is used.
        store: Optional persistent :class:`VerificationStore`.
        source: Optional human-readable source material label (image path, backup set).
        volume_serial: Explicit volume serial, overriding automatic detection.
        clock: Optional zero-argument callable returning an ISO timestamp (testing).
    """

    def __init__(
        self,
        secure: Secure,
        *,
        volume_id: str | None = None,
        store: VerificationStore | None = None,
        source: str | None = None,
        volume_serial: int | None = None,
        clock: Callable[[], str] | None = None,
    ):
        self.secure = secure
        self.store = store
        self.source = source
        self.volume_serial = volume_serial if volume_serial is not None else self._detect_serial(secure)
        self.volume_id = volume_id or self._default_volume_id(source, self.volume_serial)
        self._clock = clock or utc_now_iso

        self._descriptor_cache: dict[int, _CachedDescriptor] = {}
        self._sid_owners: dict[int, list[str]] = {}
        self.rows: dict[str, ItemVerification] = {}

        #: Number of distinct security IDs for which a descriptor was successfully read.
        self.descriptor_reads = 0
        #: Number of cache-miss lookup attempts per security ID (including failures).
        self.lookup_attempts: dict[int, int] = {}
        #: Number of rows served from the same-volume shared-descriptor cache.
        self.shared_hits = 0

    def review(self, items: Iterable[ReviewItem | Mapping[str, Any] | Any]) -> ReviewReport:
        """Review all items and return a :class:`ReviewReport` for this volume."""
        report = ReviewReport(volume_id=self.volume_id, generated_at=self._clock())
        for raw_item in items:
            report.rows.append(self.review_item(raw_item))
        report.finished_at = self._clock()
        return report

    def inventory(self, items: Iterable[ReviewItem | Mapping[str, Any] | Any]) -> ReviewReport:
        """Record directory-only sightings for all items without reading descriptors."""
        listed: list[ReviewItem] = []
        for raw_item in items:
            item = coerce_review_item(raw_item, default_volume_id=self.volume_id)
            item.verify = False
            listed.append(item)
        return self.review(listed)

    def locate(self, security_id: int) -> LocationEvidence | None:
        """Locate a security ID via the volume's ``$SII`` index."""
        return locate_security_id(self.secure, security_id)

    def review_item(self, raw_item: ReviewItem | Mapping[str, Any] | Any) -> ItemVerification:
        """Review one item, applying record-hit and shared-descriptor deduplication."""
        item = coerce_review_item(raw_item, default_volume_id=self.volume_id)
        item.volume_id = self.volume_id
        key = str(item.record_id)

        if not item.verify:
            row = ItemVerification(
                item=item,
                volume_id=self.volume_id,
                status=EvidenceStatus.LISTED,
                security_id=item.security_id,
                evidence=["sid_seen"],
                updated_at=self._clock(),
            )
            self.rows[key] = row
            return row

        if self.store is not None:
            existing = self.store.get(self.volume_id, key)
            if (
                existing is not None
                and existing.status == EvidenceStatus.VERIFIED.value
                and (
                    item.security_id is None or existing.security_id is None or existing.security_id == item.security_id
                )
            ):
                row = ItemVerification(
                    item=item,
                    volume_id=self.volume_id,
                    status=EvidenceStatus.RECORD_HIT,
                    security_id=item.security_id if item.security_id is not None else existing.security_id,
                    record=existing,
                    attempts=existing.attempts,
                    read_count=0,
                    shared=existing.shared,
                    shared_record_ids=list(existing.shared_record_ids),
                    evidence=["sid_seen", "record_reused"],
                    updated_at=self._clock(),
                )
                self.rows[key] = row
                return row

        return self._verify(item)

    def retry_item(self, row: ItemVerification) -> ItemVerification:
        """Retry a failed row using the current source stream/state."""
        return self._verify(row.item, previous=row)

    def retry_failed(self, report: ReviewReport) -> ReviewReport:
        """Retry every failed row in ``report`` and replace them in place."""
        for index, row in enumerate(report.rows):
            if row.status == EvidenceStatus.FAILED:
                new_row = self.retry_item(row)
                report.rows[index] = new_row
                self.rows[new_row.record_id] = new_row
        report.finished_at = self._clock()
        return report

    def _verify(self, item: ReviewItem, *, previous: ItemVerification | None = None) -> ItemVerification:
        key = str(item.record_id)
        if previous is not None:
            attempts = previous.attempts + 1
        elif key in self.rows:
            attempts = self.rows[key].attempts + 1
        else:
            attempts = 1
        now = self._clock()

        evidence = ["sid_seen"] if item.security_id is not None else []
        location: LocationEvidence | None = None
        security_id = item.security_id

        try:
            if security_id is not None:
                location = locate_security_id(self.secure, security_id)
                if location is not None:
                    evidence.append("index_located")

            cached = self._descriptor_cache.get(security_id) if security_id is not None else None
            if cached is not None:
                owners = self._sid_owners.setdefault(security_id, [])
                shared_with = [owner for owner in owners if owner != key]
                if key not in owners:
                    owners.append(key)
                row = ItemVerification(
                    item=item,
                    volume_id=self.volume_id,
                    status=EvidenceStatus.SHARED,
                    security_id=security_id,
                    location=location or cached.location,
                    summary=cached.summary,
                    descriptor=cached.descriptor,
                    attempts=attempts,
                    read_count=0,
                    shared=True,
                    shared_record_ids=shared_with,
                    evidence=[*evidence, "descriptor_read_shared"],
                    updated_at=now,
                )
                self.shared_hits += 1
                self.rows[key] = row
                self._persist_record(row)
                return row

            if security_id is not None:
                self.lookup_attempts[security_id] = self.lookup_attempts.get(security_id, 0) + 1
            descriptor = self.secure.lookup(security_id)
        except Exception as exc:
            row = ItemVerification(
                item=item,
                volume_id=self.volume_id,
                status=EvidenceStatus.FAILED,
                security_id=security_id,
                location=location,
                attempts=attempts,
                evidence=evidence,
                error=str(exc),
                error_type=type(exc).__name__,
                error_stage="descriptor_read" if location is not None else "lookup",
                updated_at=now,
            )
            self.rows[key] = row
            return row

        summary = DescriptorSummary.from_descriptor(security_id, descriptor)  # type: ignore[arg-type]
        if security_id is not None:
            self._descriptor_cache[security_id] = _CachedDescriptor(summary, descriptor, location)
            self.descriptor_reads += 1
            owners = self._sid_owners.setdefault(security_id, [])
            if key not in owners:
                owners.append(key)

        row = ItemVerification(
            item=item,
            volume_id=self.volume_id,
            status=EvidenceStatus.VERIFIED,
            security_id=security_id,
            location=location,
            summary=summary,
            descriptor=descriptor,
            attempts=attempts,
            read_count=1,
            evidence=[*evidence, "descriptor_read"],
            updated_at=now,
        )
        self.rows[key] = row
        self._persist_record(row)
        return row

    def _persist_record(self, row: ItemVerification) -> None:
        if self.store is None:
            return
        record = VerificationRecord(
            volume_id=self.volume_id,
            record_id=row.record_id,
            security_id=row.security_id,
            name=row.name,
            path=row.item.path,
            source=row.item.source or self.source,
            volume_serial=self.volume_serial,
            status=EvidenceStatus.VERIFIED.value,
            located_via=row.location.via if row.location is not None else None,
            sds_offset=row.location.offset if row.location is not None else None,
            descriptor_length=row.location.length if row.location is not None else None,
            descriptor=row.summary.to_dict() if row.summary is not None else None,
            shared=row.shared,
            shared_record_ids=list(row.shared_record_ids),
            attempts=row.attempts,
            read_count=row.read_count,
            verified_at=row.updated_at,
        )
        self.store.save(record)
        row.record = record

    @staticmethod
    def _detect_serial(secure: Secure) -> int | None:
        record = getattr(secure, "record", None)
        ntfs = getattr(record, "ntfs", None)
        serial = getattr(ntfs, "serial", None)
        return int(serial) if isinstance(serial, int) else None

    @staticmethod
    def _default_volume_id(source: str | None, volume_serial: int | None) -> str:
        if source:
            return f"volume-{slugify(source)}"
        if volume_serial is not None:
            return f"ntfs-serial-{volume_serial:016x}"
        return f"volume-{uuid.uuid4().hex[:8]}"


@dataclasses.dataclass
class InvestigationReport:
    """Aggregated report across the two (or more) source volumes of one backup set."""

    reports: dict[str, ReviewReport] = dataclasses.field(default_factory=dict)
    generated_at: str = dataclasses.field(default_factory=utc_now_iso)

    @property
    def volumes(self) -> dict[str, ReviewReport]:
        """Mapping of volume id to its per-volume report."""
        return self.reports

    @property
    def rows(self) -> list[ItemVerification]:
        """All rows across all volumes."""
        return [row for report in self.reports.values() for row in report.rows]

    @property
    def failed(self) -> list[ItemVerification]:
        """All failed rows across volumes."""
        return [row for report in self.reports.values() for row in report.failed]

    @property
    def listed(self) -> list[ItemVerification]:
        """All directory-only rows across volumes."""
        return [row for report in self.reports.values() for row in report.listed]

    @property
    def record_hits(self) -> list[ItemVerification]:
        """All record-hit rows across volumes."""
        return [row for report in self.reports.values() for row in report.record_hits]

    @property
    def verified(self) -> list[ItemVerification]:
        """All rows whose descriptor was actually read, including shared reuse."""
        return [row for report in self.reports.values() for row in report.verified]

    @property
    def fresh_verified(self) -> list[ItemVerification]:
        """All rows that triggered a fresh descriptor read."""
        return [row for report in self.reports.values() for row in report.fresh_verified]

    @property
    def shared(self) -> list[ItemVerification]:
        """All rows served from a same-volume shared-descriptor read."""
        return [row for report in self.reports.values() for row in report.shared]

    @property
    def complete(self) -> bool:
        """Whether every volume report has no failed items."""
        return all(report.complete for report in self.reports.values())

    def volume_report(self, volume_id: str) -> ReviewReport | None:
        """Return the report for one volume."""
        return self.reports.get(volume_id)

    def by_security_id(self, security_id: int) -> dict[str, list[ItemVerification]]:
        """Group same-security-ID rows by volume; volumes are never merged."""
        return {volume_id: report.by_security_id(security_id) for volume_id, report in self.reports.items()}

    def to_dict(self) -> dict[str, Any]:
        """Serialize the multi-volume report to a JSON-compatible dict."""
        return {
            "schema": VERIFICATION_SCHEMA,
            "report": "InvestigationReport",
            "generated_at": self.generated_at,
            "state": "complete" if self.complete else "incomplete",
            "volumes": {volume_id: report.to_dict() for volume_id, report in self.reports.items()},
        }

    def write_json(self, path: str | Path) -> Path:
        """Write the multi-volume report as JSON to ``path``."""
        path = Path(path)
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(self.to_dict(), ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
        return path

    def render(self) -> str:
        """Render the full multi-volume text report."""
        lines = [
            f"NTFS backup investigation report ({len(self.reports)} source volumes)",
            f"generated: {self.generated_at}",
            f"state: {'complete' if self.complete else 'incomplete'}",
            "=" * 78,
        ]
        for report in self.reports.values():
            lines.append(report.render())
            lines.append("=" * 78)
        return "\n".join(lines)


class Investigation:
    """Drive verification over several NTFS volumes from one backup set.

    All volumes may share one optional :class:`VerificationStore`, but records and
    descriptor caches are always keyed/bound by volume identity, so equal security IDs
    on different volumes are verified independently.
    """

    def __init__(
        self,
        store: VerificationStore | None = None,
        *,
        record_dir: str | Path | None = None,
    ):
        if store is None and record_dir is not None:
            store = VerificationStore(record_dir)
        self.store = store
        self.reviewers: dict[str, SecurityReviewer] = {}
        self.reports: dict[str, ReviewReport] = {}

    def add_volume(
        self,
        volume_id: str,
        secure: Secure,
        *,
        source: str | None = None,
        volume_serial: int | None = None,
    ) -> SecurityReviewer:
        """Register one source volume and create its per-volume reviewer."""
        reviewer = SecurityReviewer(
            secure,
            volume_id=volume_id,
            store=self.store,
            source=source,
            volume_serial=volume_serial,
        )
        self.reviewers[volume_id] = reviewer
        return reviewer

    def review_volume(self, volume_id: str, items: Iterable[ReviewItem | Mapping[str, Any] | Any]) -> ReviewReport:
        """Review items for one registered volume."""
        reviewer = self.reviewers.get(volume_id)
        if reviewer is None:
            raise KeyError(f"Unknown source volume: {volume_id!r}; register it with add_volume() first")
        report = reviewer.review(items)
        self.reports[volume_id] = report
        return report

    def review(
        self,
        entries: Mapping[str, Iterable[ReviewItem | Mapping[str, Any] | Any]]
        | Iterable[tuple[str, Iterable[ReviewItem | Mapping[str, Any] | Any]]],
    ) -> InvestigationReport:
        """Review all volumes from a ``{volume_id: items}`` mapping or ``(volume_id, items)`` pairs."""
        if isinstance(entries, Mapping):
            items_by_volume = dict(entries)
        else:
            items_by_volume = {volume_id: list(items) for volume_id, items in entries}

        for volume_id, items in items_by_volume.items():
            if volume_id not in self.reviewers:
                raise KeyError(f"Unknown source volume: {volume_id!r}; register it with add_volume() first")
            self.reports[volume_id] = self.reviewers[volume_id].review(items)

        return InvestigationReport(reports=dict(self.reports))

    def retry_failed(self) -> InvestigationReport:
        """Retry failed items on every volume and return the updated investigation report."""
        for volume_id, report in self.reports.items():
            if report.failed:
                self.reviewers[volume_id].retry_failed(report)
        return InvestigationReport(reports=dict(self.reports))


def _as_directory_record(source: MftRecord | Any, path: str) -> MftRecord:
    if hasattr(source, "mft") and getattr(source, "mft", None) is not None and hasattr(source, "secure"):
        return source.mft.get(path)
    return source


def _join_in_volume_path(path: str, name: str | None) -> str:
    base = str(path).replace("/", "\\")
    if not base.endswith("\\"):
        base += "\\"
    return f"{base}{name or ''}"


def iter_directory_security_items(
    source: MftRecord | Any,
    path: str = "/",
    *,
    ignore_dos: bool = False,
    include_dot: bool = False,
) -> Iterator[ReviewItem]:
    """Enumerate a directory and yield items carrying the security IDs from metadata.

    This is the directory-browsing evidence stage: it reads the ``$I30`` index and the
    referenced records' ``$STANDARD_INFORMATION`` attributes but never opens ``$SDS``.

    Args:
        source: An :class:`~dissect.ntfs.ntfs.NTFS` instance or a directory
            :class:`~dissect.ntfs.mft.MftRecord`.
        path: In-volume path of the directory when ``source`` is an ``NTFS`` instance.
        ignore_dos: Skip DOS-only file name entries.
        include_dot: Include the ``.`` and ``..`` index entries.
    """
    directory = _as_directory_record(source, path)

    for entry in directory.iterdir(ignore_dos=ignore_dos):
        name = entry.attribute.file_name if entry.attribute is not None else None
        if name in {".", ".."} and not include_dot:
            continue

        segment: int | None = None
        security_id: int | None = None
        full_path: str | None = None
        try:
            referenced = entry.dereference()
            segment = referenced.segment
            full_path = referenced.full_path()
            information = referenced.attributes[ATTRIBUTE_TYPE_CODE.STANDARD_INFORMATION]
            if information:
                security_id = int(information[0].security_id)
        except (Error, OSError, EOFError, ValueError, KeyError):
            segment = segment_reference(entry.header.FileReference)

        yield ReviewItem(
            security_id=security_id,
            record_id=segment if segment is not None else "unknown",
            name=name,
            path=full_path or _join_in_volume_path(path, name),
            source="directory:$I30->$STANDARD_INFORMATION",
            metadata={"index_entry_offset": entry.offset},
        )


def review_ntfs(
    ntfs: Any,
    items: Iterable[ReviewItem | Mapping[str, Any] | Any] | None = None,
    *,
    volume_id: str | None = None,
    store: VerificationStore | None = None,
    record_dir: str | Path | None = None,
    path: str = "/",
) -> ReviewReport:
    """Convenience entry point: enumerate a volume directory and verify its items.

    Args:
        ntfs: A parsed :class:`~dissect.ntfs.ntfs.NTFS` volume with a ``$Secure`` store.
        items: Optional explicit items; when omitted the root directory is enumerated.
        volume_id: Stable source volume identity (defaults to the NTFS serial).
        store: Optional verification record store.
        record_dir: Optional directory used to construct a :class:`VerificationStore`.
        path: Directory path to enumerate when ``items`` is omitted.
    """
    if getattr(ntfs, "secure", None) is None:
        raise Error("NTFS volume has no $Secure security store")

    if store is None and record_dir is not None:
        store = VerificationStore(record_dir)

    if volume_id is None:
        serial = getattr(ntfs, "serial", None)
        volume_id = f"ntfs-serial-{int(serial):016x}" if isinstance(serial, int) else f"ntfs-{id(ntfs):x}"

    reviewer = SecurityReviewer(
        ntfs.secure,
        volume_id=volume_id,
        store=store,
        source=getattr(ntfs, "volume_name", None),
        volume_serial=getattr(ntfs, "serial", None),
    )
    if items is None:
        items = iter_directory_security_items(ntfs, path)
    return reviewer.review(items)


def _ace_signature(ace: Any) -> str:
    ace_type = getattr(getattr(ace, "header", None), "AceType", None)
    type_name = getattr(ace_type, "name", str(ace_type)) if ace_type is not None else "unknown"
    sid = getattr(ace, "sid", None)
    return "|".join(
        (
            type_name,
            str(getattr(ace, "mask", None)),
            str(getattr(ace, "flags", None)),
            str(sid) if sid is not None else "",
        )
    )


def _descriptor_fingerprint(
    security_id: int,
    owner: str | None,
    group: str | None,
    dacl_aces: list[Any],
    sacl_aces: list[Any],
) -> str:
    material = "\n".join(
        [
            str(security_id),
            owner or "",
            group or "",
            "DACL:" + ",".join(_ace_signature(ace) for ace in dacl_aces),
            "SACL:" + ",".join(_ace_signature(ace) for ace in sacl_aces),
        ]
    )
    return hashlib.sha256(material.encode()).hexdigest()
