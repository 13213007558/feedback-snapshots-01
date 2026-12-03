"""Optional cell-access evidence for :mod:`dissect.regf`.

The registry parser reads cells through a small number of choke points:

* :meth:`RegistryHive._cell_data` performs the actual physical reads from the
  backing file,
* :meth:`RegistryHive.cell` resolves a cell offset and keeps parsed cells in
  an LRU cache, so repeated logical accesses are served from memory,
* the index ``subkey`` implementations scan index blocks while resolving a
  name, and :meth:`KeyNode.subkey` / :meth:`KeyNode.value` are the lookup
  boundaries that can fail.

The :class:`EvidenceTracer` and :class:`EvidenceSession` in this module record
those three kinds of activity separately.  Evidence collection is opt-in and
does not change parsing behaviour when no tracer is attached.

A typical audit runs one :class:`EvidenceSession` per review pass::

    tracer = EvidenceTracer(source="case-001/SYSTEM")
    with tracer.session("enumerate") as first:
        hive = RegistryHive(fh, evidence=tracer)
        list(hive.root().subkeys())

    with hive.evidence_session("lookup") as second:
        key = hive.root().subkey("Control")

    print(second.reads)  # cells physically read during this pass
    print(second.cache_hits)  # cells logically accessed but served from cache
    print(second.failed_lookups)
"""

from __future__ import annotations

import io
import uuid
from contextlib import contextmanager
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from collections.abc import Iterator

__all__ = [
    "CATEGORY_BIG_DATA",
    "CATEGORY_INDEX",
    "CATEGORY_KEY",
    "CATEGORY_SECURITY",
    "CATEGORY_UNKNOWN",
    "CATEGORY_VALUE",
    "EVENT_CACHE_HIT",
    "EVENT_PHYSICAL_READ",
    "LOOKUP_ERROR",
    "LOOKUP_FOUND",
    "LOOKUP_NOT_FOUND",
    "CellEvent",
    "CellRef",
    "CountingFile",
    "EvidenceReport",
    "EvidenceSession",
    "EvidenceTracer",
    "IndexScan",
    "LookupRecord",
    "describe_signature",
    "new_hive_id",
]

#: Broad identity categories used to tell index blocks apart from the key or
#: value that a lookup ultimately returns.
CATEGORY_INDEX = "index"
CATEGORY_KEY = "key"
CATEGORY_VALUE = "value"
CATEGORY_SECURITY = "security"
CATEGORY_BIG_DATA = "big_data"
CATEGORY_UNKNOWN = "unknown"

#: Cell event kinds.
EVENT_PHYSICAL_READ = "physical_read"
EVENT_CACHE_HIT = "cache_hit"

#: Lookup outcomes.
LOOKUP_FOUND = "found"
LOOKUP_NOT_FOUND = "not_found"
LOOKUP_ERROR = "error"

#: Signature (the first two bytes of a cell body) -> (cell class name, category).
#: Mirrors ``_CELL_CLASSES`` in :mod:`dissect.regf.regf` without importing it,
#: so the evidence module stays dependency free.
SIGNATURE_DESCRIPTIONS: dict[bytes, tuple[str, str]] = {
    b"nk": ("KeyNode", CATEGORY_KEY),
    b"vk": ("KeyValue", CATEGORY_VALUE),
    b"ri": ("IndexRoot", CATEGORY_INDEX),
    b"li": ("IndexLeaf", CATEGORY_INDEX),
    b"lf": ("FastLeaf", CATEGORY_INDEX),
    b"lh": ("HashLeaf", CATEGORY_INDEX),
    b"sk": ("KeySecurity", CATEGORY_SECURITY),
    b"db": ("BigData", CATEGORY_BIG_DATA),
}


def new_hive_id() -> str:
    """Return a short, stable-enough identifier for one hive instance."""
    return f"regf-hive-{uuid.uuid4().hex[:12]}"


def describe_signature(signature: bytes) -> tuple[str, str]:
    """Describe a raw cell signature as ``(cell kind name, category)``."""
    return SIGNATURE_DESCRIPTIONS.get(bytes(signature[:2]), ("RawCell", CATEGORY_UNKNOWN))


def _hex_bytes(value: bytes) -> str:
    return bytes(value).hex()


@dataclass(frozen=True)
class CellRef:
    """Independent identity of a single cell.

    ``offset`` is the HCELL_INDEX value used inside the hive (relative to the
    start of the HBIN area); ``file_offset`` is the absolute position of the
    cell's size prefix in the backing file.  Two hives can share the same
    ``offset`` and ``name``; ``source`` and ``hive_id`` disambiguate the
    original file each reference belongs to.
    """

    offset: int | None
    signature: bytes
    kind: str
    category: str
    source: str
    hive_id: str
    name: str | None = None
    file_offset: int | None = None

    @classmethod
    def from_cell(
        cls,
        offset: int | None,
        cell: Any,
        source: str,
        hive_id: str,
        hbin_offset: int,
    ) -> CellRef:
        signature = getattr(cell, "__signature__", b"") or b""
        kind = type(cell).__name__
        _, category = describe_signature(signature)
        name = getattr(cell, "name", None)
        return cls(
            offset=offset,
            signature=bytes(signature),
            kind=kind,
            category=category,
            source=source,
            hive_id=hive_id,
            name=name if isinstance(name, str) else None,
            file_offset=hbin_offset + offset if offset is not None else None,
        )

    @classmethod
    def from_signature(
        cls,
        offset: int,
        signature: bytes,
        source: str,
        hive_id: str,
        hbin_offset: int,
        *,
        name: str | None = None,
    ) -> CellRef:
        kind, category = describe_signature(signature)
        return cls(
            offset=offset,
            signature=bytes(signature[:2]),
            kind=kind,
            category=category,
            source=source,
            hive_id=hive_id,
            name=name,
            file_offset=hbin_offset + offset,
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "offset": self.offset,
            "offset_hex": hex(self.offset),
            "file_offset": self.file_offset,
            "file_offset_hex": hex(self.file_offset) if self.file_offset is not None else None,
            "signature": _hex_bytes(self.signature),
            "kind": self.kind,
            "category": self.category,
            "name": self.name,
            "source": self.source,
            "hive_id": self.hive_id,
        }


@dataclass
class CellEvent:
    """One cell-level access observed during an evidence session.

    ``kind`` is :data:`EVENT_PHYSICAL_READ` when the cell bytes were read from
    the backing file, or :data:`EVENT_CACHE_HIT` when a logical
    ``RegistryHive.cell`` access was served by the parsed-cell cache.
    """

    seq: int
    kind: str
    offset: int
    source: str
    hive_id: str
    session: str
    signature: bytes = b""
    cell_kind: str = "RawCell"
    category: str = CATEGORY_UNKNOWN
    file_offset: int | None = None
    cell_size: int | None = None
    allocated: bool | None = None
    via: str = "cell_data"
    name: str | None = None
    detail: dict[str, Any] = field(default_factory=dict)

    @property
    def ref(self) -> CellRef:
        return CellRef(
            offset=self.offset,
            signature=self.signature,
            kind=self.cell_kind,
            category=self.category,
            source=self.source,
            hive_id=self.hive_id,
            name=self.name,
            file_offset=self.file_offset,
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "seq": self.seq,
            "kind": self.kind,
            "offset": self.offset,
            "offset_hex": hex(self.offset),
            "file_offset": self.file_offset,
            "file_offset_hex": hex(self.file_offset) if self.file_offset is not None else None,
            "signature": _hex_bytes(self.signature),
            "cell_kind": self.cell_kind,
            "category": self.category,
            "name": self.name,
            "cell_size": self.cell_size,
            "allocated": self.allocated,
            "via": self.via,
            "source": self.source,
            "hive_id": self.hive_id,
            "session": self.session,
            "detail": self.detail,
        }


@dataclass
class IndexScan:
    """The scan of one index block while resolving a name.

    ``index`` identifies the index block itself (category ``index``);
    ``entry_offsets`` lists every candidate cell reference the index contains
    and ``matched_offset`` is the entry that led to the returned key, or
    ``None`` when the name was absent.
    """

    seq: int
    session: str
    source: str
    hive_id: str
    index: CellRef
    name: str
    count: int
    entry_offsets: list[int]
    matched_offset: int | None
    entries: list[dict[str, Any]] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "seq": self.seq,
            "session": self.session,
            "source": self.source,
            "hive_id": self.hive_id,
            "name": self.name,
            "index": self.index.to_dict(),
            "count": self.count,
            "entry_offsets": self.entry_offsets,
            "entry_offsets_hex": [hex(offset) for offset in self.entry_offsets],
            "matched_offset": self.matched_offset,
            "matched_offset_hex": hex(self.matched_offset) if self.matched_offset is not None else None,
            "entries": self.entries,
        }


@dataclass
class LookupRecord:
    """A single key-subkey or value lookup and its outcome.

    ``target`` is the independently identified key or value cell that was
    returned; ``scans`` are the index blocks scanned on the way.  A lookup
    that raised :class:`~dissect.regf.exceptions.RegistryKeyNotFoundError` or
    :class:`~dissect.regf.exceptions.RegistryValueNotFoundError` has
    ``status`` set to :data:`LOOKUP_NOT_FOUND` and is listed by
    :attr:`EvidenceSession.failed_lookups`.
    """

    seq: int
    session: str
    source: str
    hive_id: str
    lookup_kind: str
    name: str
    status: str
    target: CellRef | None = None
    served_from: str | None = None
    scans: list[IndexScan] = field(default_factory=list)
    examined: list[CellRef] = field(default_factory=list)
    error: str | None = None

    @property
    def completed(self) -> bool:
        return self.status == LOOKUP_FOUND

    def to_dict(self) -> dict[str, Any]:
        return {
            "seq": self.seq,
            "session": self.session,
            "source": self.source,
            "hive_id": self.hive_id,
            "lookup_kind": self.lookup_kind,
            "name": self.name,
            "status": self.status,
            "served_from": self.served_from,
            "target": self.target.to_dict() if self.target is not None else None,
            "scanned_indexes": [scan.to_dict() for scan in self.scans],
            "examined_cells": [ref.to_dict() for ref in self.examined],
            "error": self.error,
        }


@dataclass
class EvidenceReport:
    """Immutable-ish snapshot of one :class:`EvidenceSession`."""

    session: str
    source: str
    hive_id: str
    reads: list[CellEvent]
    cache_hits: list[CellEvent]
    lookups: list[LookupRecord]
    scans: list[IndexScan]

    @property
    def failed_lookups(self) -> list[LookupRecord]:
        return [lookup for lookup in self.lookups if lookup.status != LOOKUP_FOUND]

    def summary(self) -> dict[str, int]:
        return {
            "physical_reads": len(self.reads),
            "cache_hits": len(self.cache_hits),
            "index_scans": len(self.scans),
            "lookups": len(self.lookups),
            "failed_lookups": len(self.failed_lookups),
        }

    def to_dict(self) -> dict[str, Any]:
        return {
            "session": self.session,
            "source": self.source,
            "hive_id": self.hive_id,
            "summary": self.summary(),
            "physical_reads": [event.to_dict() for event in self.reads],
            "cache_hits": [event.to_dict() for event in self.cache_hits],
            "index_scans": [scan.to_dict() for scan in self.scans],
            "lookups": [lookup.to_dict() for lookup in self.lookups],
            "failed_lookups": [lookup.to_dict() for lookup in self.failed_lookups],
        }


class EvidenceSession:
    """An isolated evidence ledger for one review pass.

    Sessions are created by :meth:`EvidenceTracer.start` or used as a context
    manager via :meth:`EvidenceTracer.session`.  Records never leak between
    sessions: a later review only contains activity that happened while it was
    active, even though the parsed-cell cache (and the backing file) is shared.
    """

    def __init__(self, tracer: EvidenceTracer, name: str):
        self.tracer = tracer
        self.name = name
        self.cell_events: list[CellEvent] = []
        self.scans: list[IndexScan] = []
        self.lookups: list[LookupRecord] = []
        self._open_lookups: list[LookupRecord] = []
        self._seq = 0
        self.closed = False

    def next_seq(self) -> int:
        self._seq += 1
        return self._seq

    @property
    def source(self) -> str:
        return self.tracer.source

    @property
    def hive_id(self) -> str:
        return self.tracer.hive_id

    @property
    def reads(self) -> list[CellEvent]:
        """Cells whose bytes were physically read from the original file."""
        return [event for event in self.cell_events if event.kind == EVENT_PHYSICAL_READ]

    @property
    def cache_hits(self) -> list[CellEvent]:
        """Cells logically accessed through ``hive.cell`` and served from cache."""
        return [event for event in self.cell_events if event.kind == EVENT_CACHE_HIT]

    @property
    def failed_lookups(self) -> list[LookupRecord]:
        """Lookups that did not return a key or value."""
        return [lookup for lookup in self.lookups if lookup.status != LOOKUP_FOUND]

    def read_offsets(self) -> set[int]:
        return {event.offset for event in self.reads}

    def cache_hit_offsets(self) -> set[int]:
        return {event.offset for event in self.cache_hits}

    def report(self) -> EvidenceReport:
        return EvidenceReport(
            session=self.name,
            source=self.source,
            hive_id=self.hive_id,
            reads=list(self.reads),
            cache_hits=list(self.cache_hits),
            lookups=list(self.lookups),
            scans=list(self.scans),
        )

    def to_dict(self) -> dict[str, Any]:
        return self.report().to_dict()

    def close(self) -> None:
        """Detach this session from its tracer (idempotent)."""
        if not self.closed:
            self.closed = True
            self.tracer._detach(self)


class EvidenceTracer:
    """Owns the evidence sessions for one :class:`~dissect.regf.RegistryHive`.

    The tracer is attached to a hive through the ``evidence`` argument of
    :class:`~dissect.regf.RegistryHive` or via
    :meth:`~dissect.regf.RegistryHive.start_evidence`.  All hook methods are
    called by the parser at the cell/read/lookup choke points and are safe to
    call when no session is active (events are then discarded).
    """

    def __init__(self, *, source: str = "", hive_id: str | None = None):
        self.source = source
        self.hive_id = hive_id or new_hive_id()
        self.sessions: list[EvidenceSession] = []
        self._stack: list[EvidenceSession] = []

    def bind(self, *, source: str, hive_id: str) -> None:
        """Align source identity with the hive this tracer is attached to."""
        self.source = source
        self.hive_id = hive_id

    @property
    def active(self) -> EvidenceSession | None:
        return self._stack[-1] if self._stack else None

    @property
    def current(self) -> EvidenceSession | None:
        """Alias for :attr:`active`."""
        return self.active

    # Convenience delegates for the active session, so the opt-in style
    # ``RegistryHive(fh, evidence=True)`` can be inspected via
    # ``hive.evidence.reads`` / ``hive.evidence.cache_hits`` /
    # ``hive.evidence.failed_lookups`` without managing sessions.
    @property
    def cell_events(self) -> list[CellEvent]:
        return self.active.cell_events if self.active is not None else []

    @property
    def reads(self) -> list[CellEvent]:
        """Physical cell reads recorded in the active session."""
        return self.active.reads if self.active is not None else []

    @property
    def cache_hits(self) -> list[CellEvent]:
        """Cells served from the parsed-cell cache in the active session."""
        return self.active.cache_hits if self.active is not None else []

    @property
    def scans(self) -> list[IndexScan]:
        """Index blocks scanned in the active session."""
        return self.active.scans if self.active is not None else []

    @property
    def lookups(self) -> list[LookupRecord]:
        """All lookup records in the active session."""
        return self.active.lookups if self.active is not None else []

    @property
    def failed_lookups(self) -> list[LookupRecord]:
        """Incomplete lookups in the active session."""
        return self.active.failed_lookups if self.active is not None else []

    def start(self, name: str | None = None) -> EvidenceSession:
        """Start (and activate) a new isolated review session."""
        session_name = name or f"review-{len(self.sessions) + 1}"
        session = EvidenceSession(self, session_name)
        self.sessions.append(session)
        self._stack.append(session)
        return session

    @contextmanager
    def session(self, name: str | None = None) -> Iterator[EvidenceSession]:
        """Start a session; use as ``with tracer.session("name") as evidence:``."""
        session = self.start(name)
        try:
            yield session
        finally:
            session.close()

    def _detach(self, session: EvidenceSession) -> None:
        try:
            self._stack.remove(session)
        except ValueError:
            pass

    def report(self) -> EvidenceReport | None:
        """Report of the active session, or ``None`` when no session is active."""
        session = self.active
        return session.report() if session is not None else None

    # -- parser hooks -------------------------------------------------------

    def record_physical_read(
        self,
        *,
        offset: int,
        hbin_offset: int,
        size: int | None,
        allocated: bool | None,
        data: bytes,
        via: str,
    ) -> None:
        session = self.active
        if session is None:
            return

        signature = bytes(data[:2])
        kind, category = describe_signature(signature)
        event = CellEvent(
            seq=session.next_seq(),
            kind=EVENT_PHYSICAL_READ,
            offset=offset,
            source=self.source,
            hive_id=self.hive_id,
            session=session.name,
            signature=signature,
            cell_kind=kind,
            category=category,
            file_offset=hbin_offset + offset,
            cell_size=size,
            allocated=allocated,
            via=via,
        )
        session.cell_events.append(event)

    def record_cache_hit(self, *, offset: int, cell: Any, hbin_offset: int) -> None:
        session = self.active
        if session is None:
            return

        ref = CellRef.from_cell(offset, cell, self.source, self.hive_id, hbin_offset)
        event = CellEvent(
            seq=session.next_seq(),
            kind=EVENT_CACHE_HIT,
            offset=offset,
            source=self.source,
            hive_id=self.hive_id,
            session=session.name,
            signature=ref.signature,
            cell_kind=ref.kind,
            category=ref.category,
            file_offset=ref.file_offset,
            name=ref.name,
        )
        session.cell_events.append(event)

    def begin_lookup(self, lookup_kind: str, name: str) -> LookupRecord | None:
        session = self.active
        if session is None:
            return None

        record = LookupRecord(
            seq=session.next_seq(),
            session=session.name,
            source=self.source,
            hive_id=self.hive_id,
            lookup_kind=lookup_kind,
            name=name,
            status=LOOKUP_FOUND,  # provisional; finish_* updates it
        )
        session._open_lookups.append(record)
        return record

    def record_scan(
        self,
        *,
        index: Any,
        name: str,
        entry_offsets: list[int],
        matched_offset: int | None,
        entries: list[dict[str, Any]] | None = None,
    ) -> None:
        session = self.active
        if session is None:
            return

        index_offset = getattr(index, "offset", None)
        ref = CellRef.from_cell(index_offset, index, self.source, self.hive_id, index.hive._hbin_offset)
        scan = IndexScan(
            seq=session.next_seq(),
            session=session.name,
            source=self.source,
            hive_id=self.hive_id,
            index=ref,
            name=name,
            count=int(getattr(index, "count", len(entry_offsets))),
            entry_offsets=list(entry_offsets),
            matched_offset=matched_offset,
            entries=list(entries or []),
        )
        session.scans.append(scan)

        if session._open_lookups:
            session._open_lookups[-1].scans.append(scan)

    def record_examined(self, record: LookupRecord | None, ref: CellRef) -> None:
        if record is not None:
            record.examined.append(ref)

    def finish_lookup(
        self,
        record: LookupRecord | None,
        *,
        status: str,
        target: CellRef | None = None,
        served_from: str | None = None,
        error: str | None = None,
    ) -> None:
        session = self.active
        if record is None or session is None:
            return

        record.status = status
        record.target = target
        record.served_from = served_from
        record.error = error

        if record in session._open_lookups:
            session._open_lookups.remove(record)
        session.lookups.append(record)

    def record_name_cache_hit(self, *, name: str, cached_key: Any) -> None:
        """Record a hit in ``KeyNode._cache`` (name -> KeyNode)."""
        session = self.active
        if session is None:
            return

        record = LookupRecord(
            seq=session.next_seq(),
            session=session.name,
            source=self.source,
            hive_id=self.hive_id,
            lookup_kind="subkey",
            name=name,
            status=LOOKUP_FOUND,
            target=CellRef.from_cell(
                getattr(cached_key, "offset", None),
                cached_key,
                self.source,
                self.hive_id,
                cached_key.hive._hbin_offset,
            ),
            served_from="key_name_cache",
        )
        session.lookups.append(record)


class CountingFile:
    """In-memory binary file wrapper that independently counts physical I/O.

    Wrap the raw hive image bytes to get a ground-truth account of the reads
    performed by the parser.  The evidence trail can then be reconciled against
    :attr:`read_ranges` (one ``(position, length)`` tuple per ``read`` call).
    """

    def __init__(self, data: bytes, name: str = "counting-memory-hive"):
        self._buffer = io.BytesIO(data)
        self.name = name
        self.read_calls = 0
        self.bytes_read = 0
        self.read_ranges: list[tuple[int, int]] = []
        self.seek_calls = 0

    def seek(self, offset: int, whence: int = io.SEEK_SET) -> int:
        self.seek_calls += 1
        return self._buffer.seek(offset, whence)

    def tell(self) -> int:
        return self._buffer.tell()

    def read(self, size: int = -1) -> bytes:
        position = self._buffer.tell()
        chunk = self._buffer.read(size)
        self.read_calls += 1
        self.bytes_read += len(chunk)
        self.read_ranges.append((position, len(chunk)))
        return chunk

    def close(self) -> None:
        self._buffer.close()


def counting_hive_file(data: bytes, name: str = "counting-memory-hive") -> CountingFile:
    """Create a :class:`CountingFile` over ``data`` (convenience constructor)."""
    return CountingFile(data, name=name)
