"""Unified, resumable pagination importer for EVT and EVTX logs.

The importer is the single entry point for the two Windows event log formats. It pages
the ordered records produced by :class:`dissect.eventlog.Evt` and
:class:`dissect.eventlog.Evtx`, optionally parses the next page in a background
prefetch thread, and only advances the durable recovery point after the business
database acknowledges a batch.

A recovery bookmark (JSON file, opt-in via ``bookmark_path``) keeps three things
explicitly separate:

* **source identity** -- format, resolved path, size, mtime and a SHA-256 content
  fingerprint of the exact archive the cursor belongs to;
* **parsed position** -- the furthest page the reader has parsed (which may run ahead
  of delivery because of prefetch);
* **confirmed batches** -- the batches the business database acknowledged and the
  physical cursor of the last confirmed batch. Recovery always resumes from the
  confirmed cursor, so a page that was parsed and sent but never confirmed is replayed
  (at-least-once delivery; the business side deduplicates).

Cursor coordinates are absolute file offsets at record boundaries (or EVTX chunk
boundaries). EVT cursors may sit on either side of the circular ring interval and EVTX
cursors may sit exactly between two 64 KiB chunks. If the archive is replaced or another
file with reused record numbers is pointed at the bookmark,
:class:`BookmarkSourceMismatch` is raised instead of silently resuming.

Without a bookmark the importer is a plain ordered paginated reader: records are
delivered in the same order as the underlying parsers.
"""

from __future__ import annotations

import hashlib
import io
import json
import os
import queue
import threading
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import TYPE_CHECKING, Protocol

from dissect.eventlog.evt.evt import Evt
from dissect.eventlog.evtx.evtx import Evtx
from dissect.eventlog.exceptions import BookmarkFormatError, BookmarkSourceMismatch, Error

if TYPE_CHECKING:
    from collections.abc import Callable, Iterator, Mapping
    from typing import Any, BinaryIO

BOOKMARK_FORMAT = "dissect.eventlog.recovery-bookmark"
BOOKMARK_VERSION = 1
DEFAULT_PAGE_SIZE = 100

EVT_SIGNATURE = b"LfLe"
EVTX_SIGNATURE = b"ElfFile\x00"

_HASH_BLOCK = 1024 * 1024


class ImporterError(Error):
    """Base class for importer failures."""


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def detect_source_kind(head: bytes) -> str:
    """Detect ``"evt"`` or ``"evtx"`` from the first bytes of an archive."""
    if head[: len(EVTX_SIGNATURE)] == EVTX_SIGNATURE:
        return "evtx"
    # The EVT header starts with the 4-byte HeaderSize; the LfLe signature follows it.
    if len(head) >= 8 and head[4 : 4 + len(EVT_SIGNATURE)] == EVT_SIGNATURE:
        return "evt"
    raise ImporterError(f"Unrecognized Windows event log signature: {head[:8]!r}")


def _hash_stream(fh: BinaryIO) -> str:
    digest = hashlib.sha256()
    while True:
        block = fh.read(_HASH_BLOCK)
        if not block:
            break
        digest.update(block)
    return digest.hexdigest()


@dataclass(frozen=True)
class SourceIdentity:
    """Immutable identity of the exact source archive a bookmark is bound to."""

    kind: str
    path: str | None
    size: int
    mtime_ns: int | None
    sha256: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "kind": self.kind,
            "path": self.path,
            "size": self.size,
            "mtime_ns": self.mtime_ns,
            "sha256": self.sha256,
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> SourceIdentity:
        try:
            return cls(
                kind=str(data["kind"]),
                path=data.get("path"),
                size=int(data["size"]),
                mtime_ns=data.get("mtime_ns"),
                sha256=str(data["sha256"]),
            )
        except (KeyError, TypeError, ValueError) as exc:
            raise BookmarkFormatError(f"Invalid source identity in bookmark: {exc}") from exc

    @property
    def source_id(self) -> str:
        material = json.dumps(self.to_dict(), sort_keys=True, separators=(",", ":"))
        return hashlib.sha256(material.encode("utf-8")).hexdigest()[:24]

    def describe(self) -> str:
        location = self.path if self.path is not None else "<binary stream>"
        return f"{self.kind} archive {location} (size={self.size}, sha256={self.sha256[:16]})"

    def compatibility_differences(self, other: SourceIdentity) -> list[str]:
        """Return human-readable reasons why ``other`` is not the bookmarked archive."""
        differences: list[str] = []
        if self.kind != other.kind:
            differences.append(f"format kind {self.kind!r} != {other.kind!r}")
        if (self.path or None) != (other.path or None):
            differences.append(f"path {self.path!r} != {other.path!r}")
        if self.size != other.size:
            differences.append(f"size {self.size} != {other.size}")
        if self.sha256 != other.sha256:
            differences.append("content sha256 differs")
        return differences


def build_source_identity(source: str | Path | BinaryIO) -> SourceIdentity:
    """Fingerprint a path or seekable binary stream, detecting the format along the way."""
    if isinstance(source, str | Path):
        path = Path(source).expanduser().resolve()
        with path.open("rb") as fh:
            head = fh.read(8)
            kind = detect_source_kind(head)
            fh.seek(0)
            digest = _hash_stream(fh)
        stat_result = path.stat()
        return SourceIdentity(
            kind=kind,
            path=str(path),
            size=stat_result.st_size,
            mtime_ns=stat_result.st_mtime_ns,
            sha256=digest,
        )

    if not hasattr(source, "read"):
        raise ImporterError(f"Unsupported source {source!r}: expected a path-like object or a binary file-like object")

    fh = source
    head = fh.read(8)
    kind = detect_source_kind(head)
    fh.seek(0)
    digest = _hash_stream(fh)
    try:
        size = fh.seek(0, io.SEEK_END)
        fh.seek(0)
    except (OSError, AttributeError, TypeError):
        size = -1
    return SourceIdentity(kind=kind, path=None, size=size, mtime_ns=None, sha256=digest)


@dataclass(frozen=True)
class Cursor:
    """A serializable physical resume position.

    ``offset`` is an absolute file offset of a record boundary (or an EVTX chunk
    boundary). ``chunk_index`` is only populated for EVTX sources.
    """

    kind: str
    offset: int
    chunk_index: int | None = None

    def to_dict(self) -> dict[str, Any]:
        data: dict[str, Any] = {"kind": self.kind, "offset": self.offset}
        if self.chunk_index is not None:
            data["chunk_index"] = self.chunk_index
        return data

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> Cursor:
        try:
            chunk_index = data.get("chunk_index")
            return cls(
                kind=str(data["kind"]),
                offset=int(data["offset"]),
                chunk_index=int(chunk_index) if chunk_index is not None else None,
            )
        except (KeyError, TypeError, ValueError) as exc:
            raise BookmarkFormatError(f"Invalid cursor in bookmark: {exc}") from exc


@dataclass(frozen=True)
class ImportRecord:
    """One record in the unified stream, preserving the original parser object."""

    source_kind: str
    order: int
    number: int | None
    timestamp: datetime | None
    raw: Any

    @property
    def record_key(self) -> str:
        """Stable within a source identity; combined with the source id for global use."""
        identifier = self.number if self.number is not None else self.order
        return f"{self.source_kind}:{identifier}"


@dataclass
class Batch:
    """A page of records with the physical cursors at both ends."""

    source_id: str
    sequence: int
    records: list[ImportRecord]
    start_cursor: Cursor
    end_cursor: Cursor
    start_order: int
    end_order: int

    @property
    def batch_id(self) -> str:
        return f"{self.source_id}:page-{self.sequence:06d}"

    @property
    def record_numbers(self) -> list[int | None]:
        return [record.number for record in self.records]


@dataclass
class Bookmark:
    """Persistent recovery state separating source, parsed position and confirmed batches."""

    source: SourceIdentity
    page_size: int
    created_at: str
    updated_at: str
    format: str = BOOKMARK_FORMAT
    version: int = BOOKMARK_VERSION
    confirmed_sequence: int = 0
    confirmed_batch_ids: list[str] = field(default_factory=list)
    confirmed_cursor: Cursor | None = None
    confirmed_records: int = 0
    parsed_sequence: int = 0
    parsed_batch_ids: list[str] = field(default_factory=list)
    parsed_cursor: Cursor | None = None
    parsed_records: int = 0
    completed: bool = False
    extra: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "format": self.format,
            "version": self.version,
            "source": self.source.to_dict(),
            "page_size": self.page_size,
            "created_at": self.created_at,
            "updated_at": self.updated_at,
            "completed": self.completed,
            "confirmed": {
                "sequence": self.confirmed_sequence,
                "batch_ids": list(self.confirmed_batch_ids),
                "records": self.confirmed_records,
                "cursor": self.confirmed_cursor.to_dict() if self.confirmed_cursor else None,
            },
            "parsed": {
                "sequence": self.parsed_sequence,
                "batch_ids": list(self.parsed_batch_ids),
                "records": self.parsed_records,
                "cursor": self.parsed_cursor.to_dict() if self.parsed_cursor else None,
            },
            "extra": dict(self.extra),
        }

    def to_json(self) -> str:
        return json.dumps(self.to_dict(), indent=2, sort_keys=False, ensure_ascii=False)

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> Bookmark:
        if data.get("format") != BOOKMARK_FORMAT:
            raise BookmarkFormatError(f"Not a {BOOKMARK_FORMAT!r} bookmark (format={data.get('format')!r})")
        version = data.get("version")
        if version != BOOKMARK_VERSION:
            raise BookmarkFormatError(f"Unsupported bookmark version {version!r} (expected {BOOKMARK_VERSION})")

        source = SourceIdentity.from_dict(data["source"]) if "source" in data else None
        if source is None:
            raise BookmarkFormatError("Bookmark is missing its source identity")

        confirmed = data.get("confirmed") or {}
        parsed = data.get("parsed") or {}

        def _cursor(section: Mapping[str, Any]) -> Cursor | None:
            raw_cursor = section.get("cursor")
            return Cursor.from_dict(raw_cursor) if raw_cursor else None

        try:
            return cls(
                source=source,
                page_size=int(data.get("page_size", DEFAULT_PAGE_SIZE)),
                created_at=str(data.get("created_at", "")),
                updated_at=str(data.get("updated_at", "")),
                completed=bool(data.get("completed", False)),
                confirmed_sequence=int(confirmed.get("sequence", 0)),
                confirmed_batch_ids=[str(batch_id) for batch_id in confirmed.get("batch_ids", [])],
                confirmed_records=int(confirmed.get("records", 0)),
                confirmed_cursor=_cursor(confirmed),
                parsed_sequence=int(parsed.get("sequence", 0)),
                parsed_batch_ids=[str(batch_id) for batch_id in parsed.get("batch_ids", [])],
                parsed_records=int(parsed.get("records", 0)),
                parsed_cursor=_cursor(parsed),
                extra=dict(data.get("extra", {})),
            )
        except (KeyError, TypeError, ValueError) as exc:
            raise BookmarkFormatError(f"Malformed bookmark contents: {exc}") from exc


class BookmarkStore:
    """JSON bookmark file with atomic replacement."""

    def __init__(self, path: str | Path) -> None:
        self.path = Path(path)

    def exists(self) -> bool:
        return self.path.exists()

    def load(self) -> Bookmark | None:
        if not self.path.exists():
            return None
        try:
            data = json.loads(self.path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            raise BookmarkFormatError(f"Cannot read bookmark file {self.path}: {exc}") from exc
        return Bookmark.from_dict(data)

    def save(self, bookmark: Bookmark) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        temporary = self.path.with_name(f".{self.path.name}.tmp-{os.getpid()}-{threading.get_ident()}")
        try:
            temporary.write_text(bookmark.to_json(), encoding="utf-8")
            temporary.replace(self.path)
        except BaseException:
            try:
                temporary.unlink(missing_ok=True)
            except OSError:
                pass
            raise


class BusinessSink(Protocol):
    """The business database side of the delivery contract.

    ``receive`` hands a parsed page to the business system (the records may be stored
    but the batch is not yet committed/acknowledged). ``confirm`` is the business
    acknowledgement that makes the batch delivered; the bookmark advances only after it.
    """

    def receive(self, batch: Batch) -> None: ...

    def confirm(self, batch_id: str) -> None: ...


class InMemoryBusinessDB:
    """In-process business database used by local samples and tests.

    It records every received record and the duplicate keys observed on replay, which
    makes the at-least-once overlap (the range the business receives twice) explicit.
    """

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self.received_records: list[ImportRecord] = []
        self.received_batch_ids: list[str] = []
        self.confirmed_batch_ids: set[str] = set()
        self.duplicate_records: list[ImportRecord] = []
        self.duplicate_record_keys: list[str] = []
        self.receive_calls = 0
        self.confirm_calls = 0
        self._seen_keys: set[str] = set()

    def receive(self, batch: Batch) -> None:
        with self._lock:
            self.receive_calls += 1
            self.received_batch_ids.append(batch.batch_id)
            for record in batch.records:
                if record.record_key in self._seen_keys:
                    self.duplicate_records.append(record)
                    self.duplicate_record_keys.append(record.record_key)
                else:
                    self._seen_keys.add(record.record_key)
                self.received_records.append(record)

    def confirm(self, batch_id: str) -> None:
        with self._lock:
            self.confirm_calls += 1
            self.confirmed_batch_ids.add(batch_id)

    @property
    def received_numbers(self) -> list[int | None]:
        return [record.number for record in self.received_records]

    @property
    def duplicate_numbers(self) -> list[int | None]:
        return [record.number for record in self.duplicate_records]

    def seen_keys(self) -> set[str]:
        with self._lock:
            return set(self._seen_keys)


@dataclass
class ImportHooks:
    """Deterministic control points for scenarios and tests.

    ``on_page_parsed`` runs on the prefetch thread (when prefetch is enabled) after a
    page is parsed and before it is queued. The ``on_page_received`` /
    ``on_page_confirmed`` callbacks run on the delivery thread; returning ``True``
    requests a graceful stop at that stage.
    """

    on_page_parsed: Callable[[Batch], None] | None = None
    on_page_received: Callable[[Batch], bool] | None = None
    on_page_confirmed: Callable[[Batch], bool] | None = None


@dataclass
class ImportResult:
    """Outcome of one :meth:`LogImporter.run` invocation."""

    source: SourceIdentity
    batches: list[Batch]
    records_sent: list[ImportRecord]
    stopped: bool
    stop_stage: str | None
    completed: bool
    bookmark: Bookmark | None
    sink: BusinessSink

    @property
    def sent_numbers(self) -> list[int | None]:
        return [record.number for record in self.records_sent]

    @property
    def sent_keys(self) -> list[str]:
        return [record.record_key for record in self.records_sent]


@dataclass
class _PositionedRecord:
    number: int | None
    timestamp: datetime | None
    raw: Any
    start_cursor: Cursor
    end_cursor: Cursor


class _SourceAdapter:
    """Opens the right parser for a source and yields position-aware records."""

    def __init__(self, source: str | Path | BinaryIO, identity: SourceIdentity) -> None:
        self._source = source
        self.identity = identity
        self._fh: BinaryIO | None = None
        self._owns_handle = False

    def __enter__(self) -> _SourceAdapter:
        if isinstance(self._source, str | Path):
            self._fh = Path(self._source).expanduser().resolve().open("rb")
            self._owns_handle = True
        else:
            self._fh = self._source
            self._fh.seek(0)
            self._owns_handle = False
        return self

    def __exit__(self, exc_type: object, exc: object, traceback: object) -> None:
        self.close()

    def close(self) -> None:
        if self._owns_handle and self._fh is not None:
            self._fh.close()
        self._fh = None

    def iter_positioned(self, start: Cursor | None) -> Iterator[_PositionedRecord]:
        if self._fh is None:
            raise ImporterError("Source adapter is not open")
        fh = self._fh
        start_offset = start.offset if start is not None else None

        if self.identity.kind == "evt":
            parser = Evt(fh)
            for ref in parser.iter_refs(start_offset):
                yield _PositionedRecord(
                    number=ref.record.RecordNumber,
                    timestamp=ref.record.TimeGenerated,
                    raw=ref.record,
                    start_cursor=Cursor("evt", ref.start_offset),
                    end_cursor=Cursor("evt", ref.end_offset),
                )
            return

        parser = Evtx(fh, path=Path(self.identity.path) if self.identity.path else None)
        for ref in parser.iter_refs(start_offset):
            system_time = ref.record.get("TimeCreated_SystemTime")
            getter = getattr(system_time, "get", None)
            if callable(getter):
                system_time = getter()
            timestamp = system_time if isinstance(system_time, datetime) else None
            number = ref.record.get("EventRecordID")
            if number is None:
                number = ref.record_id
            yield _PositionedRecord(
                number=int(number) if number is not None else None,
                timestamp=timestamp,
                raw=ref.record,
                start_cursor=Cursor("evtx", ref.start_offset, ref.chunk_index),
                end_cursor=Cursor("evtx", ref.end_offset, ref.chunk_index),
            )


def paginate_positioned(
    positioned: Iterator[_PositionedRecord],
    *,
    page_size: int,
    source_id: str,
    start_sequence: int,
    start_order: int,
) -> Iterator[Batch]:
    """Group positioned records into fixed-size pages with canonical sequence numbers.

    The end cursor of each page is the end cursor of its last record, so every page
    boundary is a real record boundary the source readers can resume from.
    """
    page_records: list[ImportRecord] = []
    page_start_cursor: Cursor | None = None
    page_end_cursor: Cursor | None = None
    page_start_order = start_order
    sequence = start_sequence
    order = start_order

    for item in positioned:
        if page_start_cursor is None:
            page_start_cursor = item.start_cursor
            page_start_order = order
        page_end_cursor = item.end_cursor
        page_records.append(
            ImportRecord(
                source_kind=item.start_cursor.kind,
                order=order,
                number=item.number,
                timestamp=item.timestamp,
                raw=item.raw,
            )
        )
        order += 1

        if len(page_records) >= page_size:
            assert page_start_cursor is not None
            assert page_end_cursor is not None
            yield Batch(
                source_id=source_id,
                sequence=sequence,
                records=page_records,
                start_cursor=page_start_cursor,
                end_cursor=page_end_cursor,
                start_order=page_start_order,
                end_order=order,
            )
            sequence += 1
            page_records = []
            page_start_cursor = None
            page_end_cursor = None

    if page_records:
        assert page_start_cursor is not None
        assert page_end_cursor is not None
        yield Batch(
            source_id=source_id,
            sequence=sequence,
            records=page_records,
            start_cursor=page_start_cursor,
            end_cursor=page_end_cursor,
            start_order=page_start_order,
            end_order=order,
        )


class _PageProducer(threading.Thread):
    """Background thread that parses and pages the next source pages."""

    def __init__(
        self,
        adapter: _SourceAdapter,
        *,
        page_size: int,
        source_id: str,
        start_cursor: Cursor | None,
        start_sequence: int,
        start_order: int,
        prefetch_depth: int,
        stop_event: threading.Event,
        on_page_parsed: Callable[[Batch], None] | None,
        mark_parsed: Callable[[Batch], None],
    ) -> None:
        super().__init__(name="eventlog-prefetch", daemon=True)
        self._adapter = adapter
        self._page_size = page_size
        self._source_id = source_id
        self._start_cursor = start_cursor
        self._start_sequence = start_sequence
        self._start_order = start_order
        self._stop_event = stop_event
        self._on_page_parsed = on_page_parsed
        self._mark_parsed = mark_parsed
        self._queue: queue.Queue[Batch | BaseException | None] = queue.Queue(maxsize=max(1, prefetch_depth))

    def run(self) -> None:
        try:
            positioned = self._adapter.iter_positioned(self._start_cursor)
            for batch in paginate_positioned(
                positioned,
                page_size=self._page_size,
                source_id=self._source_id,
                start_sequence=self._start_sequence,
                start_order=self._start_order,
            ):
                if self._stop_event.is_set():
                    break
                if self._on_page_parsed is not None:
                    self._on_page_parsed(batch)
                self._mark_parsed(batch)
                self._queue.put(batch)
        except Exception as exc:
            # Forward parser failures to the delivery thread instead of losing them.
            self._queue.put(exc)
        finally:
            self._queue.put(None)

    def get_batch(self) -> Batch | None:
        item = self._queue.get()
        if item is None:
            return None
        if isinstance(item, BaseException):
            raise item
        return item

    def shutdown(self) -> None:
        self._stop_event.set()
        # A producer may be blocked putting a page or the terminal sentinel into a full
        # queue after the consumer stopped early. Drain queued items so the blocked put
        # can complete, polling the thread until it exits instead of waiting the full
        # join timeout. Only this shutdown thread removes items from the queue.
        while self.is_alive():
            while not self._queue.empty():
                self._queue.get_nowait()
            self.join(timeout=0.1)
        self.join(timeout=5)


class LogImporter:
    """Paginated EVT/EVTX importer with optional confirmation-gated bookmarks."""

    def __init__(
        self,
        source: str | Path | BinaryIO,
        *,
        page_size: int = DEFAULT_PAGE_SIZE,
        bookmark_path: str | Path | None = None,
        bookmark_store: BookmarkStore | None = None,
        prefetch: bool = True,
        prefetch_depth: int = 1,
    ) -> None:
        if page_size < 1:
            raise ValueError("page_size must be a positive integer")
        if prefetch_depth < 0:
            raise ValueError("prefetch_depth must be non-negative")

        self._source = source
        self.page_size = page_size
        self.prefetch = prefetch
        self.prefetch_depth = prefetch_depth
        self.source_identity = build_source_identity(source)

        if bookmark_store is not None:
            self._store: BookmarkStore | None = bookmark_store
        elif bookmark_path is not None:
            self._store = BookmarkStore(bookmark_path)
        else:
            self._store = None

        self._lock = threading.Lock()
        self._stop_event = threading.Event()
        self.stop_reason: str | None = None

        self.bookmark: Bookmark | None = None
        if self._store is not None:
            loaded = self._store.load()
            if loaded is None:
                self.bookmark = Bookmark(
                    source=self.source_identity,
                    page_size=page_size,
                    created_at=_now_iso(),
                    updated_at=_now_iso(),
                )
            else:
                differences = loaded.source.compatibility_differences(self.source_identity)
                if differences:
                    raise BookmarkSourceMismatch(
                        "Recovery bookmark cannot be resumed against this source archive: "
                        + "; ".join(differences)
                        + f". Bookmarked source: {loaded.source.describe()}; "
                        + f"current source: {self.source_identity.describe()}. "
                        "Use a fresh bookmark for the replacement archive; the old bookmark "
                        "must not be reused.",
                        bookmark_source=loaded.source,
                        current_source=self.source_identity,
                    )
                if loaded.page_size != page_size:
                    # Page boundaries are record-count based; a different page size still
                    # resumes correctly from the confirmed cursor, but canonical sequence
                    # numbering changes. Keep the persisted size as the canonical one and
                    # note the override.
                    loaded.extra.setdefault("page_size_overrides", []).append(
                        {"requested": page_size, "at": _now_iso()}
                    )
                self.bookmark = loaded

    def request_stop(self, reason: str = "requested") -> None:
        self.stop_reason = reason
        self._stop_event.set()

    def _resume_context(self) -> tuple[Cursor | None, int, int]:
        bookmark = self.bookmark
        if bookmark is not None and bookmark.confirmed_sequence > 0 and bookmark.confirmed_cursor is not None:
            return (
                bookmark.confirmed_cursor,
                bookmark.confirmed_sequence + 1,
                bookmark.confirmed_records,
            )
        return None, 1, 0

    def _mark_parsed(self, batch: Batch) -> None:
        if self._store is None or self.bookmark is None:
            return
        with self._lock:
            bookmark = self.bookmark
            bookmark.parsed_sequence = max(bookmark.parsed_sequence, batch.sequence)
            bookmark.parsed_cursor = batch.end_cursor
            bookmark.parsed_records = batch.end_order
            if batch.batch_id not in bookmark.parsed_batch_ids:
                bookmark.parsed_batch_ids.append(batch.batch_id)
            bookmark.updated_at = _now_iso()
            self._store.save(bookmark)

    def _mark_confirmed(self, batch: Batch) -> None:
        if self._store is None or self.bookmark is None:
            return
        with self._lock:
            bookmark = self.bookmark
            bookmark.confirmed_sequence = batch.sequence
            if batch.batch_id not in bookmark.confirmed_batch_ids:
                bookmark.confirmed_batch_ids.append(batch.batch_id)
            bookmark.confirmed_cursor = batch.end_cursor
            bookmark.confirmed_records = batch.end_order
            bookmark.parsed_sequence = max(bookmark.parsed_sequence, batch.sequence)
            bookmark.completed = False
            bookmark.updated_at = _now_iso()
            self._store.save(bookmark)

    def _mark_completed(self) -> None:
        if self._store is None or self.bookmark is None:
            return
        with self._lock:
            self.bookmark.completed = True
            self.bookmark.updated_at = _now_iso()
            self._store.save(self.bookmark)

    def iter_batches(self, *, page_size: int | None = None) -> Iterator[Batch]:
        """Yield all pages in original source order without bookmark state or threads."""
        with _SourceAdapter(self._source, self.source_identity) as adapter:
            yield from paginate_positioned(
                adapter.iter_positioned(None),
                page_size=page_size or self.page_size,
                source_id=self.source_identity.source_id,
                start_sequence=1,
                start_order=0,
            )

    def iter_records(self) -> Iterator[ImportRecord]:
        """Yield every record in original parser order (the ordinary continuous path)."""
        for batch in self.iter_batches():
            yield from batch.records

    def run(
        self,
        sink: BusinessSink | None = None,
        hooks: ImportHooks | None = None,
    ) -> ImportResult:
        """Import pages until the source is exhausted or a hook/stop requests stopping.

        Delivery per page is ``sink.receive`` then ``sink.confirm``; the bookmark's
        confirmed point is persisted only after confirmation.
        """
        business_sink: BusinessSink = sink if sink is not None else InMemoryBusinessDB()
        import_hooks = hooks if hooks is not None else ImportHooks()

        self._stop_event.clear()
        self.stop_reason = None
        start_cursor, start_sequence, start_order = self._resume_context()

        batches: list[Batch] = []
        records_sent: list[ImportRecord] = []
        stopped = False
        stop_stage: str | None = None
        completed = False

        adapter = _SourceAdapter(self._source, self.source_identity)
        producer: _PageProducer | None = None
        try:
            adapter.__enter__()
            if self.prefetch:
                producer = _PageProducer(
                    adapter,
                    page_size=self.page_size,
                    source_id=self.source_identity.source_id,
                    start_cursor=start_cursor,
                    start_sequence=start_sequence,
                    start_order=start_order,
                    prefetch_depth=self.prefetch_depth,
                    stop_event=self._stop_event,
                    on_page_parsed=import_hooks.on_page_parsed,
                    mark_parsed=self._mark_parsed,
                )
                producer.start()

                while True:
                    if self._stop_event.is_set():
                        stopped = True
                        stop_stage = "requested"
                        break
                    batch = producer.get_batch()
                    if batch is None:
                        completed = True
                        break
                    stage = self._deliver_batch(batch, business_sink, import_hooks, records_sent)
                    batches.append(batch)
                    if stage is not None:
                        stopped = True
                        stop_stage = stage
                        break
            else:
                for batch in paginate_positioned(
                    adapter.iter_positioned(start_cursor),
                    page_size=self.page_size,
                    source_id=self.source_identity.source_id,
                    start_sequence=start_sequence,
                    start_order=start_order,
                ):
                    if self._stop_event.is_set():
                        stopped = True
                        stop_stage = "requested"
                        break
                    stage = self._deliver_batch(batch, business_sink, import_hooks, records_sent)
                    batches.append(batch)
                    if stage is not None:
                        stopped = True
                        stop_stage = stage
                        break
                else:
                    completed = not stopped

            if completed:
                self._mark_completed()
        finally:
            if producer is not None:
                producer.shutdown()
            adapter.close()

        return ImportResult(
            source=self.source_identity,
            batches=batches,
            records_sent=records_sent,
            stopped=stopped,
            stop_stage=stop_stage,
            completed=completed,
            bookmark=self.bookmark,
            sink=business_sink,
        )

    def _deliver_batch(
        self,
        batch: Batch,
        sink: BusinessSink,
        hooks: ImportHooks,
        records_sent: list[ImportRecord],
    ) -> str | None:
        sink.receive(batch)
        records_sent.extend(batch.records)

        if hooks.on_page_received is not None and hooks.on_page_received(batch):
            self.request_stop("stopped after page received, before business confirmation")
            return "after_receive"

        sink.confirm(batch.batch_id)
        self._mark_confirmed(batch)

        if hooks.on_page_confirmed is not None and hooks.on_page_confirmed(batch):
            self.request_stop("stopped after business confirmation")
            return "after_confirm"

        return None


def open_importer(
    source: str | Path | BinaryIO,
    *,
    page_size: int = DEFAULT_PAGE_SIZE,
    bookmark_path: str | Path | None = None,
    bookmark_store: BookmarkStore | None = None,
    prefetch: bool = True,
    prefetch_depth: int = 1,
) -> LogImporter:
    """Create a :class:`LogImporter`; the single unified entry point for EVT and EVTX."""
    return LogImporter(
        source,
        page_size=page_size,
        bookmark_path=bookmark_path,
        bookmark_store=bookmark_store,
        prefetch=prefetch,
        prefetch_depth=prefetch_depth,
    )


def import_log(
    source: str | Path | BinaryIO,
    *,
    sink: BusinessSink | None = None,
    hooks: ImportHooks | None = None,
    page_size: int = DEFAULT_PAGE_SIZE,
    bookmark_path: str | Path | None = None,
    prefetch: bool = True,
) -> ImportResult:
    """Open an importer and run it to completion or until a hook requests a stop."""
    return open_importer(
        source,
        page_size=page_size,
        bookmark_path=bookmark_path,
        prefetch=prefetch,
    ).run(sink=sink, hooks=hooks)
