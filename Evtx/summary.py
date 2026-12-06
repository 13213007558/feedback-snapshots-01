#!/usr/bin/python
"""
Offline frozen summaries for selected EVTX events.

This module supports a review workflow that must keep showing a previously
selected event summary *after* the ``Evtx`` context (and its mmap) has been
closed:

1. Open an :class:`Evtx.Evtx` context and select a :class:`Record`.
2. Use :class:`EventPreview` to read fields on demand.  Parsing stays lazy:
   the record XML is rendered only when a field is first requested.
3. Freeze an explicit field scope with :meth:`EventPreview.freeze`.  Freezing
   snapshots plain Python values together with the source file identity and
   the record location.  The resulting :class:`FrozenEventSummary` keeps no
   reference to the ``Record``, ``ChunkHeader`` or mmap, so it never relies
   on a mapping that has already been closed.
4. Every field in the frozen scope ends in one of three explicit states:

   - :data:`FieldState.READ`       -- the value was actually extracted and
     is stored in the summary;
   - :data:`FieldState.MISSING`     -- the selector was part of the frozen
     scope and the record genuinely has no such field;
   - :data:`FieldState.UNVERIFIED` -- the field was outside the frozen
     scope, so its value cannot be known offline and the original file must
     be reopened to verify it.

Provenance is recorded per summary: the path used to open the log, a content
fingerprint (SHA-256) plus the ``stat`` identity, and the absolute record
location (record number, record offset and chunk offset).  Consequently two
logs that share record numbers, or a path whose file contents are later
replaced (filename reuse), can never be conflated by record number or path
string alone.
"""

from __future__ import annotations

import os
import re
import enum
import json
import hashlib
import datetime
import contextlib
import dataclasses
from typing import Any, Dict, List, Tuple, Union, Iterator, Optional, Sequence
from xml.etree import ElementTree as ET

__all__ = [
    "FieldState",
    "FieldSnapshot",
    "SourceIdentity",
    "RecordLocation",
    "FrozenEventSummary",
    "EventPreview",
    "SourceBook",
    "FrozenSummaryError",
    "SourceIdentityMismatchError",
    "RecordLocationMismatchError",
    "SummaryNotFoundError",
    "resolve_field",
    "freeze_record",
    "freeze_evtx_record",
    "reopen_original",
    "verify_fields",
]


SCHEMA_VERSION = 1
SUMMARY_SCHEMA = "python-evtx.frozen-event-summary/v1"

UNVERIFIED_NOTE = "field was not included in the frozen scope; reopen the original EVTX to verify"
MISSING_NOTE = "field selected for freezing is not present in the record"


class FieldState(str, enum.Enum):
    """The evidentiary state of a field in a frozen summary."""

    READ = "read"
    """The field was read from the live record and its value was frozen."""

    MISSING = "missing"
    """The field was in the explicit frozen scope but the record lacks it."""

    UNVERIFIED = "unverified"
    """The field was outside the frozen scope; the original must be reopened."""


class FrozenSummaryError(Exception):
    """Base class for errors while building or re-checking frozen summaries."""


class SourceIdentityMismatchError(FrozenSummaryError):
    """Raised when a recorded source path now points at different bytes."""

    def __init__(self, recorded: "SourceIdentity", current: "SourceIdentity"):
        self.recorded = recorded
        self.current = current
        super().__init__(
            "source identity mismatch at {!r}: recorded {} but the path now "
            "resolves to {}".format(recorded.path, recorded.fingerprint, current.fingerprint)
        )


class RecordLocationMismatchError(FrozenSummaryError):
    """Raised when a reopened record is not at the frozen record location."""


class SummaryNotFoundError(FrozenSummaryError):
    """Raised when a frozen record can no longer be located in its source."""


@dataclasses.dataclass(frozen=True)
class SourceIdentity:
    """
    Forensic identity of the actual EVTX file a summary was frozen from.

    The path is the path as supplied to :class:`Evtx.Evtx`; ``sha256`` is a
    content fingerprint that survives filename reuse or replacement.  The
    ``stat`` fields (device/inode/size/mtime) are recorded as supplementary
    metadata.
    """

    path: str
    real_path: str
    size: int
    mtime_ns: int
    ctime_ns: int
    dev: int
    ino: int
    sha256: Optional[str] = None

    @property
    def fingerprint(self) -> str:
        """A stable identifier for the file contents (or stat fallback)."""
        if self.sha256:
            return "sha256:{}".format(self.sha256)
        return "stat:{}:{}:{}:{}".format(self.dev, self.ino, self.size, self.mtime_ns)

    @classmethod
    def identify(cls, path: Union[str, os.PathLike[str]], hash_content: bool = True) -> "SourceIdentity":
        """
        Stat ``path`` and optionally hash its contents.

        This opens the file independently of the ``Evtx`` mmap, so it can be
        called while the context is open or after it has been closed.
        """
        path_str = os.fspath(path)
        stat_result = os.stat(path_str)
        digest = None
        if hash_content:
            hasher = hashlib.sha256()
            with open(path_str, "rb") as handle:
                for chunk in iter(lambda: handle.read(1 << 20), b""):
                    hasher.update(chunk)
            digest = hasher.hexdigest()
        return cls(
            path=path_str,
            real_path=os.path.realpath(path_str),
            size=stat_result.st_size,
            mtime_ns=stat_result.st_mtime_ns,
            ctime_ns=stat_result.st_ctime_ns,
            dev=stat_result.st_dev,
            ino=stat_result.st_ino,
            sha256=digest,
        )

    def same_content_as(self, other: "SourceIdentity") -> bool:
        """Return True when two identities describe identical file contents."""
        if self.sha256 and other.sha256:
            return self.sha256 == other.sha256
        return (
            self.size == other.size
            and self.mtime_ns == other.mtime_ns
            and self.dev == other.dev
            and self.ino == other.ino
        )

    def matches_path(self, path: Union[str, os.PathLike[str]]) -> bool:
        """Re-identify ``path`` and compare it with this identity."""
        return self.fingerprint == SourceIdentity.identify(path).fingerprint

    def to_dict(self) -> Dict[str, Any]:
        return dataclasses.asdict(self)

    @classmethod
    def from_dict(cls, data: MappingLike) -> "SourceIdentity":
        return cls(**{key: data[key] for key in cls.__dataclass_fields__ if key in data})


@dataclasses.dataclass(frozen=True)
class RecordLocation:
    """
    The location of a frozen record within its source file.

    Offsets are absolute byte offsets into the whole EVTX file (the mmap
    covers the file from offset zero).
    """

    record_num: int
    offset: int
    length: int
    chunk_offset: Optional[int] = None

    @property
    def chunk_index(self) -> Optional[int]:
        """Chunk index relative to the first chunk at file offset 0x1000."""
        if self.chunk_offset is None:
            return None
        return (self.chunk_offset - 0x1000) // 0x10000

    def to_dict(self) -> Dict[str, Any]:
        return dataclasses.asdict(self)

    @classmethod
    def from_dict(cls, data: MappingLike) -> "RecordLocation":
        return cls(**{key: data[key] for key in cls.__dataclass_fields__ if key in data})

    @classmethod
    def from_record(cls, record: Any) -> "RecordLocation":
        chunk = getattr(record, "_chunk", None)
        chunk_offset = None
        if chunk is not None and hasattr(chunk, "offset"):
            chunk_offset = int(chunk.offset())
        return cls(
            record_num=int(record.record_num()),
            offset=int(record.offset()),
            length=int(record.length()),
            chunk_offset=chunk_offset,
        )

    def describe(self) -> str:
        parts = [
            "number={}".format(self.record_num),
            "offset=0x{:x}({})".format(self.offset, self.offset),
            "length={}".format(self.length),
        ]
        if self.chunk_offset is not None:
            parts.append("chunk_offset=0x{:x}".format(self.chunk_offset))
            if self.chunk_index is not None:
                parts.append("chunk_index={}".format(self.chunk_index))
        return " ".join(parts)


@dataclasses.dataclass(frozen=True)
class FieldSnapshot:
    """
    One field's frozen or queried state.

    ``name`` is the canonical field name used in the summary; ``selector`` is
    the selector that produced it (which may differ for ``(name, selector)``
    scope entries).  ``value`` is a plain Python value (normally a ``str`` as
    rendered by the XML view) and is only meaningful when ``state`` is
    :data:`FieldState.READ`.
    """

    name: str
    state: FieldState
    value: Optional[str] = None
    selector: Optional[str] = None
    note: Optional[str] = None

    @property
    def is_read(self) -> bool:
        return self.state == FieldState.READ

    @property
    def is_missing(self) -> bool:
        return self.state == FieldState.MISSING

    @property
    def is_unverified(self) -> bool:
        return self.state == FieldState.UNVERIFIED

    def to_dict(self) -> Dict[str, Any]:
        return {
            "name": self.name,
            "selector": self.selector if self.selector is not None else self.name,
            "state": self.state.value if isinstance(self.state, FieldState) else str(self.state),
            "value": self.value,
            "note": self.note,
        }

    @classmethod
    def from_dict(cls, data: MappingLike) -> "FieldSnapshot":
        state = data["state"]
        return cls(
            name=data["name"],
            state=FieldState(state) if not isinstance(state, FieldState) else state,
            value=data.get("value"),
            selector=data.get("selector"),
            note=data.get("note"),
        )


# A loose mapping type alias; typing.Mapping is enough at runtime.
MappingLike = Dict[str, Any]


def _local_name(tag: str) -> str:
    return tag.rsplit("}", 1)[1] if "}" in tag else tag


def _split_attribute_suffix(selector: str) -> Tuple[str, Optional[str]]:
    """
    Split a trailing ``@attribute`` suffix that lies outside ``[...]``
    predicates, e.g. ``System/TimeCreated@SystemTime``.
    """
    bracket_depth = 0
    for index, char in enumerate(selector):
        if char == "[":
            bracket_depth += 1
        elif char == "]":
            bracket_depth = max(0, bracket_depth - 1)
        elif char == "@" and bracket_depth == 0:
            return selector[:index], selector[index + 1 :]
    return selector, None


_PREDICATE_RE = re.compile(r"\[([^\[\]]*)\]")


def _parse_segment(segment: str) -> Tuple[str, List[Tuple[str, str]]]:
    predicates: List[Tuple[str, str]] = []

    def _consume(match: re.Match) -> str:
        expression = match.group(1).strip()
        if expression.startswith("@") and "=" in expression:
            attr_name, raw_value = expression[1:].split("=", 1)
            predicates.append((attr_name.strip(), raw_value.strip().strip("'\"")))
        return ""

    tag = _PREDICATE_RE.sub(_consume, segment).strip()
    return tag, predicates


def _child_matches(element: ET.Element, tag: str, predicates: Sequence[Tuple[str, str]]) -> Optional[ET.Element]:
    for child in list(element):
        if _local_name(child.tag) != tag:
            continue
        if all(child.get(attr_name) == value for attr_name, value in predicates):
            return child
    return None


def _element_value(element: ET.Element, attribute: Optional[str]) -> Tuple[bool, Optional[str]]:
    if attribute:
        if attribute in element.attrib:
            return True, element.get(attribute)
        # Allow namespace-qualified attribute matching by local name.
        for attr_qname, attr_value in element.attrib.items():
            if _local_name(attr_qname) == attribute:
                return True, attr_value
        return False, None
    return True, "".join(element.itertext()).strip()


def _find_data_by_name(root: ET.Element, data_name: str) -> Optional[ET.Element]:
    for element in root.iter():
        if _local_name(element.tag) == "Data" and element.get("Name") == data_name:
            return element
    return None


def resolve_field(root: ET.Element, selector: str) -> Tuple[bool, Optional[str], Optional[str]]:
    """
    Resolve a field selector against a parsed record XML root.

    Supported selector forms (all namespace-agnostic):

    - ``EventID`` -- element with that local tag, or ``<Data Name="EventID">``;
    - ``Data:UtcTime`` -- shorthand for ``<Data Name="UtcTime">``;
    - ``Provider@Name`` / ``TimeCreated@SystemTime`` -- an attribute value;
    - ``System/EventID`` or ``/Event/System/EventID`` -- a local-name path;
    - ``EventData/Data[@Name='UtcTime']`` -- a path with equality predicates.

    Returns ``(found, value, reason)``.  ``found`` is False when the selector
    does not exist in the record; an existing element with empty text yields
    ``(True, "", None)``.
    """
    path_part, attribute = _split_attribute_suffix(selector.strip())

    if path_part.startswith("Data:"):
        data_name = path_part[len("Data:") :]
        element = _find_data_by_name(root, data_name)
        if element is None:
            return False, None, "no <Data Name={!r}> element".format(data_name)
        found, value = _element_value(element, attribute)
        if not found:
            return False, None, "attribute {!r} absent on <Data Name={!r}>".format(attribute, data_name)
        return True, value, None

    if "/" in path_part:
        segments = [segment for segment in path_part.strip("/").split("/") if segment]
        if segments:
            first_tag, _ = _parse_segment(segments[0])
            if _local_name(root.tag) == first_tag:
                segments = segments[1:]
        current: Optional[ET.Element] = root
        for segment in segments:
            tag, predicates = _parse_segment(segment)
            current = _child_matches(current, tag, predicates) if current is not None else None
            if current is None:
                return False, None, "path segment {!r} not found".format(segment)
        if current is None:
            return False, None, "empty path"
        found, value = _element_value(current, attribute)
        if not found:
            return False, None, "attribute {!r} absent".format(attribute)
        return True, value, None

    key = path_part
    data_element = _find_data_by_name(root, key)
    if data_element is not None:
        found, value = _element_value(data_element, attribute)
        if not found:
            return False, None, "attribute {!r} absent on <Data Name={!r}>".format(attribute, key)
        return True, value, None

    for element in root.iter():
        if _local_name(element.tag) == key:
            found, value = _element_value(element, attribute)
            if not found:
                return False, None, "attribute {!r} absent on <{}>".format(attribute, key)
            return True, value, None

    if attribute is None:
        for element in root.iter():
            for attr_qname, attr_value in element.attrib.items():
                if _local_name(attr_qname) == key:
                    return True, attr_value, None

    return False, None, "no element or attribute matching {!r}".format(key)


FieldSpec = Union[str, Tuple[str, str]]


def _normalize_spec(spec: FieldSpec) -> Tuple[str, str]:
    """Return ``(output_name, selector)`` for a freeze scope entry."""
    if isinstance(spec, str):
        selector = spec.strip()
        if not selector:
            raise FrozenSummaryError("field selectors must be non-empty strings")
        return selector, selector
    if isinstance(spec, (tuple, list)) and len(spec) == 2:
        name, selector = spec[0], spec[1]
        if not isinstance(name, str) or not isinstance(selector, str) or not name.strip() or not selector.strip():
            raise FrozenSummaryError("field specs must be (name, selector) string pairs")
        return name.strip(), selector.strip()
    raise FrozenSummaryError(
        "field scope entries must be a selector string or a (name, selector) pair, got {!r}".format(spec)
    )


class EventPreview:
    """
    Context-bound, on-demand view of a single :class:`Evtx.Record`.

    Field parsing is lazy: the record XML is rendered and parsed only when
    :meth:`read` is first called.  The preview is only valid while the
    originating ``Evtx`` context (and mmap) is alive.  Use :meth:`freeze` to
    produce an offline :class:`FrozenEventSummary` that outlives the context.
    """

    def __init__(self, record: Any, source: Optional[SourceIdentity] = None):
        self._record = record
        self._source = source
        self._location = RecordLocation.from_record(record)
        self._root: Optional[ET.Element] = None
        self._xml_text: Optional[str] = None

    @classmethod
    def for_evtx_record(cls, log: Any, record_num: int, source: Optional[SourceIdentity] = None) -> "EventPreview":
        """Fetch ``record_num`` from an open ``Evtx`` and bind provenance."""
        record = log.get_record(record_num)
        if record is None:
            raise SummaryNotFoundError("record number {} not found".format(record_num))
        if source is None:
            filename = getattr(log, "_filename", None)
            source = SourceIdentity.identify(filename) if filename else None
        return cls(record, source=source)

    @property
    def source(self) -> Optional[SourceIdentity]:
        return self._source

    @property
    def location(self) -> RecordLocation:
        return self._location

    @property
    def record(self) -> Any:
        return self._record

    def _ensure_root(self) -> ET.Element:
        if self._root is None:
            # record.xml() renders the binary XML view into a plain str; the
            # rendered text is a copy and may be retained after the context
            # closes, but the frozen summary does not rely on this cache.
            self._xml_text = self._record.xml()
            self._root = ET.fromstring(self._xml_text)
        return self._root

    def read(self, selector: str) -> FieldSnapshot:
        """
        Resolve one selector on demand against the live record.

        Returns a :class:`FieldSnapshot` with state ``READ`` (including an
        empty string value) or ``MISSING``.
        """
        root = self._ensure_root()
        found, value, reason = resolve_field(root, selector)
        if found:
            return FieldSnapshot(name=selector, selector=selector, state=FieldState.READ, value=value)
        return FieldSnapshot(
            name=selector,
            selector=selector,
            state=FieldState.MISSING,
            note="{}: {}".format(MISSING_NOTE, reason) if reason else MISSING_NOTE,
        )

    def freeze(self, fields: Sequence[FieldSpec], label: Optional[str] = None) -> "FrozenEventSummary":
        """
        Freeze the explicit ``fields`` scope into an offline summary.

        Each scope entry is resolved now (while the mapping is alive) and the
        resulting plain values are copied into the summary.  Nothing tied to
        the closed mmap is retained.
        """
        if not fields:
            raise FrozenSummaryError("freeze requires an explicit, non-empty field scope")

        snapshots: List[FieldSnapshot] = []
        names: List[str] = []
        selector_index: Dict[str, str] = {}
        for spec in fields:
            name, selector = _normalize_spec(spec)
            snapshot = self.read(selector)
            if name != selector:
                snapshot = dataclasses.replace(snapshot, name=name)
            if name in {item.name for item in snapshots}:
                raise FrozenSummaryError("duplicate frozen field name: {!r}".format(name))
            snapshots.append(snapshot)
            names.append(name)
            selector_index[selector] = name

        return FrozenEventSummary(
            source=self._source,
            location=self._location,
            fields=snapshots,
            scope=names,
            selector_index=selector_index,
            label=label,
        )


class FrozenEventSummary:
    """
    An offline, detached summary of a selected event with a frozen field scope.

    Instances contain only JSON-safe plain data and provenance value objects;
    they do not reference an ``Evtx``, ``Record``, node or mmap.  After the
    originating context closes, frozen fields remain available and any access
    to a field outside the scope returns a :class:`FieldSnapshot` with state
    :data:`FieldState.UNVERIFIED` instead of touching the closed mapping.
    """

    def __init__(
        self,
        *,
        source: Optional[SourceIdentity],
        location: RecordLocation,
        fields: Sequence[FieldSnapshot],
        scope: Optional[Sequence[str]] = None,
        selector_index: Optional[Dict[str, str]] = None,
        label: Optional[str] = None,
        frozen_at: Optional[datetime.datetime] = None,
        schema: str = SUMMARY_SCHEMA,
    ):
        self._schema = schema
        self._source = source
        self._location = location
        self._fields: Dict[str, FieldSnapshot] = {}
        for snapshot in fields:
            if snapshot.name in self._fields:
                raise FrozenSummaryError("duplicate frozen field name: {!r}".format(snapshot.name))
            self._fields[snapshot.name] = snapshot
        self._scope: List[str] = list(scope) if scope is not None else [snapshot.name for snapshot in fields]
        missing_scope = [name for name in self._scope if name not in self._fields]
        if missing_scope:
            raise FrozenSummaryError("scope entries without snapshots: {}".format(missing_scope))
        self._selector_index: Dict[str, str] = dict(selector_index or {})
        for snapshot in fields:
            if snapshot.selector and snapshot.selector != snapshot.name:
                self._selector_index.setdefault(snapshot.selector, snapshot.name)
        self._label = label
        self._frozen_at = frozen_at or datetime.datetime.now(datetime.timezone.utc)

    @property
    def schema(self) -> str:
        return self._schema

    @property
    def source(self) -> Optional[SourceIdentity]:
        return self._source

    @property
    def location(self) -> RecordLocation:
        return self._location

    @property
    def record_num(self) -> int:
        return self._location.record_num

    @property
    def label(self) -> Optional[str]:
        return self._label

    @property
    def frozen_at(self) -> datetime.datetime:
        return self._frozen_at

    @property
    def scope(self) -> List[str]:
        return list(self._scope)

    @property
    def fingerprint(self) -> Optional[str]:
        return self._source.fingerprint if self._source is not None else None

    def frozen_fields(self) -> List[FieldSnapshot]:
        """Return the frozen scope snapshots in scope order."""
        return [self._fields[name] for name in self._scope]

    def field(self, name: str) -> FieldSnapshot:
        """
        Return the state of ``name``.

        Frozen scope fields return their stored :class:`FieldSnapshot`
        (``READ`` or ``MISSING``).  Any other name returns an explicit
        ``UNVERIFIED`` snapshot; this never opens or parses the source.
        """
        if name in self._fields:
            return self._fields[name]
        canonical = self._selector_index.get(name)
        if canonical is not None:
            return self._fields[canonical]
        return FieldSnapshot(
            name=name,
            selector=name,
            state=FieldState.UNVERIFIED,
            note=UNVERIFIED_NOTE,
        )

    def status(self, name: str) -> FieldState:
        return self.field(name).state

    def value(self, name: str, default: Any = None) -> Any:
        """Return the frozen value for a READ field, else ``default``."""
        snapshot = self.field(name)
        return snapshot.value if snapshot.state == FieldState.READ else default

    def read_values(self) -> Dict[str, Optional[str]]:
        """Return ``{field name: value}`` for every READ field in scope."""
        return {name: self._fields[name].value for name in self._scope if self._fields[name].is_read}

    def names_in_state(self, state: FieldState) -> List[str]:
        return [name for name in self._scope if self._fields[name].state == state]

    def is_same_source(self, identity: Union[SourceIdentity, str]) -> bool:
        """
        Compare this summary's recorded source with ``identity``.

        Accepts a :class:`SourceIdentity` or a fingerprint string.  Path
        strings are intentionally not accepted here: equal paths may point at
        different files after filename reuse.
        """
        if self._source is None:
            return False
        if isinstance(identity, SourceIdentity):
            return self._source.fingerprint == identity.fingerprint
        return self._source.fingerprint == identity

    def verify(self, selectors: Sequence[str]) -> List[FieldSnapshot]:
        """
        Reopen the original source recorded by this summary and resolve
        ``selectors`` against the genuine record.

        Raises :class:`SourceIdentityMismatchError` if the recorded path now
        holds different contents (for example after filename reuse).
        """
        return verify_fields(self, selectors)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "schema": self._schema,
            "label": self._label,
            "frozen_at": self._frozen_at.isoformat(),
            "source": self._source.to_dict() if self._source is not None else None,
            "location": self._location.to_dict(),
            "scope": list(self._scope),
            "fields": [self._fields[name].to_dict() for name in self._scope],
        }

    def to_json(self, indent: Optional[int] = 2, ensure_ascii: bool = False) -> str:
        return json.dumps(self.to_dict(), indent=indent, ensure_ascii=ensure_ascii)

    @classmethod
    def from_dict(cls, data: MappingLike) -> "FrozenEventSummary":
        source_data = data.get("source")
        source = SourceIdentity.from_dict(source_data) if source_data else None
        location = RecordLocation.from_dict(data["location"])
        fields = [FieldSnapshot.from_dict(item) for item in data.get("fields", [])]
        return cls(
            schema=data.get("schema", SUMMARY_SCHEMA),
            label=data.get("label"),
            frozen_at=datetime.datetime.fromisoformat(data["frozen_at"]) if data.get("frozen_at") else None,
            source=source,
            location=location,
            fields=fields,
            scope=data.get("scope"),
        )

    def save_json(self, path: Union[str, os.PathLike[str]]) -> None:
        with open(path, "w", encoding="utf-8") as handle:
            handle.write(self.to_json())

    @classmethod
    def load_json(cls, path: Union[str, os.PathLike[str]]) -> "FrozenEventSummary":
        with open(path, "r", encoding="utf-8") as handle:
            return cls.from_dict(json.load(handle))

    def render(self) -> str:
        """
        Render a human-readable offline report (the review display that
        remains available after the ``Evtx`` context exits).
        """
        lines: List[str] = []
        title = self._label or "record #{}".format(self._location.record_num)
        lines.append("Frozen event summary: {}".format(title))
        lines.append("=" * len("Frozen event summary: {}".format(title)))
        if self._source is not None:
            lines.append("Source file : {}".format(self._source.path))
            lines.append(
                "Source id   : {} (size={}, dev={}, ino={})".format(
                    self._source.fingerprint, self._source.size, self._source.dev, self._source.ino
                )
            )
        else:
            lines.append("Source file : <provenance unavailable>")
        lines.append("Record      : {}".format(self._location.describe()))
        lines.append("Frozen scope: {} field(s)".format(len(self._scope)))
        tag_width = max((len(snapshot.state.value) for snapshot in self.frozen_fields()), default=4)
        for snapshot in self.frozen_fields():
            tag = "[{}]".format(snapshot.state.value).ljust(tag_width + 2)
            if snapshot.state == FieldState.READ:
                rendered_value = snapshot.value if snapshot.value is not None else ""
                lines.append("  {} {} = {}".format(tag, snapshot.name, rendered_value))
            elif snapshot.state == FieldState.MISSING:
                lines.append("  {} {} -- {}".format(tag, snapshot.name, snapshot.note or MISSING_NOTE))
            else:
                lines.append("  {} {} -- {}".format(tag, snapshot.name, snapshot.note or UNVERIFIED_NOTE))
        lines.append(
            "Note: fields outside the frozen scope are returned as 'unverified' by "
            "summary.field(name); reopen the recorded original to verify them."
        )
        return "\n".join(lines)

    def __str__(self) -> str:
        return self.render()

    def __repr__(self) -> str:
        return "FrozenEventSummary(record_num={!r}, fingerprint={!r}, scope={!r})".format(
            self._location.record_num, self.fingerprint, self._scope
        )


def freeze_record(
    record: Any,
    fields: Sequence[FieldSpec],
    *,
    source: Optional[SourceIdentity] = None,
    label: Optional[str] = None,
) -> FrozenEventSummary:
    """Freeze an explicit field scope from a live :class:`Evtx.Record`."""
    return EventPreview(record, source=source).freeze(fields, label=label)


def freeze_evtx_record(
    log: Any,
    record_num: int,
    fields: Sequence[FieldSpec],
    *,
    label: Optional[str] = None,
    source: Optional[SourceIdentity] = None,
) -> FrozenEventSummary:
    """
    Within an open ``Evtx`` context, fetch ``record_num`` and freeze ``fields``.

    The returned summary is fully detached and safe to use after the context
    (and mmap) is closed.
    """
    return EventPreview.for_evtx_record(log, record_num, source=source).freeze(fields, label=label)


@contextlib.contextmanager
def reopen_original(
    summary: FrozenEventSummary,
    *,
    verify_identity: bool = True,
    verify_location: bool = True,
) -> Iterator[EventPreview]:
    """
    Reopen the actual original source recorded in ``summary``.

    The recorded path is re-identified and its content fingerprint is compared
    with the frozen provenance.  If the path has since been reused for a
    different file (filename reuse), :class:`SourceIdentityMismatchError` is
    raised and the new file is never parsed as the original.  When the
    identity matches, the record is fetched by record number and its absolute
    offset is checked against the frozen location.

    Yields an :class:`EventPreview` bound to a fresh, short-lived ``Evtx``
    context.
    """
    if summary.source is None:
        raise FrozenSummaryError("summary has no source provenance; cannot reopen the original")

    current_identity = SourceIdentity.identify(summary.source.path)
    if verify_identity and current_identity.fingerprint != summary.source.fingerprint:
        raise SourceIdentityMismatchError(summary.source, current_identity)

    import Evtx.Evtx as evtx  # local import keeps the module dependency-light

    with evtx.Evtx(summary.source.path) as log:
        record = log.get_record(summary.location.record_num)
        if record is None:
            raise SummaryNotFoundError(
                "record number {} no longer present in {}".format(summary.location.record_num, summary.source.path)
            )
        if verify_location and int(record.offset()) != summary.location.offset:
            raise RecordLocationMismatchError(
                "record #{} now at offset 0x{:x}; frozen location is 0x{:x}".format(
                    summary.location.record_num, record.offset(), summary.location.offset
                )
            )
        yield EventPreview(record, source=current_identity)


def verify_fields(summary: FrozenEventSummary, selectors: Sequence[str]) -> List[FieldSnapshot]:
    """
    Reopen the summary's original source and resolve ``selectors`` live.

    This is the explicit path for fields that were left ``UNVERIFIED`` at
    freeze time.  Returns fresh ``READ``/``MISSING`` snapshots; the frozen
    summary itself is not mutated.
    """
    with reopen_original(summary) as preview:
        return [preview.read(selector) for selector in selectors]


class SourceBook:
    """
    A provenance-safe collection of frozen summaries for a review program.

    Summaries are indexed by their recorded content fingerprint and record
    number, never by path or record number alone.  :meth:`for_path` reports
    the historical summaries attached to a path string; callers should pair
    it with :meth:`current_identity` / :meth:`check_path_reuse` to detect
    filename reuse before attributing anything to the file currently at that
    path.
    """

    def __init__(self) -> None:
        self._summaries: List[FrozenEventSummary] = []

    def add(self, summary: FrozenEventSummary) -> FrozenEventSummary:
        if not isinstance(summary, FrozenEventSummary):
            raise TypeError("SourceBook.add expects a FrozenEventSummary")
        self._summaries.append(summary)
        return summary

    def freeze(
        self,
        log: Any,
        record_num: int,
        fields: Sequence[FieldSpec],
        *,
        label: Optional[str] = None,
    ) -> FrozenEventSummary:
        """Freeze a record from an open ``Evtx`` and add it to the book."""
        summary = freeze_evtx_record(log, record_num, fields, label=label)
        return self.add(summary)

    def all(self) -> List[FrozenEventSummary]:
        return list(self._summaries)

    def __iter__(self) -> Iterator[FrozenEventSummary]:
        return iter(self._summaries)

    def __len__(self) -> int:
        return len(self._summaries)

    def for_fingerprint(self, fingerprint: str) -> List[FrozenEventSummary]:
        return [summary for summary in self._summaries if summary.fingerprint == fingerprint]

    def for_source(self, source: Union[SourceIdentity, str]) -> List[FrozenEventSummary]:
        fingerprint = source.fingerprint if isinstance(source, SourceIdentity) else str(source)
        return self.for_fingerprint(fingerprint)

    def for_path(self, path: Union[str, os.PathLike[str]]) -> List[FrozenEventSummary]:
        """
        Return summaries whose recorded path string matches ``path``.

        This is a historical lookup only: the same path may now hold a
        different source.  Always cross-check ``summary.source.fingerprint``
        against :meth:`current_identity`.
        """
        path_str = os.fspath(path)
        real_path = os.path.realpath(path_str)
        return [
            summary
            for summary in self._summaries
            if summary.source is not None and (summary.source.path == path_str or summary.source.real_path == real_path)
        ]

    @staticmethod
    def current_identity(path: Union[str, os.PathLike[str]]) -> SourceIdentity:
        return SourceIdentity.identify(path)

    def check_path_reuse(
        self, path: Union[str, os.PathLike[str]]
    ) -> Tuple[SourceIdentity, List[FrozenEventSummary], bool]:
        """
        Compare the file currently at ``path`` with the summaries recorded
        against that path.

        Returns ``(current_identity, historical_summaries, changed)`` where
        ``changed`` is True when any historical summary's content fingerprint
        differs from the bytes currently at the path.
        """
        current = SourceIdentity.identify(path)
        historical = self.for_path(path)
        changed = any(
            summary.source is not None and summary.fingerprint != current.fingerprint for summary in historical
        )
        return current, historical, changed

    def find(
        self,
        *,
        record_num: Optional[int] = None,
        source: Union[SourceIdentity, str, None] = None,
        fingerprint: Optional[str] = None,
        path: Union[str, os.PathLike[str], None] = None,
    ) -> List[FrozenEventSummary]:
        """Find summaries matching all given criteria."""
        if source is not None and fingerprint is None:
            fingerprint = source.fingerprint if isinstance(source, SourceIdentity) else str(source)
        results = list(self._summaries)
        if record_num is not None:
            results = [summary for summary in results if summary.record_num == record_num]
        if fingerprint is not None:
            results = [summary for summary in results if summary.fingerprint == fingerprint]
        if path is not None:
            path_str = os.fspath(path)
            real_path = os.path.realpath(path_str)
            results = [
                summary
                for summary in results
                if summary.source is not None
                and (summary.source.path == path_str or summary.source.real_path == real_path)
            ]
        return results

    def get(
        self,
        *,
        record_num: Optional[int] = None,
        source: Union[SourceIdentity, str, None] = None,
        fingerprint: Optional[str] = None,
        path: Union[str, os.PathLike[str], None] = None,
    ) -> Optional[FrozenEventSummary]:
        """Return the first summary matching the criteria, or None."""
        matches = self.find(record_num=record_num, source=source, fingerprint=fingerprint, path=path)
        return matches[0] if matches else None
