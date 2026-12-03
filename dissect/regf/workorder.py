"""Work-order view for registry value reads.

A registry investigation work order is allowed to carry only a narrow,
approved vocabulary:

* registered registry value types (the ``REG_*`` constants from
  :mod:`dissect.regf.c_regf`),
* public branch codenames that stand in for the real hive/key path, and
* registered failure stages of the read/interpretation pipeline.

The full value content (including the original bytes of a value that could
not be interpreted), the raw exception text and the exact cells and file
positions that were read from the hive stay in the internal
:class:`AccessRecord`, which remains with the investigator.

Every read produces one :class:`AccessRecord` with a stable ``access_id``.
The public :class:`WorkOrderTicket` projected from that record echoes the
same ``access_id`` and the same opaque ``location_code``, so an outbound work
order and the internal result can always be correlated to the very same
access.

The view never re-implements value decoding: it drives the existing
``KeyValue.data`` / ``KeyValue.value`` cached pipeline and shares the exact
result object with the regular parser.
"""

from __future__ import annotations

import dataclasses
import hashlib
import logging
import struct
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any, BinaryIO

from dissect.regf.c_regf import (
    REG_BINARY,
    REG_DWORD,
    REG_DWORD_BIG_ENDIAN,
    REG_EXPAND_SZ,
    REG_FULL_RESOURCE_DESCRIPTOR,
    REG_LINK,
    REG_MULTI_SZ,
    REG_NONE,
    REG_QWORD,
    REG_RESOURCE_LIST,
    REG_RESOURCE_REQUIREMENTS_LIST,
    REG_SZ,
    c_regf,
)
from dissect.regf.exceptions import ValueInterpretationError

if TYPE_CHECKING:
    from dissect.regf.regf import KeyNode, KeyValue, RegistryHive

log = logging.getLogger(__name__)

WORK_ORDER_SCHEMA = "dissect.regf.work-order/1"

#: Outbound status codes. ``UNKNOWN_TYPE`` is a classification of the type
#: catalog; ``DECODE_FAILED`` means a registered type was read but its
#: interpretation raised. The two must never be conflated.
STATUS_DECODED = "DECODED"
STATUS_RAW_BYTES = "RAW_BYTES"
STATUS_UNKNOWN_TYPE = "UNKNOWN_TYPE"
STATUS_DECODE_FAILED = "DECODE_FAILED"

APPROVED_STATUSES: frozenset[str] = frozenset(
    {STATUS_DECODED, STATUS_RAW_BYTES, STATUS_UNKNOWN_TYPE, STATUS_DECODE_FAILED}
)

#: Registered failure stages, ordered along the value read pipeline.
STAGE_CELL_LOCATE = "CELL_LOCATE"
STAGE_VALUE_DATA_READ = "VALUE_DATA_READ"
STAGE_SEGMENT_READ = "SEGMENT_READ"
STAGE_SEGMENT_ASSEMBLY = "SEGMENT_ASSEMBLY"
STAGE_TYPE_DECODE = "TYPE_DECODE"

APPROVED_FAILURE_STAGES: frozenset[str] = frozenset(
    {
        STAGE_CELL_LOCATE,
        STAGE_VALUE_DATA_READ,
        STAGE_SEGMENT_READ,
        STAGE_SEGMENT_ASSEMBLY,
        STAGE_TYPE_DECODE,
    }
)

#: Location roles used in provenance records.
ROLE_VALUE_CELL = "value_cell"
ROLE_INLINE_DATA = "inline_data"
ROLE_DATA_CELL = "data_cell"
ROLE_BIG_DATA_CELL = "big_data_cell"
ROLE_SEGMENT_LIST_CELL = "segment_list_cell"
ROLE_SEGMENT_CELL = "segment_cell"


@dataclass(frozen=True)
class TypeDescriptor:
    """A registered registry value type.

    ``interpretation`` describes what the regular parser does with the raw
    bytes: ``native`` returns an integer/string/list, ``raw`` returns the
    original bytes (either by design for binary types or because the type is
    not implemented by this parser).
    """

    code: int
    name: str
    interpretation: str


#: The closed catalog of types registered by this package. A type id absent
#: from this table is an unknown type for work-order purposes.
TYPE_CATALOG: dict[int, TypeDescriptor] = {
    REG_NONE: TypeDescriptor(REG_NONE, "REG_NONE", "raw"),
    REG_SZ: TypeDescriptor(REG_SZ, "REG_SZ", "string"),
    REG_EXPAND_SZ: TypeDescriptor(REG_EXPAND_SZ, "REG_EXPAND_SZ", "string"),
    REG_BINARY: TypeDescriptor(REG_BINARY, "REG_BINARY", "raw"),
    REG_DWORD: TypeDescriptor(REG_DWORD, "REG_DWORD", "native"),
    REG_DWORD_BIG_ENDIAN: TypeDescriptor(REG_DWORD_BIG_ENDIAN, "REG_DWORD_BIG_ENDIAN", "native"),
    REG_LINK: TypeDescriptor(REG_LINK, "REG_LINK", "raw"),
    REG_MULTI_SZ: TypeDescriptor(REG_MULTI_SZ, "REG_MULTI_SZ", "string-list"),
    REG_RESOURCE_LIST: TypeDescriptor(REG_RESOURCE_LIST, "REG_RESOURCE_LIST", "raw"),
    REG_FULL_RESOURCE_DESCRIPTOR: TypeDescriptor(REG_FULL_RESOURCE_DESCRIPTOR, "REG_FULL_RESOURCE_DESCRIPTOR", "raw"),
    REG_RESOURCE_REQUIREMENTS_LIST: TypeDescriptor(
        REG_RESOURCE_REQUIREMENTS_LIST, "REG_RESOURCE_REQUIREMENTS_LIST", "raw"
    ),
    REG_QWORD: TypeDescriptor(REG_QWORD, "REG_QWORD", "native"),
}


def registered_type(type_id: int) -> TypeDescriptor | None:
    """Return the registered descriptor for ``type_id`` or ``None``."""
    return TYPE_CATALOG.get(int(type_id))


def make_location_code(hive_name: str | None, key_path: str, value_name: str, cell_offset: int | None) -> str:
    """Build the opaque public locator codename for one value access.

    The code is deterministic for the same original location but does not
    reveal the value name or the raw path in the outbound ticket.
    """
    material = "\x1f".join(
        [
            hive_name or "",
            key_path or "",
            value_name or "",
            "" if cell_offset is None else f"0x{int(cell_offset):x}",
        ]
    )
    digest = hashlib.sha1(material.encode("utf-8", "surrogateescape")).hexdigest()[:12].upper()
    return f"LOC-{digest}"


class BranchRegistry:
    """Maps real hive/key coordinates to public branch codenames.

    Explicit mappings are used for investigation branches that have an
    approved codename. Unmapped branches receive a stable, non-reversible
    codename derived from their coordinates.
    """

    def __init__(self, mappings: dict[tuple[str, str], str] | None = None) -> None:
        self._mappings: dict[tuple[str, str], str] = dict(mappings or {})

    def register(self, hive_name: str | None, key_path: str, codename: str) -> None:
        """Register the public codename for ``(hive name, key path)``."""
        self._mappings[(self._normalise(hive_name), key_path or "")] = codename

    @staticmethod
    def _normalise(hive_name: str | None) -> str:
        return (hive_name or "").rstrip("\x00")

    def resolve(self, hive_name: str | None, key_path: str) -> str:
        """Return the stable public branch codename for the coordinates."""
        normalised_hive = self._normalise(hive_name)
        normalised_path = key_path or ""
        explicit = self._mappings.get((normalised_hive, normalised_path))
        if explicit is not None:
            return explicit

        material = f"{normalised_hive}\x1f{normalised_path}"
        digest = hashlib.sha1(material.encode("utf-8", "surrogateescape")).hexdigest()[:8].upper()
        return f"BRANCH-{digest}"

    def resolve_coordinates(self, codename: str) -> tuple[str, str] | None:
        """Reverse an explicit codename back to its internal coordinates."""
        for (hive_name, key_path), registered in self._mappings.items():
            if registered == codename:
                return hive_name, key_path
        return None


@dataclass(frozen=True)
class FileReadEvent:
    """One recorded low-level file operation from a :class:`RecordingBinaryIO`."""

    sequence: int
    operation: str
    offset: int | None
    size: int | None
    returned: int | None

    def to_dict(self) -> dict[str, Any]:
        return dataclasses.asdict(self)


class RecordingBinaryIO:
    """Binary file wrapper that records the exact seek/read traffic.

    It is a transparent file double: every :meth:`seek` and :meth:`read` is
    journaled with the absolute stream offset the operation started at, so
    provenance locations can be checked against the bytes actually taken
    from the original file.
    """

    def __init__(self, fh: BinaryIO) -> None:
        self._fh = fh
        self.events: list[FileReadEvent] = []
        self._sequence = 0
        self._position = 0

    @property
    def journal(self) -> RecordingBinaryIO:
        return self

    def seek(self, offset: int, whence: int = 0) -> int:
        position = self._fh.seek(offset, whence)
        self._position = int(position)
        self._record("seek", offset=self._position, size=None, returned=None)
        return position

    def read(self, size: int = -1) -> bytes:
        data = self._fh.read(size)
        returned = len(data) if data is not None else 0
        start = self._position
        self._position += returned
        self._record("read", offset=start, size=size, returned=returned)
        return data

    def tell(self) -> int:
        self._position = int(self._fh.tell())
        return self._position

    def close(self) -> None:
        self._fh.close()

    def __enter__(self) -> RecordingBinaryIO:
        return self

    def __exit__(self, exc_type: object, exc: object, traceback: object) -> None:
        self.close()

    def __getattr__(self, name: str) -> Any:
        return getattr(self._fh, name)

    def _record(self, operation: str, offset: int | None, size: int | None, returned: int | None) -> None:
        self._sequence += 1
        self.events.append(
            FileReadEvent(
                sequence=self._sequence,
                operation=operation,
                offset=offset,
                size=size,
                returned=returned,
            )
        )

    def read_events_at(self, file_offset: int) -> list[FileReadEvent]:
        """Return read events that started at or covered ``file_offset``."""
        matches: list[FileReadEvent] = []
        for event in self.events:
            if event.operation != "read" or event.offset is None:
                continue
            end = event.offset + (event.returned or 0)
            if event.offset <= file_offset < end or event.offset == file_offset:
                matches.append(event)
        return matches


@dataclass(frozen=True)
class CellRead:
    """One observed ``RegistryHive._cell_data`` call during an access."""

    sequence: int
    cell_offset: int
    payload_length: int
    allocated: bool

    def to_dict(self) -> dict[str, Any]:
        return dataclasses.asdict(self)


@dataclass
class ReadLocation:
    """A cell/byte range that locates a value in the original hive stream."""

    role: str
    cell_offset: int | None
    file_offset: int | None
    payload_length: int | None = None
    index: int | None = None
    signature: str | None = None
    observed: bool = False
    read_count: int = 0
    contributed_length: int | None = None
    journal_matched: bool = False

    def to_dict(self) -> dict[str, Any]:
        return dataclasses.asdict(self)


@dataclass(frozen=True)
class WorkOrderTicket:
    """The approved, outbound work-order view of one value access.

    Only registered type tokens, public branch/location codenames and
    registered status/stage codes are present. Full values, exception text
    and real paths never enter this projection.
    """

    access_id: str
    branch_codename: str
    value_type: str | None
    status: str
    failure_stage: str | None
    location_code: str
    schema: str = WORK_ORDER_SCHEMA

    def to_public_dict(self) -> dict[str, Any]:
        """Return the JSON-serializable outbound ticket."""
        return {
            "schema": self.schema,
            "access_id": self.access_id,
            "branch_codename": self.branch_codename,
            "value_type": self.value_type,
            "status": self.status,
            "failure_stage": self.failure_stage,
            "location_code": self.location_code,
        }

    def render_text(self) -> str:
        """Render the ticket as stable, approved-vocabulary work-order text."""
        stage = self.failure_stage if self.failure_stage is not None else "-"
        value_type = self.value_type if self.value_type is not None else "UNREGISTERED"
        return (
            "REGISTRY-INVESTIGATION-WORK-ORDER\n"
            f"schema={self.schema}\n"
            f"access_id={self.access_id}\n"
            f"branch_codename={self.branch_codename}\n"
            f"value_type={value_type}\n"
            f"status={self.status}\n"
            f"failure_stage={stage}\n"
            f"location_code={self.location_code}"
        )


@dataclass
class AccessRecord:
    """The internal investigation record for one value read.

    This is the shared representation behind the public ticket: it keeps the
    exact result object returned by the regular ``KeyValue.value`` pipeline,
    the complete assembled bytes, the captured exception text and the provenance
    of every cell read.
    """

    access_id: str
    hive_name: str | None
    branch_codename: str
    key_path: str
    value_name: str
    type_id: int
    type_name: str | None
    status: str
    location_code: str
    failure_stage: str | None = None
    result: Any = None
    raw_data: bytes | None = None
    error_type: str | None = None
    error_text: str | None = None
    error: BaseException | None = field(default=None, repr=False, compare=False)
    value_object: KeyValue | None = field(default=None, repr=False, compare=False)
    segment_count: int = 0
    locations: list[ReadLocation] = field(default_factory=list)
    cell_reads: list[CellRead] = field(default_factory=list)
    file_events: list[FileReadEvent] = field(default_factory=list)
    ticket: WorkOrderTicket | None = None

    def to_internal_dict(self) -> dict[str, Any]:
        """Return the JSON-serializable internal investigation report entry."""
        return {
            "schema": WORK_ORDER_SCHEMA,
            "access_id": self.access_id,
            "ticket": self.ticket.to_public_dict() if self.ticket is not None else None,
            "hive": self.hive_name,
            "branch": {
                "codename": self.branch_codename,
                "key_path": self.key_path,
            },
            "value": {
                "name": self.value_name,
                "type_code": self.type_id,
                "type_name": self.type_name,
                "registered": self.type_name is not None,
            },
            "status": self.status,
            "failure_stage": self.failure_stage,
            "error": ({"type": self.error_type, "text": self.error_text} if self.error_type is not None else None),
            "result": jsonable(self.result),
            "raw_data_hex": self.raw_data.hex() if self.raw_data is not None else None,
            "segment_count": self.segment_count,
            "locations": [location.to_dict() for location in self.locations],
            "cell_reads": [read.to_dict() for read in self.cell_reads],
            "file_reads": [event.to_dict() for event in self.file_events],
        }

    def raise_for_failure(self) -> None:
        """Raise :class:`ValueInterpretationError` if this access failed.

        The original interpretation exception is attached as ``__cause__``;
        the structured error carries the same ``access_id`` and stage as the
        public ticket so a raised failure correlates to this exact access.
        """
        if self.status != STATUS_DECODE_FAILED:
            return
        error = ValueInterpretationError(
            f"{self.error_type}: {self.error_text}",
            access_id=self.access_id,
            stage=self.failure_stage,
            type_id=self.type_id,
        )
        raise error from self.error


class AccessLedger:
    """Correlates public ticket ids with internal access records."""

    def __init__(self, prefix: str = "ACC") -> None:
        self.prefix = prefix
        self._counter = 0
        self._records: dict[str, AccessRecord] = {}
        self._order: list[str] = []

    def new_access_id(self) -> str:
        self._counter += 1
        return f"{self.prefix}-{self._counter:04d}"

    def add(self, record: AccessRecord) -> None:
        self._records[record.access_id] = record
        self._order.append(record.access_id)

    def get(self, access_id: str) -> AccessRecord:
        """Return the internal record for a public ``access_id``."""
        return self._records[access_id]

    def find(self, *, value_name: str | None = None, location_code: str | None = None) -> AccessRecord | None:
        """Find a recorded access by internal value name or location codename."""
        for access_id in self._order:
            record = self._records[access_id]
            if value_name is not None and record.value_name != value_name:
                continue
            if location_code is not None and record.location_code != location_code:
                continue
            return record
        return None

    def records(self) -> list[AccessRecord]:
        """Return all access records in creation order."""
        return [self._records[access_id] for access_id in self._order]

    def internal_report(self) -> dict[str, Any]:
        """Build the full internal investigation report."""
        return {
            "schema": WORK_ORDER_SCHEMA,
            "access_count": len(self._order),
            "records": [record.to_internal_dict() for record in self.records()],
        }


def jsonable(value: Any) -> Any:
    """Convert parser results into JSON-native data (bytes become hex markers)."""
    if isinstance(value, bytes):
        return {"__bytes_hex__": value.hex()}
    if isinstance(value, (list, tuple)):
        return [jsonable(item) for item in value]
    if isinstance(value, dict):
        return {str(key): jsonable(item) for key, item in value.items()}
    if isinstance(value, (str, int, float, bool)) or value is None:
        return value
    return repr(value)


class _CellReadTrace:
    """Context manager recording every ``_cell_data`` call on a hive."""

    def __init__(self, hive: RegistryHive) -> None:
        self.hive = hive
        self.reads: list[CellRead] = []
        self._original: Any = None
        self._sequence = 0

    def __enter__(self) -> _CellReadTrace:
        self._original = self.hive._cell_data
        trace = self

        def traced_cell_data(offset: int) -> tuple[bool, bytes]:
            allocated, data = self._original(offset)
            trace._sequence += 1
            trace.reads.append(
                CellRead(
                    sequence=trace._sequence,
                    cell_offset=int(offset),
                    payload_length=len(data),
                    allocated=bool(allocated),
                )
            )
            return allocated, data

        self.hive._cell_data = traced_cell_data
        return self

    def __exit__(self, exc_type: object, exc: object, traceback: object) -> None:
        if self._original is not None:
            self.hive._cell_data = self._original


class WorkOrderView:
    """Build work-order tickets and internal records for registry values.

    Parameters
    ----------
    hive:
        The opened :class:`~dissect.regf.regf.RegistryHive` to read from.
    ledger:
        Optional :class:`AccessLedger`; a fresh one is created per view.
    branches:
        Optional :class:`BranchRegistry` with approved public codenames.
    """

    def __init__(
        self,
        hive: RegistryHive,
        ledger: AccessLedger | None = None,
        branches: BranchRegistry | None = None,
    ) -> None:
        self.hive = hive
        self.ledger = ledger or AccessLedger()
        self.branches = branches or BranchRegistry()

    def read_key(self, key: KeyNode) -> list[AccessRecord]:
        """Read every value of ``key`` and return one access record each."""
        return [self.read(key, value) for value in key.values()]

    def read_value(self, value: KeyValue, key: KeyNode | None = None) -> AccessRecord:
        """Read a value, resolving its parent key from the value when known."""
        if key is None:
            key = getattr(value, "parent_key", None)
        return self.read(key, value)

    def read(self, key: KeyNode | None, value: KeyValue) -> AccessRecord:
        """Read one :class:`~dissect.regf.regf.KeyValue` into a work-order access.

        The existing ``KeyValue.value`` cached pipeline is driven exactly once
        (its cached result is shared with the regular parser). Any
        interpretation error is captured on the internal record instead of
        escaping; the public ticket reports the registered failure stage.
        """
        access_id = self.ledger.new_access_id()
        key_path = key.path if key is not None else getattr(getattr(value, "parent_key", None), "path", "")
        hive_name = getattr(self.hive, "filename", None)
        branch_codename = self.branches.resolve(hive_name, key_path)

        type_id = int(value.type)
        descriptor = TYPE_CATALOG.get(type_id)
        value_cell_offset = getattr(value, "cell_offset", None)
        location_code = make_location_code(hive_name, key_path, value.name, value_cell_offset)

        record = AccessRecord(
            access_id=access_id,
            hive_name=hive_name,
            branch_codename=branch_codename,
            key_path=key_path or "",
            value_name=value.name,
            type_id=type_id,
            type_name=descriptor.name if descriptor is not None else None,
            status=STATUS_DECODE_FAILED,
            location_code=location_code,
            value_object=value,
        )

        journal = getattr(self.hive.fh, "journal", None)

        with _CellReadTrace(self.hive) as trace:
            # Drive the shared KeyValue pipeline first so the trace captures
            # the canonical reads (and the cached cell objects) for this access.
            error: BaseException | None = None
            result: Any = None
            try:
                result = value.value
            except Exception as exc:  # Capture every interpretation failure for the ticket.
                error = exc

            try:
                locations, segment_count = self._collect_locations(value)
            except Exception as exc:  # Provenance collection must not mask the read result.
                locations = []
                segment_count = 0
                if error is None:
                    error = exc

            record.locations = locations
            record.segment_count = segment_count
            record.cell_reads = list(trace.reads)

        self._annotate_observed_reads(record, journal)

        if error is not None:
            record.status = STATUS_DECODE_FAILED
            record.failure_stage = infer_failure_stage(error, record)
            record.error_type = type(error).__name__
            record.error_text = str(error)
            record.error = error
            record.result = None
        else:
            record.result = result
            record.status = classify_success(type_id, result)

        # The assembled original bytes are retained for investigators even
        # when type interpretation failed (the data property is cached and
        # was evaluated by the shared value pipeline before decoding).
        record.raw_data = getattr(value, "__dict__", {}).get("data")

        ticket = WorkOrderTicket(
            access_id=access_id,
            branch_codename=branch_codename,
            value_type=descriptor.name if descriptor is not None else None,
            status=record.status,
            failure_stage=record.failure_stage,
            location_code=location_code,
        )
        record.ticket = ticket
        record.file_events = self._matching_file_events(journal, record.locations)
        self.ledger.add(record)

        log.debug(
            "Work-order access %s for %r (%s) -> %s%s",
            access_id,
            value.name,
            descriptor.name if descriptor is not None else f"0x{type_id:x}",
            record.status,
            f" at {record.failure_stage}" if record.failure_stage else "",
        )
        return record

    def read_strict(self, key: KeyNode | None, value: KeyValue) -> AccessRecord:
        """Read a value and raise :class:`ValueInterpretationError` on failure.

        The access record is still recorded in the ledger before the error is
        raised, so the failed access remains correlateable by ``access_id``.
        """
        record = self.read(key, value)
        record.raise_for_failure()
        return record

    def _collect_locations(self, value: KeyValue) -> tuple[list[ReadLocation], int]:
        """Build the coordinate plan for the cells backing ``value``.

        Coordinates come from the same CM_KEY_VALUE / CM_BIG_DATA structures
        the parser uses; segment offsets are read with the same int32 array
        decoding as :class:`~dissect.regf.regf.BigData`.
        """
        base = int(getattr(self.hive, "_hbin_offset", 0))
        locations: list[ReadLocation] = []

        value_cell_offset = getattr(value, "cell_offset", None)
        if value_cell_offset is not None:
            value_cell_int = int(value_cell_offset)
            locations.append(
                ReadLocation(
                    role=ROLE_VALUE_CELL,
                    cell_offset=value_cell_int,
                    file_offset=base + value_cell_int,
                    signature=b"vk".decode(),
                )
            )
            # Resolve the value cell through the cached cell API so the access
            # trace contains a real read of the very cell this ticket is for
            # (when it was not already cached by enumeration).
            try:
                self.hive.cell(value_cell_offset)
            except Exception:  # Coordinate re-resolution is best-effort evidence.
                log.debug("Failed to re-resolve value cell 0x%x", value_cell_int, exc_info=True)

        data_length = int(value.cell.DataLength)
        # Keep the native cstruct integer for hive.cell lookups: the parser's
        # LRU cache is keyed by those exact integer subtypes.
        data_ref = value.cell.Data
        data_ref_int = int(data_ref)

        if data_length & 0x80000000:
            # CM_KEY_VALUE_SPECIAL_SIZE: the Data field holds the inline bytes.
            data_field_file_offset = base + int(value_cell_offset) + 4 + 8 if value_cell_offset is not None else None
            locations.append(
                ReadLocation(
                    role=ROLE_INLINE_DATA,
                    cell_offset=None,
                    file_offset=data_field_file_offset,
                    payload_length=int(value.size),
                    signature=None,
                )
            )
            return locations, 0

        if value.is_big_value:
            locations.append(
                ReadLocation(
                    role=ROLE_BIG_DATA_CELL,
                    cell_offset=data_ref_int,
                    file_offset=base + data_ref_int,
                    signature=b"db".decode(),
                )
            )

            big_data = self.hive.cell(data_ref)
            list_offset = int(big_data.cell.List)
            segment_count = int(big_data.cell.Count)
            locations.append(
                ReadLocation(
                    role=ROLE_SEGMENT_LIST_CELL,
                    cell_offset=list_offset,
                    file_offset=base + list_offset,
                    payload_length=4 * segment_count,
                )
            )

            list_payload = self.hive.cell_data(list_offset)
            segment_offsets = [int(entry) for entry in c_regf.int32[segment_count](list_payload)]
            for index, segment_offset in enumerate(segment_offsets):
                locations.append(
                    ReadLocation(
                        role=ROLE_SEGMENT_CELL,
                        cell_offset=segment_offset,
                        file_offset=base + segment_offset,
                        index=index,
                        contributed_length=16344,  # CM_KEY_VALUE_BIG per-segment cap
                    )
                )
            return locations, segment_count

        locations.append(
            ReadLocation(
                role=ROLE_DATA_CELL,
                cell_offset=data_ref_int,
                file_offset=base + data_ref_int,
            )
        )
        return locations, 0

    @staticmethod
    def _annotate_observed_reads(record: AccessRecord, journal: RecordingBinaryIO | None) -> None:
        reads_by_offset: dict[int, list[CellRead]] = {}
        for read in record.cell_reads:
            reads_by_offset.setdefault(read.cell_offset, []).append(read)

        for location in record.locations:
            if location.cell_offset is None:
                continue
            observed_reads = reads_by_offset.get(location.cell_offset, [])
            if observed_reads:
                location.observed = True
                location.read_count = len(observed_reads)
                location.payload_length = observed_reads[-1].payload_length
                if location.role == ROLE_SEGMENT_CELL and location.contributed_length is not None:
                    location.contributed_length = min(observed_reads[-1].payload_length, 16344)
            elif journal is not None and location.file_offset is not None:
                events = journal.read_events_at(location.file_offset)
                if events:
                    location.journal_matched = True
                    location.observed = True
                    location.read_count = len(events)
                    if location.payload_length is None:
                        location.payload_length = events[-1].returned

    @staticmethod
    def _matching_file_events(journal: RecordingBinaryIO | None, locations: list[ReadLocation]) -> list[FileReadEvent]:
        if journal is None:
            return []
        wanted_offsets = {location.file_offset for location in locations if location.file_offset is not None}
        matching: list[FileReadEvent] = []
        for event in journal.events:
            if event.operation == "read" and event.offset in wanted_offsets:
                matching.append(event)
        return matching


def classify_success(type_id: int, result: Any) -> str:
    """Classify a successfully parsed value into a work-order status."""
    descriptor = TYPE_CATALOG.get(int(type_id))
    if descriptor is None:
        return STATUS_UNKNOWN_TYPE
    if isinstance(result, bytes):
        return STATUS_RAW_BYTES
    return STATUS_DECODED


def infer_failure_stage(error: BaseException, record: AccessRecord) -> str:
    """Map a captured interpretation error to a registered failure stage."""
    if isinstance(error, (UnicodeDecodeError, UnicodeError)):
        return STAGE_TYPE_DECODE

    segment_roles = {ROLE_SEGMENT_CELL, ROLE_SEGMENT_LIST_CELL, ROLE_BIG_DATA_CELL}
    segment_locations = [location for location in record.locations if location.role in segment_roles]
    if segment_locations and any(not location.observed for location in segment_locations):
        return STAGE_SEGMENT_READ

    if any(location.role == ROLE_VALUE_CELL and not location.observed for location in record.locations):
        return STAGE_CELL_LOCATE

    if isinstance(error, (EOFError, struct.error)):
        return STAGE_VALUE_DATA_READ

    return STAGE_TYPE_DECODE


def read_value(
    value: KeyValue,
    key: KeyNode | None = None,
    *,
    hive: RegistryHive | None = None,
    ledger: AccessLedger | None = None,
    branches: BranchRegistry | None = None,
) -> AccessRecord:
    """Convenience entry point: read one value into a work-order access."""
    target_hive = hive if hive is not None else value.hive
    view = WorkOrderView(target_hive, ledger=ledger, branches=branches)
    return view.read_value(value, key)


#: Alias for callers that prefer the reader terminology.
WorkOrderReader = WorkOrderView
