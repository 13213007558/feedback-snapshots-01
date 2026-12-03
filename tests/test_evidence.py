from __future__ import annotations

import gzip
import json
from io import BytesIO
from pathlib import Path
from typing import TYPE_CHECKING, BinaryIO

import pytest

from dissect.regf import CountingFile, EvidenceTracer, RegistryHive
from dissect.regf.exceptions import RegistryKeyNotFoundError, RegistryValueNotFoundError

if TYPE_CHECKING:
    from dissect.regf import EvidenceSession

DATA_DIR = Path(__file__).parent / "_data"
FASTLEAF_GZ = DATA_DIR / "FastLeaf.gz"
BAD_VALUE_GZ = DATA_DIR / "BadKeyValueCell.gz"
SYSTEM_GZ = DATA_DIR / "SYSTEM.gz"

TARGET_NAME = "Администратор"
SECOND_KEY_NAME = "Гость"
MISSING_NAME = "NoSuchSubkey"

# Fixed cell locations in the bundled FastLeaf.gz image (see tests/_data).
ROOT_OFFSET = 0x20
INDEX_OFFSET = 0x70
TARGET_OFFSET = 0x88
SECOND_KEY_OFFSET = 0xF8

# Cell sizes (including the 4-byte size prefix) for the FastLeaf cells above.
ROOT_CELL_SIZE = 80
INDEX_CELL_SIZE = 24
TARGET_CELL_SIZE = 112
SECOND_KEY_CELL_SIZE = 96
HBASE_BLOCK_SIZE = 4096


def fastleaf_image() -> bytes:
    return gzip.decompress(FASTLEAF_GZ.read_bytes())


def run_fastleaf_audit(fh: BinaryIO, source: str) -> tuple[RegistryHive, EvidenceSession, EvidenceSession]:
    """Enumerate first, then look the same key up by name (plus a missing key).

    Returns the hive and the two isolated review sessions.
    """
    tracer = EvidenceTracer(source=source)

    with tracer.session("review-1-enumerate") as enum_session:
        hive = RegistryHive(fh, source=source, evidence=tracer)
        root = hive.root()
        enumerated = [key.name for key in root.subkeys()]
        assert enumerated == [TARGET_NAME, SECOND_KEY_NAME]

    with hive.evidence_session("review-2-by-name") as lookup_session:
        target = root.subkey(TARGET_NAME)
        assert target.offset == TARGET_OFFSET
        # Querying the same item again is served by the per-key name cache.
        assert root.subkey(TARGET_NAME) is target
        with pytest.raises(RegistryKeyNotFoundError):
            root.subkey(MISSING_NAME)

    return hive, enum_session, lookup_session


def test_evidence_disabled_by_default() -> None:
    hive = RegistryHive(BytesIO(fastleaf_image()))

    assert hive.evidence is None
    assert hive.root().subkey(TARGET_NAME).offset == TARGET_OFFSET


def test_evidence_bool_opt_in_records_default_session() -> None:
    hive = RegistryHive(BytesIO(fastleaf_image()), evidence=True)

    assert hive.evidence is not None
    list(hive.root().subkeys())
    assert hive.root().subkey(TARGET_NAME).offset == TARGET_OFFSET
    with pytest.raises(RegistryKeyNotFoundError):
        hive.root().subkey(MISSING_NAME)

    report = hive.evidence.report()
    assert report is not None
    assert report.session == "default"
    assert {event.category for event in report.reads} >= {"index", "key"}

    # The tracer delegates to the active session for the three headline lists.
    assert hive.evidence.reads == report.reads
    assert hive.evidence.cache_hits == report.cache_hits
    assert hive.evidence.failed_lookups == report.failed_lookups
    assert len(hive.evidence.failed_lookups) == 1
    assert hive.evidence.failed_lookups[0].name == MISSING_NAME


def test_adopted_tracer_source_is_respected_without_hive_source() -> None:
    tracer = EvidenceTracer(source="caller-label://hive")
    hive = RegistryHive(BytesIO(fastleaf_image()), evidence=tracer)

    assert hive.source == "caller-label://hive"
    assert hive.hive_id == tracer.hive_id

    with tracer.session("label-session") as session:
        assert hive.root().subkey(TARGET_NAME).offset == TARGET_OFFSET

    assert session.reads
    assert all(event.source == "caller-label://hive" for event in session.reads)
    assert all(lookup.source == "caller-label://hive" for lookup in session.lookups)


def test_counting_memory_file_enumerate_then_name_lookup_evidence() -> None:
    image = fastleaf_image()
    counter = CountingFile(image, name="counting-memory://FastLeaf")
    tracer = EvidenceTracer(source=counter.name)

    # Review 1: expand/enumerate the keys of the offline hive.
    with tracer.session("review-1-enumerate") as review_enum:
        hive = RegistryHive(counter, source=counter.name, evidence=tracer)
        root = hive.root()
        enumerated = [key.name for key in root.subkeys()]

    assert enumerated == [TARGET_NAME, SECOND_KEY_NAME]

    # The enumeration physically read the root key, the FastLeaf index block
    # and both child key cells.
    assert review_enum.read_offsets() == {
        ROOT_OFFSET,
        INDEX_OFFSET,
        TARGET_OFFSET,
        SECOND_KEY_OFFSET,
    }
    access = {(event.offset, event.category, event.cell_kind) for event in review_enum.reads}
    assert (ROOT_OFFSET, "key", "KeyNode") in access
    assert (INDEX_OFFSET, "index", "FastLeaf") in access
    assert (TARGET_OFFSET, "key", "KeyNode") in access
    assert (SECOND_KEY_OFFSET, "key", "KeyNode") in access
    assert all(event.source == counter.name for event in review_enum.cell_events)
    assert all(event.session == review_enum.name for event in review_enum.cell_events)

    # Reconcile the library trail against the independent counting file.
    assert counter.read_calls == 1 + 2 * 4  # one HBASE read + size/body per cell
    assert counter.bytes_read == (
        HBASE_BLOCK_SIZE + ROOT_CELL_SIZE + INDEX_CELL_SIZE + TARGET_CELL_SIZE + SECOND_KEY_CELL_SIZE
    )
    for event in review_enum.reads:
        assert event.file_offset == hive._hbin_offset + event.offset
        assert (event.file_offset, 4) in counter.read_ranges
        assert (event.file_offset + 4, event.cell_size - 4) in counter.read_ranges

    calls_after_enumeration = counter.read_calls
    bytes_after_enumeration = counter.bytes_read

    # Review 2: look the same item up by name, repeat it, and query a missing
    # subkey. The cell cache is warm from the enumeration.
    with hive.evidence_session("review-2-by-name") as review_lookup:
        target = root.subkey(TARGET_NAME)
        assert target.name == TARGET_NAME
        assert target.offset == TARGET_OFFSET
        assert root.subkey(TARGET_NAME) is target
        with pytest.raises(RegistryKeyNotFoundError):
            root.subkey(MISSING_NAME)

    # The second review performed no physical I/O at all - neither the trail
    # nor the counting file sees a read.
    assert review_lookup.reads == []
    assert counter.read_calls == calls_after_enumeration
    assert counter.bytes_read == bytes_after_enumeration

    # Logical cell accesses in review 2 were all served from the parsed cache.
    assert [event.offset for event in review_lookup.cache_hits] == [
        TARGET_OFFSET,  # target lookup scans the first index entry
        TARGET_OFFSET,  # missing lookup scans the same entry again
        SECOND_KEY_OFFSET,  # ...and the second entry
    ]
    target_hit = next(event for event in review_lookup.cache_hits if event.offset == TARGET_OFFSET)
    assert target_hit.kind == "cache_hit"
    assert target_hit.category == "key"
    assert target_hit.cell_kind == "KeyNode"
    assert target_hit.name == TARGET_NAME

    # The successful lookup independently identifies the returned key cell
    # and the index block that was scanned.
    index_lookup = next(
        lookup
        for lookup in review_lookup.lookups
        if lookup.lookup_kind == "subkey" and lookup.served_from == "index_scan"
    )
    assert index_lookup.name == TARGET_NAME
    assert index_lookup.status == "found"
    assert index_lookup.target is not None
    assert index_lookup.target.offset == TARGET_OFFSET
    assert index_lookup.target.category == "key"
    assert index_lookup.target.kind == "KeyNode"
    assert index_lookup.target.signature == b"nk"
    assert index_lookup.target.source == counter.name

    assert len(index_lookup.scans) == 1
    scan = index_lookup.scans[0]
    assert scan.index.offset == INDEX_OFFSET
    assert scan.index.category == "index"
    assert scan.index.kind == "FastLeaf"
    assert scan.index.signature == b"lf"
    assert scan.count == 2
    assert scan.entry_offsets == [TARGET_OFFSET, SECOND_KEY_OFFSET]
    assert scan.matched_offset == TARGET_OFFSET
    # Index block and final returned key are distinct identities.
    assert scan.index.offset != index_lookup.target.offset
    assert scan.index.category != index_lookup.target.category

    # The repeated by-name query is short-circuited by the KeyNode name cache.
    name_cache_lookup = next(lookup for lookup in review_lookup.lookups if lookup.served_from == "key_name_cache")
    assert name_cache_lookup.target is not None
    assert name_cache_lookup.target.offset == TARGET_OFFSET
    assert name_cache_lookup.scans == []

    # The nonexistent subkey is recorded as an incomplete lookup together with
    # the exact index block that was actually scanned.
    failed = review_lookup.failed_lookups
    assert len(failed) == 1
    missing_lookup = failed[0]
    assert missing_lookup.name == MISSING_NAME
    assert missing_lookup.status == "not_found"
    assert missing_lookup.target is None
    assert missing_lookup.error is not None
    assert "RegistryKeyNotFoundError" in missing_lookup.error

    assert len(missing_lookup.scans) == 1
    missing_scan = missing_lookup.scans[0]
    assert missing_scan.index.offset == INDEX_OFFSET
    assert missing_scan.index.category == "index"
    assert missing_scan.index.kind == "FastLeaf"
    assert missing_scan.entry_offsets == [TARGET_OFFSET, SECOND_KEY_OFFSET]
    assert missing_scan.matched_offset is None
    assert {entry["offset"] for entry in missing_scan.entries} == {TARGET_OFFSET, SECOND_KEY_OFFSET}

    # Sessions are isolated ledgers: review 1's physical reads stay in review
    # 1 and are not counted in review 2.
    assert [session.name for session in tracer.sessions] == [
        "review-1-enumerate",
        "review-2-by-name",
    ]
    assert all(event.session == "review-2-by-name" for event in review_lookup.cell_events)
    assert review_enum.read_offsets() == {
        ROOT_OFFSET,
        INDEX_OFFSET,
        TARGET_OFFSET,
        SECOND_KEY_OFFSET,
    }
    assert review_lookup.read_offsets() == set()

    # The report is plain JSON-serializable evidence.
    payload = json.loads(json.dumps(review_lookup.to_dict(), ensure_ascii=False))
    assert payload["summary"] == {
        "physical_reads": 0,
        "cache_hits": 3,
        "index_scans": 2,
        "lookups": 3,
        "failed_lookups": 1,
    }


def test_same_name_and_offset_in_another_normal_hive_traces_to_each_original() -> None:
    image = fastleaf_image()
    counting = CountingFile(image, name="counting-memory://FastLeaf")
    hive_a, enum_a, lookup_a = run_fastleaf_audit(counting, counting.name)

    # A second, genuine normal hive (the shipped FastLeaf.gz sample) carries the
    # same key names at the same cell offsets.
    source_b = f"original:{FASTLEAF_GZ.name}"
    with gzip.open(FASTLEAF_GZ, "rb") as normal_fh:
        hive_b, enum_b, lookup_b = run_fastleaf_audit(normal_fh, source_b)

    target_a = next(lookup.target for lookup in lookup_a.lookups if lookup.served_from == "index_scan")
    target_b = next(lookup.target for lookup in lookup_b.lookups if lookup.served_from == "index_scan")
    assert target_a is not None
    assert target_b is not None
    assert (target_a.offset, target_a.name) == (TARGET_OFFSET, TARGET_NAME)
    assert (target_b.offset, target_b.name) == (TARGET_OFFSET, TARGET_NAME)
    assert target_a.source == counting.name
    assert target_b.source == source_b
    assert target_a.source != target_b.source
    assert target_a.hive_id != target_b.hive_id

    scan_a = next(lookup.scans[0].index for lookup in lookup_a.lookups if lookup.scans)
    scan_b = next(lookup.scans[0].index for lookup in lookup_b.lookups if lookup.scans)
    assert (scan_a.offset, scan_a.kind) == (INDEX_OFFSET, "FastLeaf")
    assert (scan_b.offset, scan_b.kind) == (INDEX_OFFSET, "FastLeaf")
    assert scan_a.source == counting.name
    assert scan_b.source == source_b

    # The physical read of the shared target offset is attributed to the right
    # original file in each review.
    target_read_a = [event for event in enum_a.reads if event.offset == TARGET_OFFSET]
    target_read_b = [event for event in enum_b.reads if event.offset == TARGET_OFFSET]
    assert len(target_read_a) == 1
    assert target_read_a[0].source == counting.name
    assert len(target_read_b) == 1
    assert target_read_b[0].source == source_b

    # No evidence record from one hive is mixed into the other's ledger.
    assert {event.source for event in enum_a.cell_events} == {counting.name}
    assert {event.source for event in enum_b.cell_events} == {source_b}
    for session, expected_source in ((lookup_a, counting.name), (lookup_b, source_b)):
        assert {event.source for event in session.cell_events} == {expected_source}
        assert {lookup.source for lookup in session.lookups} == {expected_source}

    # Both hives remain usable and return the same logical item.
    assert hive_a.root().subkey(TARGET_NAME).offset == TARGET_OFFSET
    assert hive_b.root().subkey(TARGET_NAME).name == TARGET_NAME


def test_identical_layout_on_disk_hive_traces_to_its_own_file(tmp_path: Path) -> None:
    image = fastleaf_image()
    counting = CountingFile(image, name="counting-memory://FastLeaf")
    _, enum_memory, lookup_memory = run_fastleaf_audit(counting, counting.name)

    # A second, ordinary hive file on disk with byte-identical layout: same
    # key name at the same cell offsets, but a different original to trace to.
    disk_hive = tmp_path / "normal-FastLeaf.hive"
    disk_hive.write_bytes(image)

    with disk_hive.open("rb") as disk_fh:
        _, enum_disk, lookup_disk = run_fastleaf_audit(disk_fh, str(disk_hive))

    target_memory = next(lookup.target for lookup in lookup_memory.lookups if lookup.served_from == "index_scan")
    target_disk = next(lookup.target for lookup in lookup_disk.lookups if lookup.served_from == "index_scan")
    assert target_memory is not None
    assert target_disk is not None
    assert target_memory.offset == target_disk.offset == TARGET_OFFSET
    assert target_memory.name == target_disk.name == TARGET_NAME
    assert target_memory.source == counting.name
    assert target_disk.source == str(disk_hive)
    assert target_memory.hive_id != target_disk.hive_id

    assert {event.source for event in enum_memory.reads} == {counting.name}
    assert {event.source for event in enum_disk.reads} == {str(disk_hive)}
    assert all(event.file_offset is not None and event.file_offset > 0 for event in enum_disk.reads)


def test_cold_name_lookup_records_read_order_and_scanned_index() -> None:
    tracer = EvidenceTracer(source="cold://FastLeaf")

    with tracer.session("cold-lookup") as session:
        hive = RegistryHive(BytesIO(fastleaf_image()), source="cold://FastLeaf", evidence=tracer)
        guest = hive.root().subkey(SECOND_KEY_NAME)

    assert guest.name == SECOND_KEY_NAME
    assert guest.offset == SECOND_KEY_OFFSET
    assert session.cache_hits == []

    # Constructor root, then the index block, then the two candidate keys in
    # index order (the matching second entry is read last).
    assert [event.offset for event in session.reads] == [
        ROOT_OFFSET,
        INDEX_OFFSET,
        TARGET_OFFSET,
        SECOND_KEY_OFFSET,
    ]
    seq_by_offset = {event.offset: event.seq for event in session.reads}
    assert seq_by_offset[INDEX_OFFSET] < seq_by_offset[TARGET_OFFSET] < seq_by_offset[SECOND_KEY_OFFSET]

    lookup = session.lookups[0]
    assert lookup.status == "found"
    assert lookup.target is not None
    assert lookup.target.offset == SECOND_KEY_OFFSET
    assert lookup.target.category == "key"
    assert len(lookup.scans) == 1
    scan = lookup.scans[0]
    assert scan.index.offset == INDEX_OFFSET
    assert scan.entry_offsets == [TARGET_OFFSET, SECOND_KEY_OFFSET]
    assert scan.matched_offset == SECOND_KEY_OFFSET


def test_previous_review_physical_reads_are_not_counted_in_next_session() -> None:
    image = gzip.decompress(BAD_VALUE_GZ.read_bytes())
    tracer = EvidenceTracer(source="isolation://BadKeyValueCell")

    # Previous review: expand the root and the Service key index.
    with tracer.session("previous-review") as previous:
        hive = RegistryHive(BytesIO(image), source="isolation://BadKeyValueCell", evidence=tracer)
        root = hive.root()
        assert [key.name for key in root.subkeys()] == ["Service"]

    previous_read_offsets = previous.read_offsets()
    assert previous_read_offsets == {ROOT_OFFSET, INDEX_OFFSET, 0x80}

    # Current review: resolve Service by name (warm cell cache) and enumerate
    # its values, which forces brand-new value-cell physical reads.
    with hive.evidence_session("current-review") as current:
        service = root.subkey("Service")
        assert service.name == "Service"
        values = list(service.values())

    assert {value.name for value in values} == {"Type", "Start"}

    current_read_offsets = current.read_offsets()
    # Only the value-list cell and the value cells (including the malformed
    # 0x130 cell that the parser skips) were physically read in this review.
    assert current_read_offsets == {0xD8, 0xE8, 0x108, 0x130}
    assert current_read_offsets.isdisjoint(previous_read_offsets)

    # The Service key cell from the previous review is logically accessed but
    # served from cache - it is not counted as a physical read again.
    assert TARGET_OFFSET not in current_read_offsets
    service_cache_hits = [event for event in current.cache_hits if event.offset == 0x80]
    assert len(service_cache_hits) == 1
    assert service_cache_hits[0].category == "key"

    # The previous review's ledger is preserved untouched on its own session.
    assert previous.read_offsets() == {ROOT_OFFSET, INDEX_OFFSET, 0x80}
    assert [session.name for session in tracer.sessions] == ["previous-review", "current-review"]


def test_value_lookup_evidence_identifies_returned_value_cell() -> None:
    image = gzip.decompress(BAD_VALUE_GZ.read_bytes())
    tracer = EvidenceTracer(source="value-evidence://BadKeyValueCell")

    with tracer.session("value-review") as session:
        hive = RegistryHive(BytesIO(image), source="value-evidence://BadKeyValueCell", evidence=tracer)
        service = hive.root().subkey("Service")
        value = service.value("Type")

        missing_value_name = "AbsentValue"
        with pytest.raises(RegistryValueNotFoundError):
            service.value(missing_value_name)

    assert value.name == "Type"
    assert value.type == 4  # REG_DWORD
    assert value.value == 224
    assert value.offset == 0xE8

    value_lookup = next(
        lookup for lookup in session.lookups if lookup.lookup_kind == "value" and lookup.status == "found"
    )
    assert value_lookup.name == "Type"
    assert value_lookup.target is not None
    assert value_lookup.target.category == "value"
    assert value_lookup.target.kind == "KeyValue"
    assert value_lookup.target.signature == b"vk"
    assert value_lookup.target.offset == 0xE8
    assert value_lookup.target.name == "Type"
    assert value_lookup.served_from == "value_scan"

    failed_value = next(lookup for lookup in session.failed_lookups if lookup.lookup_kind == "value")
    assert failed_value.name == missing_value_name
    assert failed_value.status == "not_found"
    assert failed_value.target is None
    assert failed_value.error is not None
    assert "RegistryValueNotFoundError" in failed_value.error

    # Both valid value cells were physically read while scanning for the
    # missing value (value cells are not cached by the parser today).
    vk_read_offsets = {event.offset for event in session.reads if event.signature == b"vk"}
    assert vk_read_offsets == {0xE8, 0x108}

    # The malformed cell is still accounted as a physical read even though the
    # parser warns and skips it.
    bad_read = next(event for event in session.reads if event.offset == 0x130)
    assert bad_read.signature == b"6\x00"
    assert bad_read.category == "unknown"


def test_system_hive_evidence_on_deep_path_and_missing_index() -> None:
    tracer = EvidenceTracer(source="original:SYSTEM.gz")

    with tracer.session("system-review") as session, gzip.open(SYSTEM_GZ, "rb") as fh:
        hive = RegistryHive(fh, source="original:SYSTEM.gz", evidence=tracer)
        root = hive.root()

        assert len(list(root.subkeys())) == 17

        deep = hive.open("ControlSet001\\Services\\Tcpip\\Parameters\\DNSRegisteredAdapters")
        assert deep.name == "DNSRegisteredAdapters"

        missing_name = "AuditMissingSubkey"
        with pytest.raises(RegistryKeyNotFoundError):
            root.subkey(missing_name)

        report_payload = session.to_dict()

    summary = session.report().summary()
    assert summary["physical_reads"] > 0
    assert summary["lookups"] >= 5
    assert summary["failed_lookups"] == 1

    for lookup in session.lookups:
        if lookup.target is not None:
            assert lookup.target.category in {"key", "value"}
        for scan in lookup.scans:
            assert scan.index.category == "index"
            assert scan.index.offset is not None

    missing_lookup = session.failed_lookups[0]
    assert missing_lookup.name == missing_name
    assert len(missing_lookup.scans) >= 1

    # The recorded scan is exactly the root key's real index block.
    root_index = root._subkey_list
    assert missing_lookup.scans[0].index.offset == root_index.offset
    assert missing_lookup.scans[0].index.kind == type(root_index).__name__
    assert len(missing_lookup.scans[0].entry_offsets) == root_index.count

    encoded = json.dumps(report_payload, ensure_ascii=False)
    assert "physical_reads" in encoded
    assert "cache_hits" in encoded
    assert "failed_lookups" in encoded
    assert "scanned_indexes" in encoded
