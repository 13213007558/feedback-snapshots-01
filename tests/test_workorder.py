"""Acceptance checks for the registry value-read work-order view.

These tests exercise the exact contract from the investigation work order:

* one ordinary ``REG_SZ`` string reads back through the shared internal
  ``KeyValue.value`` result;
* one value assembled from multiple BigData segment cells fails
  interpretation in a controlled, deterministic way after concatenation,
  with the original exception text preserved;
* unknown (unregistered) types are classified separately from read/decode
  failures, while registered binary types keep returning original bytes;
* every location cites absolute offsets that are verified against the real
  generated hive bytes and against a recording file double;
* the public ticket uses only registered types, public branch/location
  codenames and registered failure stages and never leaks value content or
  exception text;
* each ticket's ``access_id`` correlates it to the same internal access
  record and the same shared result object.

The controlled hive builder is re-exported as ``build_controlled_hive`` so
independent review checks can reuse the same local scenario.
"""

from __future__ import annotations

import gzip
import json
import os
import struct
import subprocess
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Iterator

import pytest

from dissect.regf import (
    TYPE_CATALOG,
    WORK_ORDER_SCHEMA,
    BranchRegistry,
    RecordingBinaryIO,
    RegistryHive,
    ValueInterpretationError,
    WorkOrderView,
    jsonable,
)
from dissect.regf.c_regf import REG_MULTI_SZ
from dissect.regf.workorder import (
    APPROVED_FAILURE_STAGES,
    APPROVED_STATUSES,
    STAGE_TYPE_DECODE,
    STATUS_DECODED,
    STATUS_DECODE_FAILED,
    STATUS_RAW_BYTES,
    STATUS_UNKNOWN_TYPE,
)
from dissect.regf.workorder_fixture import (
    BIG_VALUE_TOTAL,
    BRANCH_CODENAME,
    COUNTER_EXPECTED,
    HIVE_FILENAME,
    KEY_PATH,
    PLAIN_EXPECTED,
    PLAIN_VALUE_NAME,
    RAW_EXPECTED,
    RESOURCE_DATA,
    RESOURCE_VALUE_NAME,
    SEGMENT_SIZE,
    SEGMENTED_VALUE_NAME,
    UNKNOWN_EXPECTED,
    UNKNOWN_TYPE_ID,
    build_controlled_hive,
)

REPO_ROOT = Path(__file__).resolve().parents[1]
SYSTEM_HIVE = Path(__file__).parent / "_data" / "SYSTEM.gz"

__all__ = ["build_controlled_hive", "controlled_session"]


@dataclass
class ControlledSession:
    spec: Any
    hive_path: Path
    hive: RegistryHive
    recording: RecordingBinaryIO
    view: WorkOrderView
    key: Any
    records: list[Any]
    by_name: dict[str, Any]

    def close(self) -> None:
        self.recording.close()


@pytest.fixture
def controlled_session(tmp_path: Path) -> Iterator[ControlledSession]:
    hive_path = tmp_path / "controlled-workorder.regf"
    spec = build_controlled_hive(hive_path)

    recording = RecordingBinaryIO(hive_path.open("rb"))
    hive = RegistryHive(recording)
    branches = BranchRegistry({(spec.hive_filename, spec.key_path): spec.branch_codename})
    view = WorkOrderView(hive, branches=branches)
    key = hive.open(spec.key_path)
    records = view.read_key(key)
    by_name = {record.value_name: record for record in records}

    session = ControlledSession(
        spec=spec,
        hive_path=hive_path,
        hive=hive,
        recording=recording,
        view=view,
        key=key,
        records=records,
        by_name=by_name,
    )
    yield session
    session.close()


def _read_cell_size_and_payload(raw: Any, file_offset: int, payload_length: int) -> tuple[int, bytes]:
    raw.seek(file_offset)
    size_dword = raw.read(4)
    signed_size = struct.unpack("<i", size_dword)[0]
    payload = raw.read(payload_length)
    return signed_size, payload


def test_plain_string_shares_the_internal_result(controlled_session: ControlledSession) -> None:
    record = controlled_session.by_name[PLAIN_VALUE_NAME]
    source = record.value_object

    assert record.status == STATUS_DECODED
    assert record.type_id == 1
    assert record.type_name == "REG_SZ"
    assert record.result == PLAIN_EXPECTED

    # The view consumes the exact cached KeyValue pipeline result.
    assert source is not None
    assert "value" in source.__dict__
    assert record.result is source.__dict__["value"]
    assert record.result is source.value

    assert record.branch_codename == BRANCH_CODENAME
    assert record.key_path == KEY_PATH
    assert record.ticket is not None
    assert record.ticket.access_id == record.access_id
    assert record.ticket.location_code == record.location_code
    assert record.ticket.value_type == "REG_SZ"
    assert record.ticket.status == STATUS_DECODED
    assert record.ticket.failure_stage is None


def test_normal_numeric_and_registered_binary_classifications(controlled_session: ControlledSession) -> None:
    counter = controlled_session.by_name["Counter"]
    assert counter.status == STATUS_DECODED
    assert counter.type_name == "REG_DWORD"
    assert counter.result == COUNTER_EXPECTED
    assert counter.result is counter.value_object.__dict__["value"]

    raw_blob = controlled_session.by_name["RawBlob"]
    assert raw_blob.status == STATUS_RAW_BYTES
    assert raw_blob.type_name == "REG_BINARY"
    assert raw_blob.result == RAW_EXPECTED
    assert raw_blob.result is raw_blob.value_object.__dict__["data"]

    resource = controlled_session.by_name[RESOURCE_VALUE_NAME]
    assert resource.status == STATUS_RAW_BYTES
    assert resource.type_name == "REG_FULL_RESOURCE_DESCRIPTOR"
    assert resource.result == RESOURCE_DATA


def test_unknown_type_is_distinct_from_read_failure(controlled_session: ControlledSession) -> None:
    unknown = controlled_session.by_name["UnknownType"]
    failed = controlled_session.by_name[SEGMENTED_VALUE_NAME]

    assert UNKNOWN_TYPE_ID not in TYPE_CATALOG
    assert unknown.type_id == UNKNOWN_TYPE_ID
    assert unknown.type_name is None
    assert unknown.status == STATUS_UNKNOWN_TYPE
    assert unknown.error is None
    assert unknown.error_text is None
    assert unknown.failure_stage is None
    assert unknown.result == UNKNOWN_EXPECTED

    # The public ticket names no unregistered type code.
    public = unknown.ticket.to_public_dict()
    assert public["status"] == STATUS_UNKNOWN_TYPE
    assert public["value_type"] is None
    public_text = json.dumps(public)
    assert str(UNKNOWN_TYPE_ID) not in public_text
    assert UNKNOWN_EXPECTED.hex() not in unknown.ticket.render_text()

    # The segmented value is a genuine interpretation failure, a different
    # outcome that must not be folded into the unknown-type classification.
    assert failed.status == STATUS_DECODE_FAILED
    assert failed.failure_stage == STAGE_TYPE_DECODE
    assert failed.error_type == "UnicodeDecodeError"
    assert unknown.access_id != failed.access_id


def test_segmented_value_fails_after_multi_cell_assembly_with_exception_text(
    controlled_session: ControlledSession,
) -> None:
    record = controlled_session.by_name[SEGMENTED_VALUE_NAME]
    source = record.value_object

    assert record.status == STATUS_DECODE_FAILED
    assert record.failure_stage == STAGE_TYPE_DECODE
    assert record.error_type == "UnicodeDecodeError"
    assert "utf-16-le" in (record.error_text or "")
    assert "surrogate" in (record.error_text or "")

    # Re-running the same internal KeyValue pipeline reproduces the exact
    # exception text captured on the work-order access.
    with pytest.raises(UnicodeDecodeError) as excinfo:
        source.value
    assert str(excinfo.value) == record.error_text

    # The complete assembled content stays with the investigator.
    assert record.segment_count == 2
    assert record.raw_data == controlled_session.spec.segmented_blob
    assert record.raw_data is not None and len(record.raw_data) == BIG_VALUE_TOTAL

    roles = [location.role for location in record.locations]
    assert roles == [
        "value_cell",
        "big_data_cell",
        "segment_list_cell",
        "segment_cell",
        "segment_cell",
    ]

    segment_locations = [location for location in record.locations if location.role == "segment_cell"]
    assert [location.cell_offset for location in segment_locations] == controlled_session.spec.segment_offsets
    assert all(location.observed for location in record.locations)
    assert all(location.file_offset is not None for location in record.locations)


def test_strict_read_raises_structured_error_correlated_to_same_access(tmp_path: Path) -> None:
    hive_path = tmp_path / "strict.regf"
    build_controlled_hive(hive_path)
    hive = RegistryHive(hive_path.open("rb"))
    view = WorkOrderView(hive)
    key = hive.open(KEY_PATH)
    segmented = key.value(SEGMENTED_VALUE_NAME)

    with pytest.raises(ValueInterpretationError) as excinfo:
        view.read_strict(key, segmented)

    structured = excinfo.value
    # A fresh ledger only reads the one requested value, so the id is ACC-0001.
    assert structured.access_id == "ACC-0001"
    assert structured.stage == STAGE_TYPE_DECODE
    assert structured.type_id == REG_MULTI_SZ
    assert "illegal UTF-16 surrogate" in str(structured)
    assert isinstance(structured.__cause__, UnicodeDecodeError)

    # The failed access was still recorded and correlates via the same id.
    recorded = view.ledger.get(structured.access_id)
    assert recorded.status == STATUS_DECODE_FAILED
    assert recorded.ticket.access_id == structured.access_id
    assert recorded.error_text == str(structured.__cause__)


def test_recorded_locations_are_the_bytes_actually_read_from_the_original(
    controlled_session: ControlledSession,
) -> None:
    record = controlled_session.by_name[SEGMENTED_VALUE_NAME]
    hive_path = controlled_session.hive_path

    with hive_path.open("rb") as raw:
        for location in record.locations:
            signed_size, payload_head = _read_cell_size_and_payload(raw, location.file_offset, 8)
            assert signed_size < 0  # allocated cell stores a negative size
            assert -signed_size >= 4

            if location.signature is not None:
                raw.seek(location.file_offset + 4)
                assert raw.read(2) == location.signature.encode("ascii")

        # Each segment location points at the exact segment payload that the
        # BigData layer concatenated.
        segment_locations = [loc for loc in record.locations if loc.role == "segment_cell"]
        for index, location in enumerate(segment_locations):
            raw.seek(location.file_offset + 4)
            payload = raw.read(SEGMENT_SIZE)
            expected = controlled_session.spec.segmented_blob[index * SEGMENT_SIZE : (index + 1) * SEGMENT_SIZE]
            assert payload == expected

        # The segment-list cell contains the two segment cell indices.
        list_location = next(loc for loc in record.locations if loc.role == "segment_list_cell")
        raw.seek(list_location.file_offset + 4)
        entries = struct.unpack("<2i", raw.read(8))
        assert list(entries) == controlled_session.spec.segment_offsets

        # The BigData cell declares two segments and points at the list.
        big_location = next(loc for loc in record.locations if loc.role == "big_data_cell")
        raw.seek(big_location.file_offset + 4)
        signature, count, list_ref = struct.unpack("<2sHI", raw.read(8))
        assert signature == b"db"
        assert count == 2
        assert list_ref == list_location.cell_offset

    # The recording file double logged the cell-size reads at every cited
    # absolute offset and the full segment payload reads just after them.
    journal_events = controlled_session.recording.events
    size_read_offsets = {
        event.offset for event in record.file_events if event.operation == "read" and event.returned == 4
    }
    for location in record.locations:
        assert location.file_offset in size_read_offsets

    payload_reads = [event for event in journal_events if event.operation == "read" and event.returned == SEGMENT_SIZE]
    assert len(payload_reads) >= 2
    for location in [loc for loc in record.locations if loc.role == "segment_cell"]:
        assert any(event.offset == location.file_offset + 4 for event in payload_reads)


def test_provenance_with_plain_file_handle_and_independent_view(tmp_path: Path) -> None:
    """The view records true offsets even without a recording file wrapper."""
    hive_path = tmp_path / "plain.regf"
    spec = build_controlled_hive(hive_path)

    with hive_path.open("rb") as fh:
        hive = RegistryHive(fh)
        view = WorkOrderView(hive)
        key = hive.open(KEY_PATH)
        record = view.ledger.find(value_name=SEGMENTED_VALUE_NAME)
        assert record is None  # ledger is empty until read_key/read runs
        records = view.read_key(key)
        failed = next(record for record in records if record.value_name == SEGMENTED_VALUE_NAME)

    assert failed.status == STATUS_DECODE_FAILED
    assert all(location.observed for location in failed.locations)
    with hive_path.open("rb") as raw:
        value_cell = next(loc for loc in failed.locations if loc.role == "value_cell")
        raw.seek(value_cell.file_offset + 4)
        assert raw.read(2) == b"vk"

        segment = next(loc for loc in failed.locations if loc.role == "segment_cell" and loc.index == 1)
        raw.seek(segment.file_offset + 4)
        assert raw.read(SEGMENT_SIZE) == spec.segmented_blob[SEGMENT_SIZE : 2 * SEGMENT_SIZE]


def test_public_ticket_uses_only_the_approved_vocabulary(controlled_session: ControlledSession) -> None:
    secret_markers = [
        PLAIN_EXPECTED,
        PLAIN_EXPECTED.encode("utf-16-le").hex(),
        UNKNOWN_EXPECTED.hex(),
        "deadbeef",
        KEY_PATH,
        HIVE_FILENAME,
    ]

    for record in controlled_session.records:
        ticket = record.ticket
        assert ticket is not None
        public = ticket.to_public_dict()
        assert set(public) == {
            "schema",
            "access_id",
            "branch_codename",
            "value_type",
            "status",
            "failure_stage",
            "location_code",
        }
        assert public["schema"] == WORK_ORDER_SCHEMA
        assert public["status"] in APPROVED_STATUSES
        assert public["failure_stage"] is None or public["failure_stage"] in APPROVED_FAILURE_STAGES
        assert public["value_type"] is None or public["value_type"] in {
            descriptor.name for descriptor in TYPE_CATALOG.values()
        }

        rendered = ticket.render_text()
        assert rendered.startswith("REGISTRY-INVESTIGATION-WORK-ORDER\n")
        for marker in secret_markers:
            assert marker not in rendered, f"ticket text leaked {marker!r}"
            assert marker not in json.dumps(public), f"ticket JSON leaked {marker!r}"
        assert record.value_name not in rendered

    # The failing ticket names the stage but not the exception text.
    failed = controlled_session.by_name[SEGMENTED_VALUE_NAME]
    assert failed.error_text not in failed.ticket.render_text()


def test_access_id_correlates_public_ticket_to_internal_report(controlled_session: ControlledSession) -> None:
    records = controlled_session.records
    expected_ids = [f"ACC-{index:04d}" for index in range(1, len(records) + 1)]
    assert [record.access_id for record in records] == expected_ids
    assert len({record.access_id for record in records}) == len(records)

    for record in records:
        assert controlled_session.view.ledger.get(record.access_id) is record
        assert record.ticket.to_public_dict()["access_id"] == record.access_id

    assert (
        controlled_session.view.ledger.find(value_name=SEGMENTED_VALUE_NAME)
        is (controlled_session.by_name[SEGMENTED_VALUE_NAME])
    )
    located = controlled_session.view.ledger.find(location_code=controlled_session.by_name["PlainString"].location_code)
    assert located is controlled_session.by_name["PlainString"]

    report = controlled_session.view.ledger.internal_report()
    encoded = json.dumps(report, default=jsonable)
    decoded = json.loads(encoded)
    assert decoded["schema"] == WORK_ORDER_SCHEMA
    assert decoded["access_count"] == len(records)

    by_access_id = {entry["access_id"]: entry for entry in decoded["records"]}
    failed_json = by_access_id["ACC-0006"]
    assert failed_json["ticket"]["status"] == STATUS_DECODE_FAILED
    assert failed_json["ticket"]["failure_stage"] == STAGE_TYPE_DECODE
    assert failed_json["error"]["type"] == "UnicodeDecodeError"
    assert "illegal UTF-16 surrogate" in failed_json["error"]["text"]
    assert failed_json["raw_data_hex"] == controlled_session.spec.segmented_blob.hex()
    assert len(failed_json["locations"]) == 5


def test_convenience_read_value_resolves_parent_branch(tmp_path: Path) -> None:
    hive_path = tmp_path / "conv.regf"
    build_controlled_hive(hive_path)
    hive = RegistryHive(hive_path.open("rb"))
    key = hive.open(KEY_PATH)
    value = key.value(PLAIN_VALUE_NAME)

    # KeyNode.value() attaches the parent key used for the public branch code.
    assert value.parent_key is key
    record = WorkOrderView(hive).read_value(value)
    assert record.key_path == KEY_PATH
    assert record.status == STATUS_DECODED
    assert record.access_id == "ACC-0001"


def test_real_system_hive_workorder_smoke() -> None:
    with gzip.GzipFile(SYSTEM_HIVE, "rb") as fh:  # type: ignore[arg-type]
        hive = RegistryHive(fh)
        view = WorkOrderView(hive)
        key = hive.open(r"ControlSet001\Control\Lsa")
        records = view.read_key(key)

    assert len(records) > 5
    for record in records:
        assert record.access_id
        assert record.ticket is not None
        assert record.ticket.status in APPROVED_STATUSES
        assert record.ticket.branch_codename
        if record.status == STATUS_DECODE_FAILED:
            assert record.failure_stage in APPROVED_FAILURE_STAGES
            assert record.error_text
        json.dumps(record.to_internal_dict(), default=jsonable)

    report = view.ledger.internal_report()
    assert report["access_count"] == len(records)


def test_demo_script_writes_outbound_and_internal_artifacts(tmp_path: Path) -> None:
    out_dir = tmp_path / "demo-out"
    env = {
        **os.environ,
        "PYTHONPATH": str(REPO_ROOT),
        "PYTHONDONTWRITEBYTECODE": "1",
        "TZ": "UTC",
    }
    process = subprocess.run(
        [sys.executable, str(REPO_ROOT / "examples" / "workorder_demo.py"), "--out", str(out_dir)],
        cwd=REPO_ROOT,
        env=env,
        capture_output=True,
        text=True,
        timeout=180,
        check=False,
    )
    assert process.returncode == 0, f"demo failed:\nSTDOUT:\n{process.stdout}\nSTDERR:\n{process.stderr}"

    ticket_text = (out_dir / "workorder-ticket.txt").read_text(encoding="utf-8")
    public = json.loads((out_dir / "workorder-public-tickets.json").read_text(encoding="utf-8"))
    report = json.loads((out_dir / "workorder-internal-report.json").read_text(encoding="utf-8"))
    hive_path = out_dir / "controlled-workorder.regf"

    assert hive_path.exists()
    assert hive_path.stat().st_size == 4096 + 20480
    assert len(public) == 6

    failed_tickets = [ticket for ticket in public if ticket["status"] == STATUS_DECODE_FAILED]
    assert len(failed_tickets) == 1
    assert failed_tickets[0]["failure_stage"] == STAGE_TYPE_DECODE

    # The outbound text stays approved-vocabulary only.
    assert "SegmentedMulti" not in ticket_text
    assert "illegal UTF-16 surrogate" not in ticket_text
    assert "UnicodeDecodeError" not in ticket_text
    assert BRANCH_CODENAME in ticket_text

    # The internal report keeps the exception text and the real locations.
    failed_report = next(entry for entry in report["records"] if entry["status"] == STATUS_DECODE_FAILED)
    assert "illegal UTF-16 surrogate" in failed_report["error"]["text"]
    assert failed_report["failure_stage"] == STAGE_TYPE_DECODE
    assert [loc["role"] for loc in failed_report["locations"]].count("segment_cell") == 2
    assert all(loc["observed"] for loc in failed_report["locations"])

    # The outbound tickets and the internal report join on the same access ids:
    # every public ticket is exactly the projection of one internal record.
    public_by_id = {ticket["access_id"]: ticket for ticket in public}
    internal_by_id = {entry["access_id"]: entry for entry in report["records"]}
    assert set(public_by_id) == set(internal_by_id) == {f"ACC-{index:04d}" for index in range(1, 7)}
    for access_id, ticket in public_by_id.items():
        assert internal_by_id[access_id]["ticket"] == ticket
        assert f"access_id={access_id}" in ticket_text

    # The demo itself performs the same-access correlation reconciliation.
    assert "error_text_matches_internal_replay=True" in process.stdout
    assert "shared_result_identity=True" in process.stdout
