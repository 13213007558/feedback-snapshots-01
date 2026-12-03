from __future__ import annotations

import hashlib
import json
import runpy
from pathlib import Path

import pytest

from dissect.util import cpio, cpio_inventory as inventory

REPO_ROOT = Path(inventory.__file__).resolve().parents[2]
SCENARIO_SCRIPT = REPO_ROOT / "cpio-inventory-demo" / "run_scenario.py"

# Exact boundaries produced by the deterministic fixture cast
# (empty -> odd-name-01 with a 21-byte body -> case-evidence.txt with a
# 12344-byte, four-byte-aligned body -> TRAILER!!! -> 512-byte sector tail).
EXPECTED_LAYOUT = {
    "empty": {
        "header": [0, 110],
        "name_field": [110, 116],
        "name_nul_offset": 115,
        "name_padding": [116, 116],
        "data": [116, 116],
        "data_padding": [116, 116],
        "next_header": 116,
        "body_size": 0,
        "name_length": 5,
        "namesize": 6,
    },
    "odd-name-01": {
        "header": [116, 226],
        "name_field": [226, 238],
        "name_nul_offset": 237,
        "name_padding": [238, 240],
        "data": [240, 261],
        "data_padding": [261, 264],
        "next_header": 264,
        "body_size": 21,
        "name_length": 11,
        "namesize": 12,
    },
    "case-evidence.txt": {
        "header": [264, 374],
        "name_field": [374, 392],
        "name_nul_offset": 391,
        "name_padding": [392, 392],
        "data": [392, 12736],
        "data_padding": [12736, 12736],
        "next_header": 12736,
        "body_size": 12344,
        "name_length": 17,
        "namesize": 18,
    },
    "TRAILER!!!": {
        "header": [12736, 12846],
        "name_field": [12846, 12857],
        "name_nul_offset": 12856,
        "name_padding": [12857, 12860],
        "data": [12860, 12860],
        "data_padding": [12860, 12860],
        "next_header": 12860,
        "body_size": 0,
        "name_length": 10,
        "namesize": 11,
    },
}


@pytest.fixture
def bundle(tmp_path: Path) -> inventory.FixtureBundle:
    return inventory.build_fixture(tmp_path / "case", inventory.fixture_members())


def _layout_by_name(manifest: dict) -> dict[str, dict]:
    return {member["name"]: member for member in manifest["stream_layout"]["members"]}


def test_fixture_has_empty_member_odd_name_and_normal_body(bundle: inventory.FixtureBundle) -> None:
    assert bundle.raw_path.name == "inventory.cpio"
    assert bundle.gz_path.name == "inventory.cpio.gz"
    assert bundle.raw_path.stat().st_size == 13312
    assert hashlib.sha256(bundle.raw_path.read_bytes()).hexdigest() == bundle.raw_sha256

    with bundle.raw_path.open("rb") as fh:
        layouts = inventory.parse_newc_layout(fh)

    members = [layout for layout in layouts if not layout.is_trailer]
    assert [layout.name for layout in members] == ["empty", "odd-name-01", "case-evidence.txt"]

    empty = next(layout for layout in members if layout.name == "empty")
    assert empty.size == 0
    assert empty.data.length == 0
    assert empty.data_padding.length == 0

    odd = next(layout for layout in members if layout.name == "odd-name-01")
    assert len(odd.name_bytes) % 2 == 1
    assert len(odd.name_bytes) == 11
    assert odd.namesize == len(odd.name_bytes) + 1
    assert odd.name_padding.length == 2
    assert odd.data_padding.length == 3

    normal = next(layout for layout in members if layout.name == "case-evidence.txt")
    assert normal.size == 12344
    assert normal.data.length == 12344
    assert normal.size % inventory.NEWC_ALIGNMENT == 0
    assert normal.data_padding.length == 0

    trailer = layouts[-1]
    assert trailer.is_trailer and trailer.name == "TRAILER!!!"

    # The compressed copy is the same CPIO bytes wrapped in gzip.
    import gzip

    assert gzip.decompress(bundle.gz_path.read_bytes()) == bundle.archive_bytes


def test_segment_intervals_match_exact_stream_boundaries(bundle: inventory.FixtureBundle) -> None:
    report = inventory.run_investigation(
        raw_path=bundle.raw_path,
        gz_path=bundle.gz_path,
        members=bundle.members,
    )
    assert report.ok, report.failures
    layouts = _layout_by_name(report.manifest)

    for name, expected in EXPECTED_LAYOUT.items():
        actual = layouts[name]
        assert actual["header"]["start"] == expected["header"][0]
        assert actual["header"]["end"] == expected["header"][1]
        assert actual["name_field"]["start"] == expected["name_field"][0]
        assert actual["name_field"]["end"] == expected["name_field"][1]
        assert actual["name_nul_offset"] == expected["name_nul_offset"]
        assert actual["name_padding"]["start"] == expected["name_padding"][0]
        assert actual["name_padding"]["end"] == expected["name_padding"][1]
        assert actual["data"]["start"] == expected["data"][0]
        assert actual["data"]["end"] == expected["data"][1]
        assert actual["data_padding"]["start"] == expected["data_padding"][0]
        assert actual["data_padding"]["end"] == expected["data_padding"][1]
        assert actual["next_header"] == expected["next_header"]
        assert actual["body_size"] == expected["body_size"]
        assert actual["name_length"] == expected["name_length"]
        assert actual["namesize"] == expected["namesize"]

    # Segments tile the stream without gaps or overlaps; tail is zero padding.
    ordered = report.manifest["stream_layout"]["members"]
    for previous, current in zip(ordered, ordered[1:]):
        assert previous["next_header"] == current["header"]["start"]
    tail = report.manifest["stream_layout"]["archive_tail"]
    assert tail["range"] == {"start": 12860, "end": 13312, "length": 452}
    assert tail["all_zero"] is True


def test_two_entry_points_list_identical_catalogs(bundle: inventory.FixtureBundle) -> None:
    via_open_raw = inventory.catalog_via_open(bundle.raw_path)
    via_open_gz = inventory.catalog_via_open(bundle.gz_path)

    counter = inventory.CountingStream(bundle.raw_path.open("rb", buffering=0), label="test-entry-2")
    archive = cpio.CpioFile(fileobj=counter)
    try:
        via_fileobj_raw = inventory.catalog_entries(archive)
    finally:
        archive.close()
        counter.close()

    expected_names = ["empty", "odd-name-01", "case-evidence.txt"]
    assert [entry["name"] for entry in via_open_raw] == expected_names
    assert [entry["name"] for entry in via_fileobj_raw] == expected_names
    assert [entry["name"] for entry in via_open_gz] == expected_names

    for open_entry, counted_entry in zip(via_open_raw, via_fileobj_raw, strict=True):
        assert open_entry["name"] == counted_entry["name"]
        assert open_entry["size"] == counted_entry["size"]
        assert open_entry["mode"] == counted_entry["mode"]
        assert open_entry["header_offset"] == counted_entry["header_offset"]
        assert open_entry["data_offset"] == counted_entry["data_offset"]

    for raw_entry, gz_entry in zip(via_open_raw, via_open_gz, strict=True):
        assert (raw_entry["name"], raw_entry["size"], raw_entry["mode"]) == (
            gz_entry["name"],
            gz_entry["size"],
            gz_entry["mode"],
        )

    assert counter.total_read_bytes > 0
    assert any(event.op == "read" for event in counter.events)


def test_open_one_item_records_reviewer_reads_and_reread_bytes(bundle: inventory.FixtureBundle) -> None:
    evidence_dir = bundle.directory.parent / "evidence"
    report = inventory.run_investigation(
        raw_path=bundle.raw_path,
        gz_path=bundle.gz_path,
        members=bundle.members,
        artifact_dir=evidence_dir,
    )
    assert report.ok, report.failures
    manifest = report.manifest

    selection = manifest["reviewer_selection"]
    payload = bundle.members[2].payload
    assert selection["member"] == "case-evidence.txt"
    assert selection["body_start"] == 392
    assert selection["delivered_bytes"] == len(payload) == 12344
    assert selection["sha256"] == hashlib.sha256(payload).hexdigest()
    assert selection["matches_fixture"] is True
    assert selection["delivered_sha256_matches_payload"] is True
    assert report.review_body == payload

    # Delivered chunks form one contiguous read of the body in both coordinate systems.
    deliveries = selection["deliveries"]
    assert sum(chunk["delivered"] for chunk in deliveries) == len(payload)
    assert deliveries[0]["body_range"] == [0, deliveries[0]["delivered"]]
    assert deliveries[0]["archive_range"][0] == 392
    cursor = 0
    for chunk in deliveries:
        assert chunk["body_range"] == [cursor, cursor + chunk["delivered"]]
        assert chunk["archive_range"] == [392 + cursor, 392 + cursor + chunk["delivered"]]
        assert chunk["sha256"] == hashlib.sha256(
            payload[cursor : cursor + chunk["delivered"]]
        ).hexdigest()
        cursor += chunk["delivered"]
    assert cursor == 12344
    assert deliveries[-1]["archive_range"][1] == 12736

    # Independent re-read straight from the original at the computed body interval.
    with bundle.raw_path.open("rb") as fh:
        fh.seek(392)
        reread = fh.read(12344)
    assert reread == payload

    # The persisted artifact is exactly the bytes the reviewer received.
    artifact_body = (evidence_dir / "reviewer-selected-body.bin").read_bytes()
    assert artifact_body == payload
    persisted_manifest = json.loads((evidence_dir / "cpio-inventory-manifest.json").read_text(encoding="utf-8"))
    assert persisted_manifest["schema_version"] == inventory.SCHEMA_VERSION
    assert persisted_manifest["verdict"] == "pass"


def test_catalog_preread_of_body_is_counted_but_not_delivered(bundle: inventory.FixtureBundle) -> None:
    report = inventory.run_investigation(
        raw_path=bundle.raw_path,
        gz_path=bundle.gz_path,
        members=bundle.members,
    )
    assert report.ok, report.failures
    preread = report.manifest["preread"]["original"]

    events = preread["body_touching_events"]
    assert len(events) == 1
    event = events[0]
    assert event["member"] == "case-evidence.txt"
    assert event["overlap_range"] == {"start": 12735, "end": 12736, "length": 1}
    assert event["read_range"]["start"] == 12735
    assert event["preview_hex"] == f"{bundle.members[2].payload[-1]:02x}" == "84"
    assert event["handed_to_reviewer"] is False

    assert preread["counter_body_bytes_during_catalog"] == 1
    assert preread["body_bytes_handed_to_reviewer_during_catalog"] == 0
    # The review-phase counting stream observed and the reviewer received the whole body.
    assert preread["review_phase_counter_body_bytes"] == 12344
    assert preread["reviewer_delivered_body_bytes"] == 12344

    ledger = report.manifest["io_ledger"]["original_catalog_and_review"]["phases"]
    catalog_reads = [event for event in ledger["catalog"]["events"] if event["op"] == "read"]
    assert any(event["position_before"] == 12735 and event["returned"] == 1 for event in catalog_reads)
    review_read_bytes = sum(
        event["returned"] or 0 for event in ledger["review"]["events"] if event["op"] == "read"
    )
    assert review_read_bytes == 12344

    # The compressed pass shows the same logical pre-read event in decompressed coordinates.
    gz_events = report.manifest["preread"]["compressed"]["body_touching_events"]
    assert len(gz_events) == 1
    assert gz_events[0]["overlap_range"] == {"start": 12735, "end": 12736, "length": 1}
    assert gz_events[0]["handed_to_reviewer"] is False


def test_compressed_copy_mapping_only_claims_confirmed_offsets(bundle: inventory.FixtureBundle) -> None:
    report = inventory.run_investigation(
        raw_path=bundle.raw_path,
        gz_path=bundle.gz_path,
        members=bundle.members,
    )
    assert report.ok, report.failures
    manifest = report.manifest
    mapping = manifest["offset_mapping"]["compressed"]

    assert mapping["decompression"]["identity_confirmed"] is True
    assert mapping["decompression"]["sha256_decompressed"] == bundle.raw_sha256
    assert mapping["logical_offsets_as_original_positions"] == "confirmed_equal"
    assert mapping["physical_segment_reverse_mapping"] == "not_available"

    data_mappings = [
        segment
        for segment in mapping["segments"]
        if segment["member"] == "case-evidence.txt" and segment["segment"] == "data"
    ]
    assert len(data_mappings) == 1
    data_mapping = data_mappings[0]
    assert data_mapping["logical_range"] == {"start": 392, "end": 12736, "length": 12344}
    assert data_mapping["original_range"] == {"start": 392, "end": 12736, "length": 12344}
    assert data_mapping["logical_status"] == "confirmed_equal_after_decompression_identity"
    assert data_mapping["compressed_physical_range"] is None
    assert data_mapping["physical_to_original_status"] == "unverifiable_segment_reverse_mapping"

    probe = mapping["physical_probe"]
    assert probe["offset"] == 392
    assert probe["matches_original_segment"] is False
    assert probe["compressed_bytes_hex"] != probe["original_bytes_hex"]
    assert probe["original_bytes_hex"] == bundle.members[2].payload[:16].hex()

    # The compressed copy yields the same reviewed body through its own counted pass.
    gz_catalog = manifest["catalog_listings"]["compressed"]["cpio.CpioFile+CountingStream"]["catalog"]
    assert gz_catalog[-1]["data_offset"] == 392
    gz_selection = manifest["compressed_reviewer_selection"]
    assert gz_selection["member"] == "case-evidence.txt"
    assert gz_selection["delivered_bytes"] == 12344
    assert gz_selection["sha256"] == hashlib.sha256(bundle.members[2].payload).hexdigest()
    assert gz_selection["matches_fixture"] is True
    assert gz_selection["delivered_sha256_matches_payload"] is True

    compressed_ledger = manifest["io_ledger"]["compressed"]
    assert compressed_ledger["logical_decompressed_stream"]["total_read_bytes"] > 0
    assert compressed_ledger["physical_gz_file"]["total_read_bytes"] >= bundle.gz_path.stat().st_size


def test_segment_reread_checks_all_pass_with_counting_stream(bundle: inventory.FixtureBundle) -> None:
    counter = inventory.CountingStream(bundle.raw_path.open("rb", buffering=0), label="reread-test")
    counter.set_phase("reread")
    layouts = inventory.parse_newc_layout(counter)
    checks = inventory.verify_layout_segments(
        inventory.CountingStream(bundle.raw_path.open("rb", buffering=0)),
        layouts,
        {member.name: member.payload for member in bundle.members},
    )
    assert checks
    assert all(check["ok"] for check in checks)
    assert counter.total_read_bytes > 0
    assert inventory.describe_archive(bundle.raw_path)["schema_version"] == inventory.SCHEMA_VERSION


def test_scenario_script_runs_and_writes_evidence() -> None:
    if not SCENARIO_SCRIPT.exists():
        pytest.skip(f"scenario script not present: {SCENARIO_SCRIPT}")

    # Execute the documented entry point like ``python run_scenario.py``;
    # the script ends with ``raise SystemExit(main())`` and derives its paths
    # from ``__file__``, so the working directory is irrelevant.
    with pytest.raises(SystemExit) as exc_info:
        runpy.run_path(str(SCENARIO_SCRIPT), run_name="__main__")
    assert exc_info.value.code == 0

    evidence_dir = SCENARIO_SCRIPT.parent / "evidence"
    manifest_path = evidence_dir / "cpio-inventory-manifest.json"
    body_path = evidence_dir / "reviewer-selected-body.bin"
    transcript_path = evidence_dir / "run-transcript.txt"
    assert manifest_path.exists()
    assert body_path.exists()
    assert transcript_path.exists()

    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    assert manifest["verdict"] == "pass"
    assert manifest["verification"]["checks_failed"] == 0
    assert manifest["catalog_consistency"]["all_match"] is True
    assert body_path.read_bytes() == inventory.fixture_members()[2].payload
    assert "预读" in transcript_path.read_text(encoding="utf-8")
