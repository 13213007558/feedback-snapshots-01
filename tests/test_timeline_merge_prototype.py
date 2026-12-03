"""Tests for the pre-merge NSDate/FILETIME reproducible prototype.

These tests pin the arranged evidence scenarios (same-microsecond FILETIME
ordering, overlapping cross-source intervals, UID-referenced NSDate, and the
precision-missing fallback) and the build -> reopen recomputation contract.
"""

from __future__ import annotations

import importlib.util
import io
import json
from fractions import Fraction
from pathlib import Path

import pytest

from dissect.util import ts
from timeline_merge.checklist import build_checklist, verify_checklist
from timeline_merge.cli import main as cli_main
from timeline_merge.engine import convert_record, run_review
from timeline_merge.evidence import load_evidence

REPO_ROOT = Path(__file__).resolve().parent.parent
EVIDENCE_PATH = REPO_ROOT / "evidence" / "evidence.json"
PLIST_PATH = REPO_ROOT / "evidence" / "nsdate_reference.plist"
T0_UNIX_NS = 1_795_176_000_000_000_000  # 2026-11-20T12:00:00Z


@pytest.fixture(scope="module")
def evidence() -> dict:
    return load_evidence(EVIDENCE_PATH)


@pytest.fixture(scope="module")
def report() -> dict:
    return run_review(EVIDENCE_PATH)


def _check(report: dict, check_id: str) -> dict:
    return next(check for check in report["checks"] if check["id"] == check_id)


def test_fixture_inputs_present() -> None:
    assert EVIDENCE_PATH.is_file()
    assert PLIST_PATH.is_file()
    assert PLIST_PATH.read_bytes().startswith(b"bplist")


def test_all_records_convert_through_dissect_entries_and_crosscheck(evidence: dict) -> None:
    for record in evidence["records"]:
        conversion = convert_record(record)
        if record["format"] == "FILETIME":
            assert conversion["ui_datetime"] == ts.wintimestamp(int(record["raw"]))
        elif record["format"] == "NSDATE":
            assert conversion["ui_datetime"] == ts.cocoatimestamp(float(record["raw"]))
        else:  # pragma: no cover
            pytest.fail(f"unexpected format {record['format']}")
        assert conversion["library_crosscheck"] is True
        assert conversion["ui_datetime"].tzinfo is not None


def test_c1_same_microsecond_filetime_pair_is_ordered_from_raw(report: dict) -> None:
    check = _check(report, "C1")
    assert check["verified"] is True
    detail = check["detail"]
    assert detail["verdict"] == "raw_order_proven"
    assert detail["order"] == "FT-A1_before_FT-A2"
    assert detail["ui_datetime_equal"] is True
    assert detail["ui_datetime_a"] == "2026-11-20T12:00:42.500000Z"
    assert detail["ui_datetime_b"] == "2026-11-20T12:00:42.500000Z"
    assert detail["raw_a"] == 134396496425000002
    assert detail["raw_b"] == 134396496425000008
    assert detail["delta_ns"] == "600"
    assert int(detail["delta_native_units"]) == 6


def test_c2_overlapping_precision_yields_only_intersection(report: dict) -> None:
    check = _check(report, "C2")
    assert check["verified"] is True
    detail = check["detail"]
    assert detail["verdict"] == "overlap_intersection_only"
    intersection = detail["intersection"]

    # FT-C band is [T0+97ms, T0+101ms]; NS-D floor cell starts at the exact
    # stored double (T0+100.000023841...ms). Intersection lo is NS-D's
    # exact center and hi is FT-C's upper bound.
    assert Fraction(intersection["hi_ns"]) == Fraction(T0_UNIX_NS + 101_000_000)
    expected_lo = Fraction(T0_UNIX_NS) + Fraction(1638400390625, 16384)
    assert Fraction(intersection["lo_ns"]) == expected_lo
    width_ns = Fraction(intersection["width_ns"])
    assert 999_000 < width_ns < 1_000_000
    assert intersection["lo_iso"] == "2026-11-20T12:00:00.100000Z"
    assert intersection["hi_iso"] == "2026-11-20T12:00:00.101000Z"

    # Nominal point order exists but must not be promoted to a cross-source verdict.
    assert detail["nominal_order"] == "FT-C_nominal_before_NS-D"


def test_c3_disjoint_intervals_allow_cross_source_order(report: dict) -> None:
    check = _check(report, "C3")
    assert check["verified"] is True
    detail = check["detail"]
    assert detail["verdict"] == "ordered_a_before_b_disjoint"
    gap_ns = Fraction(detail["gap_ns"])
    assert 60_097_000_000 < gap_ns < 60_099_000_000  # ~60.098 s


def test_c4_nsdate_resolved_through_uid_object_reference(report: dict) -> None:
    check = _check(report, "C4")
    assert check["verified"] is True
    detail = check["detail"]
    assert detail["verified"] is True
    assert detail["expected_classname"] == "NSDate"
    assert detail["expected_record_id"] == "MAC-NSDATE-01"
    assert detail["plist_ns_time"] == 816868800.1
    assert detail["raw_value_matches_evidence"] is True
    assert detail["datetime_matches_recompute"] is True
    assert detail["library_datetime_iso"] == "2026-11-20T12:00:00.100000Z"
    assert [hop["location"] for hop in detail["reference_chain"]] == [
        "$top.root",
        "$objects[1].EventDate",
        "$objects[3].$class",
        "$objects[3].NS.time",
    ]


def test_c5_missing_precision_keeps_same_source_order_but_blocks_cross(report: dict) -> None:
    check = _check(report, "C5")
    assert check["verified"] is True
    detail = check["detail"]
    assert detail["same_source"]["verdict"] == "raw_order_proven"
    assert detail["same_source"]["order"] == "FT-Z1_before_FT-Z2"
    assert detail["same_source"]["delta_ns"] == "800"
    assert detail["same_source"]["ui_datetime_equal"] is True
    assert detail["cross_source"]["verdict"] == "undecidable_precision_missing"
    assert detail["cross_source"]["interval_a"] is None
    assert detail["cross_source"]["interval_b"] is not None


def test_record_proof_persists_epoch_raw_and_conversion_precision(report: dict) -> None:
    by_id = {record["id"]: record for record in report["records"]}
    ns_date = by_id["NS-D"]
    assert ns_date["epoch_key"] == "COCOA"
    assert ns_date["epoch_iso"] == "2001-01-01T00:00:00Z"
    assert ns_date["raw"] == 816868800.1
    assert ns_date["entry"] == "dissect.util.ts.cocoatimestamp"
    assert ns_date["conversion_precision"]["encoding_native_resolution_ns"] == "1953125/16384"
    assert ns_date["precision_interval"]["rule"] == "floor_cell"

    filetime = by_id["FT-A1"]
    assert filetime["epoch_iso"] == "1601-01-01T00:00:00Z"
    assert filetime["raw_unit"].startswith("100ns ticks")
    assert filetime["conversion_precision"]["datetime_discarded_residual_ns"] == "200"
    assert filetime["source_precision"] is None


def test_build_then_reopen_verifies_identical_proof(tmp_path: Path) -> None:
    json_path, md_path, report = build_checklist(EVIDENCE_PATH, tmp_path / "review")
    assert json_path.is_file() and md_path.is_file()
    stored = json.loads(json_path.read_text(encoding="utf-8"))
    assert stored["all_verified"] is True

    ok, diffs, fresh = verify_checklist(json_path, EVIDENCE_PATH)
    assert ok is True, diffs
    assert fresh["all_verified"] is True

    assert cli_main(["reopen", "--check", "--checklist", str(json_path), "--evidence", str(EVIDENCE_PATH)]) == 0
    assert cli_main(["build", "--evidence", str(EVIDENCE_PATH), "--out", str(tmp_path / "cli-review")]) == 0


def test_reopen_detects_tampered_checklist(tmp_path: Path) -> None:
    json_path, _md_path, _report = build_checklist(EVIDENCE_PATH, tmp_path / "review")
    tampered = json.loads(json_path.read_text(encoding="utf-8"))
    tampered["checks"][0]["detail"]["delta_ns"] = "999"
    tampered_path = tmp_path / "tampered.json"
    tampered_path.write_text(json.dumps(tampered), encoding="utf-8")

    ok, diffs, _fresh = verify_checklist(tampered_path, EVIDENCE_PATH)
    assert ok is False
    assert any("delta_ns" in diff for diff in diffs)
    assert cli_main(["reopen", "--check", "--checklist", str(tampered_path), "--evidence", str(EVIDENCE_PATH)]) == 1


def test_fixture_generator_builds_resolvable_nsdate_plist() -> None:
    generator_path = REPO_ROOT / "scripts" / "make_nsdate_fixture.py"
    spec = importlib.util.spec_from_file_location("make_nsdate_fixture", generator_path)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)

    import plistlib

    from dissect.util.plist import NSKeyedArchiver

    plist = module.build_plist(816868800.1, "MAC-NSDATE-01")
    binary = plistlib.dumps(plist, fmt=plistlib.FMT_BINARY)
    archiver = NSKeyedArchiver(io.BytesIO(binary))
    resolved = archiver["root"].EventDate
    assert resolved == ts.cocoatimestamp(816868800.1)
    assert archiver["root"].recordId == "MAC-NSDATE-01"


def test_cli_ui_runs_and_uses_datetime_entries() -> None:
    assert cli_main(["ui", "--evidence", str(EVIDENCE_PATH)]) == 0
