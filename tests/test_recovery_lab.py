"""Tests for the SS-261208-W23 recoverable segment import lab.

These exercise the in-process invariants behind the independent-process drill
orchestrator in ``recovery_lab.run_acceptance``.  The full two-window
chaos drill and the 64 MiB RSS measurement are run via
``python run_recovery_acceptance.py`` (and one small memory benchmark is
covered here as well).
"""

from __future__ import annotations

import json
import sqlite3
from pathlib import Path

import pytest

from recovery_lab import frame as frame_mod
from recovery_lab import naive as naive_mod
from recovery_lab.fault import repair_tail
from recovery_lab.importer import run_import
from recovery_lab.memory_bench import run_memory_bench
from recovery_lab.reconcile import parse_reporter_log, reconcile_paths
from recovery_lab.reporter import run_report

ROWS = 60
BODY = 96


def _write_source(path, seqs, *, rows=ROWS, body=BODY, torn_fraction=None):
    with open(path, "wb") as handle:
        for seq in seqs:
            frame_bytes = frame_mod.build_frame(
                seq, frame_mod.make_records(seq, rows, body)
            )
            if torn_fraction is not None and seq == seqs[-1]:
                payload_len = len(frame_bytes) - frame_mod.HEADER_SIZE
                keep = frame_mod.HEADER_SIZE + int(payload_len * torn_fraction)
                handle.write(frame_bytes[:keep])
            else:
                handle.write(frame_bytes)
    return path


def _db_counts(db_path):
    conn = sqlite3.connect(str(db_path))
    try:
        events = conn.execute("SELECT COUNT(*), COUNT(DISTINCT id) FROM events").fetchone()
        ledger = conn.execute("SELECT COUNT(*), COALESCE(MAX(seq), 0) FROM segment_ledger").fetchone()
    finally:
        conn.close()
    return events, ledger


def test_frame_roundtrip_and_exact_ranges(tmp_path):
    source = tmp_path / "segments.log"
    _write_source(source, [1, 2, 3])
    inspection = frame_mod.inspect_source(source)
    assert inspection.size > 0
    assert inspection.tail is None
    assert [frame.seq for frame in inspection.frames] == [1, 2, 3]
    assert inspection.frames[0].start == 0
    assert inspection.frames[1].start == inspection.frames[0].end
    parsed = frame_mod.parse_source(source)
    assert parsed.expected_rows() == 3 * ROWS
    ids = [record["id"] for frame in parsed.frames for record in frame.records]
    assert ids == list(range(1, 3 * ROWS + 1))


def test_partial_tail_is_detected_and_not_imported(tmp_path):
    source = tmp_path / "torn.log"
    db = tmp_path / "app.db"
    progress = tmp_path / "progress.json"
    _write_source(source, [1, 2, 3], torn_fraction=0.35)

    inspection = frame_mod.inspect_source(source)
    assert inspection.valid_frame_count == 2
    assert inspection.tail is not None
    assert inspection.tail.kind == "payload"
    assert inspection.tail.seq == 3

    stats = run_import(source, db, progress, mode="once")
    assert stats.segments_committed == 2
    assert stats.last_seq == 2
    (events_total, events_distinct), (ledger_count, ledger_tip) = _db_counts(db)
    assert (events_total, events_distinct) == (2 * ROWS, 2 * ROWS)
    assert (ledger_count, ledger_tip) == (2, 2)
    # The progress report must not claim the torn segment.
    snapshot = json.loads(progress.read_text(encoding="utf-8"))
    assert snapshot["committed_seq"] == 2


def test_recovery_resumes_after_tail_repair_and_rewrite(tmp_path):
    source = tmp_path / "repair.log"
    db = tmp_path / "app.db"
    progress = tmp_path / "progress.json"
    _write_source(source, [1, 2, 3], torn_fraction=0.35)

    run_import(source, db, progress, mode="once")
    repair = repair_tail(source)
    assert repair["last_valid_seq"] == 2

    with open(source, "ab") as handle:
        handle.write(frame_mod.build_frame(3, frame_mod.make_records(3, ROWS, BODY)))

    stats = run_import(source, db, progress, mode="once")
    assert stats.resume_seq == 2
    assert stats.segments_committed == 1
    assert stats.last_seq == 3

    report = reconcile_paths(
        source_path=str(source), db_path=str(db), progress_path=str(progress)
    )
    assert report["ok"], [c for c in report["checks"] if not c["ok"]]
    assert report["summary"] == {
        "input_frames": 3,
        "input_rows": 3 * ROWS,
        "ledger_segments": 3,
        "db_rows": 3 * ROWS,
        "db_distinct_ids": 3 * ROWS,
        "reporter_polls": 0,
    }


def test_resume_after_graceful_stop_is_idempotent(tmp_path):
    source = tmp_path / "append.log"
    db = tmp_path / "app.db"
    progress = tmp_path / "progress.json"
    _write_source(source, [1, 2, 3, 4, 5])

    first = run_import(source, db, progress, mode="once", stop_after_seq=2)
    assert first.last_seq == 2
    second = run_import(source, db, progress, mode="once")
    assert second.resume_seq == 2
    assert second.segments_committed == 3

    report = reconcile_paths(
        source_path=str(source), db_path=str(db), progress_path=str(progress)
    )
    assert report["ok"], [c for c in report["checks"] if not c["ok"]]
    (events_total, events_distinct), (ledger_count, _) = _db_counts(db)
    assert events_total == events_distinct == 5 * ROWS
    assert ledger_count == 5


def test_failed_segment_rolls_back_rows_and_ledger(tmp_path):
    source = tmp_path / "bad.log"
    db = tmp_path / "bad.db"
    bad_payload = b'{"id": 1, "seg_seq": 1}\nthis-is-not-json\n'
    with open(source, "wb") as handle:
        handle.write(frame_mod.build_frame_from_payload(1, bad_payload, 2))

    with pytest.raises(Exception):  # JSON decode / insert failure must abort segment
        run_import(source, db, tmp_path / "progress.json", mode="once")

    conn = sqlite3.connect(str(db))
    try:
        assert conn.execute("SELECT COUNT(*) FROM events").fetchone()[0] == 0
        assert conn.execute("SELECT COUNT(*) FROM segment_ledger").fetchone()[0] == 0
    finally:
        conn.close()


def test_concurrent_reporter_sees_only_consistent_snapshots(tmp_path):
    source = tmp_path / "rep.log"
    db = tmp_path / "rep.db"
    log = tmp_path / "reporter.jsonl"
    _write_source(source, [1, 2, 3])
    run_import(source, db, tmp_path / "progress.json", mode="once")

    rc = run_report(str(db), str(log), interval_ms=10, duration_s=0.4)
    assert rc == 0
    reader = parse_reporter_log(str(log))
    assert reader["available"]
    assert not reader["violations"]
    assert reader["final"]["ok"] is True
    assert reader["poll_count"] >= 3
    assert reader["max_total_rows"] == 3 * ROWS
    assert reader["totals_monotonic"]


def test_wal_main_file_copy_control_reproduces_loss(tmp_path):
    result = naive_mod.wal_copy_demo(tmp_path / "wal")
    assert result["symptom_reproduced"] is True
    assert result["main_only_copy_rows"] == 1
    assert result["main_plus_wal_copy_rows"] == 2
    assert result["after_checkpoint_main_copy_rows"] == 2
    assert result["same_path_reopen_rows"] == 2


def test_small_memory_benchmark_stays_under_budget(tmp_path):
    report = run_memory_bench(tmp_path / "mem", target_mib=2.0)
    assert report["correctness_pass"] is True
    assert report["memory_pass"] is True
    assert report["limit_mib"] == 18.0
    assert report["extra_rss_mib"] <= 18.0


def test_full_acceptance_drill_with_independent_processes():
    """Runs W1/W2 process drills, negative controls and the 64 MiB bench.

    This is the same end-to-end entry point as
    ``python run_recovery_acceptance.py``; it writes
    ``recovery_lab/acceptance_report.json``.
    """
    from recovery_lab.run_acceptance import main as acceptance_main

    assert acceptance_main([]) == 0
    report = json.loads(
        (Path(__file__).resolve().parent.parent
         / "recovery_lab" / "acceptance_report.json").read_text(encoding="utf-8")
    )
    assert report["overall_pass"] is True
    assert all(report["criteria"].values())
