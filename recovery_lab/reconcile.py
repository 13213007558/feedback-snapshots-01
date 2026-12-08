"""Reconcile input source, durable progress report and SQLite database content.

The reconciliation is the acceptance oracle for the drills:

* input  - every frame in the final source must be complete, CRC-valid and its
           JSON record count/ids must match the frame header;
* ledger - every committed ``segment_ledger`` row must point at the exact
           source range and checksum of the corresponding input frame;
* data   - ``events`` rows per segment must equal the input records, including
           globally unique primary-key ids (no missing, no duplicate segment);
* report - ``progress.json`` must be rebuilt to the ledger tip after recovery;
* reader - the reporter process log must show only consistent snapshots and
           monotonic growth across the concurrent run.
"""

from __future__ import annotations

import argparse
import json
import sqlite3
from pathlib import Path
from typing import Any

from . import frame as frame_mod
from . import store


def parse_reporter_log(log_path: str | None) -> dict[str, Any]:
    if not log_path:
        return {"available": False, "polls": [], "final": None, "violations": []}
    path = Path(log_path)
    if not path.exists():
        return {"available": False, "polls": [], "final": None, "violations": [f"missing {log_path}"]}
    polls: list[dict[str, Any]] = []
    final: dict[str, Any] | None = None
    with open(path, "r", encoding="utf-8") as handle:
        for line in handle:
            line = line.strip()
            if not line:
                continue
            entry = json.loads(line)
            if entry.get("event") == "reporter_final":
                final = entry
            elif entry.get("event") == "reporter_start":
                continue
            else:
                polls.append(entry)
    violations = [
        {"poll_index": index, "violations": poll.get("violations", [])}
        for index, poll in enumerate(polls)
        if not poll.get("ok", False)
    ]
    return {
        "available": True,
        "poll_count": len(polls),
        "final": final,
        "violations": violations,
        "max_total_rows": max((poll.get("total_rows", 0) for poll in polls), default=0),
        "totals_monotonic": all(
            polls[i].get("total_rows", 0) <= polls[i + 1].get("total_rows", 0)
            for i in range(len(polls) - 1)
        ),
        "saw_seqs": sorted({int(seq) for poll in polls for seq in poll.get("segments", {})}),
    }


def load_db_state(db_path: str) -> dict[str, Any]:
    conn = sqlite3.connect(db_path, timeout=10.0)
    conn.row_factory = sqlite3.Row
    try:
        journal_mode = conn.execute("PRAGMA journal_mode").fetchone()[0]
        ledger = [dict(row) for row in conn.execute(
            """
            SELECT seg_id, seq, source_start, source_end, payload_len,
                   row_count, crc32, payload_sha256, committed_at, commit_order
            FROM segment_ledger ORDER BY seq
            """
        ).fetchall()]
        event_counts = {
            int(row["seg_seq"]): int(row["count"])
            for row in conn.execute(
                "SELECT seg_seq, COUNT(*) AS count FROM events GROUP BY seg_seq"
            ).fetchall()
        }
        id_rows = conn.execute("SELECT seg_seq, id FROM events").fetchall()
        ids_by_seq: dict[int, list[int]] = {}
        all_ids: list[int] = []
        for row in id_rows:
            seq = int(row["seg_seq"])
            ids_by_seq.setdefault(seq, []).append(int(row["id"]))
            all_ids.append(int(row["id"]))
        total = int(conn.execute("SELECT COUNT(*) FROM events").fetchone()[0])
        distinct = int(conn.execute("SELECT COUNT(DISTINCT id) FROM events").fetchone()[0])
    except sqlite3.Error as exc:
        return {"error": f"{type(exc).__name__}: {exc}", "journal_mode": None}
    finally:
        conn.close()
    return {
        "journal_mode": journal_mode,
        "ledger": ledger,
        "event_counts": event_counts,
        "ids_by_seq": ids_by_seq,
        "total_rows": total,
        "distinct_ids": distinct,
        "all_ids": all_ids,
    }


def _check(name: str, ok: bool, detail: Any) -> dict[str, Any]:
    return {"name": name, "ok": bool(ok), "detail": detail}


def reconcile_paths(
    *,
    source_path: str,
    db_path: str,
    progress_path: str | None = None,
    reporter_log: str | None = None,
    min_reporter_polls: int = 3,
) -> dict[str, Any]:
    checks: list[dict[str, Any]] = []

    parsed_source = frame_mod.parse_source(source_path)
    source_seqs = [parsed.frame.seq for parsed in parsed_source.frames]
    expected_rows = parsed_source.expected_rows()
    expected_ids = parsed_source.expected_ids_by_seq()

    checks.append(
        _check(
            "input_frames_complete",
            parsed_source.tail is None and len(parsed_source.frames) > 0,
            {
                "frame_count": len(parsed_source.frames),
                "seqs": source_seqs,
                "expected_rows": expected_rows,
                "tail": parsed_source.tail.to_dict() if parsed_source.tail else None,
            },
        )
    )
    header_rowcount_ok = all(
        len(parsed.records) == parsed.frame.row_count for parsed in parsed_source.frames
    )
    checks.append(_check("input_header_row_counts", header_rowcount_ok, {"frames": len(parsed_source.frames)}))

    db_state = load_db_state(db_path)
    if "error" in db_state:
        checks.append(_check("database_readable", False, db_state["error"]))
        return {"ok": False, "checks": checks, "db": db_state}
    checks.append(_check("database_wal_mode", db_state["journal_mode"] == "wal",
                         {"journal_mode": db_state["journal_mode"]}))

    ledger_seqs = [row["seq"] for row in db_state["ledger"]]
    checks.append(
        _check("ledger_matches_input_sequences", ledger_seqs == source_seqs,
               {"ledger_seqs": ledger_seqs, "source_seqs": source_seqs})
    )

    range_mismatches: list[dict[str, Any]] = []
    for parsed in parsed_source.frames:
        frame = parsed.frame
        ledger_row = next((row for row in db_state["ledger"] if row["seq"] == frame.seq), None)
        if ledger_row is None:
            continue
        problems = []
        if ledger_row["source_start"] != frame.start:
            problems.append(f"start ledger={ledger_row['source_start']} frame={frame.start}")
        if ledger_row["source_end"] != frame.end:
            problems.append(f"end ledger={ledger_row['source_end']} frame={frame.end}")
        if ledger_row["payload_len"] != frame.payload_len:
            problems.append("payload_len mismatch")
        if ledger_row["row_count"] != frame.row_count:
            problems.append("row_count mismatch")
        if ledger_row["crc32"] != frame.crc32:
            problems.append("crc32 mismatch")
        if ledger_row["payload_sha256"] != frame.payload_sha256():
            problems.append("sha256 mismatch")
        if problems:
            range_mismatches.append({"seq": frame.seq, "problems": problems})
    checks.append(_check("ledger_source_ranges_and_checksums", not range_mismatches,
                         {"mismatches": range_mismatches}))

    count_mismatches: list[dict[str, Any]] = []
    id_mismatches: list[dict[str, Any]] = []
    for parsed in parsed_source.frames:
        seq = parsed.frame.seq
        expected_count = len(parsed.records)
        actual_count = db_state["event_counts"].get(seq, 0)
        if actual_count != expected_count:
            count_mismatches.append({"seq": seq, "expected": expected_count, "actual": actual_count})
        expected_id_list = expected_ids.get(seq, [])
        actual_id_list = sorted(db_state["ids_by_seq"].get(seq, []))
        if actual_id_list != sorted(expected_id_list):
            missing = sorted(set(expected_id_list) - set(actual_id_list))
            extra = sorted(set(actual_id_list) - set(expected_id_list))
            id_mismatches.append({"seq": seq, "missing_ids": missing[:20],
                                  "extra_ids": extra[:20],
                                  "expected_count": len(expected_id_list),
                                  "actual_count": len(actual_id_list)})
    checks.append(_check("event_counts_per_segment", not count_mismatches,
                         {"mismatches": count_mismatches}))
    checks.append(_check("event_ids_match_input_ranges", not id_mismatches,
                         {"mismatches": id_mismatches[:10]}))
    checks.append(
        _check(
            "no_duplicate_primary_keys",
            db_state["total_rows"] == db_state["distinct_ids"] == expected_rows,
            {"total_rows": db_state["total_rows"],
             "distinct_ids": db_state["distinct_ids"],
             "expected_rows": expected_rows},
        )
    )

    progress = store.read_progress(progress_path) if progress_path else None
    if progress is None:
        checks.append(_check("progress_report_present", False, {"progress_path": progress_path}))
    else:
        progress_seqs = [segment["seq"] for segment in progress.get("segments", [])]
        progress_ranges_ok = all(
            segment.get("source_start") == ledger_row["source_start"]
            and segment.get("source_end") == ledger_row["source_end"]
            and segment.get("crc32") == ledger_row["crc32"]
            for segment in progress.get("segments", [])
            for ledger_row in [next((r for r in db_state["ledger"] if r["seq"] == segment["seq"]), None)]
            if ledger_row is not None
        )
        checks.append(
            _check(
                "progress_matches_ledger_tip",
                progress.get("committed_seq") == (ledger_seqs[-1] if ledger_seqs else 0)
                and progress_seqs == ledger_seqs
                and progress_ranges_ok,
                {"committed_seq": progress.get("committed_seq"),
                 "progress_seqs": progress_seqs,
                 "ledger_tip": ledger_seqs[-1] if ledger_seqs else 0},
            )
        )

    reader_report = parse_reporter_log(reporter_log)
    if reporter_log:
        checks.append(
            _check(
                "reporter_saw_only_consistent_snapshots",
                reader_report["available"]
                and not reader_report["violations"]
                and (reader_report["final"] or {}).get("ok", False)
                and reader_report["poll_count"] >= min_reporter_polls
                and reader_report["totals_monotonic"]
                and reader_report["max_total_rows"] > 0,
                {
                    "poll_count": reader_report["poll_count"],
                    "violations": reader_report["violations"][:5],
                    "final": reader_report["final"],
                    "totals_monotonic": reader_report["totals_monotonic"],
                    "max_total_rows": reader_report["max_total_rows"],
                    "saw_seqs": reader_report["saw_seqs"],
                },
            )
        )

    ok = all(check["ok"] for check in checks)
    return {
        "ok": ok,
        "source_path": str(source_path),
        "db_path": str(db_path),
        "progress_path": str(progress_path) if progress_path else None,
        "checks": checks,
        "summary": {
            "input_frames": len(parsed_source.frames),
            "input_rows": expected_rows,
            "ledger_segments": len(db_state["ledger"]),
            "db_rows": db_state["total_rows"],
            "db_distinct_ids": db_state["distinct_ids"],
            "reporter_polls": reader_report.get("poll_count", 0),
        },
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Reconcile source/progress/database")
    parser.add_argument("--source", required=True)
    parser.add_argument("--db", required=True)
    parser.add_argument("--progress", default=None)
    parser.add_argument("--reporter-log", default=None)
    parser.add_argument("--out", default=None)
    args = parser.parse_args(argv)
    report = reconcile_paths(
        source_path=args.source,
        db_path=args.db,
        progress_path=args.progress,
        reporter_log=args.reporter_log,
    )
    text = json.dumps(report, ensure_ascii=False, indent=2)
    if args.out:
        Path(args.out).write_text(text + "\n", encoding="utf-8")
    print(text)
    return 0 if report["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
