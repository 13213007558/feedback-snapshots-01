"""Memory budget benchmark for a 64 MiB legal import.

The importer streams frames and rows with bounded batches; this module measures
the process peak RSS of a full import and subtracts the peak RSS of a baseline
child that performs the same interpreter/import/schema setup without data.
The acceptance criterion is ``extra_rss_mib <= 18`` for a source of at least
64 MiB of valid segments.
"""

from __future__ import annotations

import argparse
import json
import os
import sqlite3
import subprocess
import sys
from pathlib import Path
from typing import Any

from . import store
from .writer import generate_source_file

MIB = 1024 * 1024
MEMORY_LIMIT_MIB = 18.0
TARGET_MIB = 64.0


def _run_child(command: list[str], log_path: Path) -> subprocess.CompletedProcess[str]:
    env = os.environ.copy()
    repo_root = Path(__file__).resolve().parent.parent
    env["PYTHONPATH"] = str(repo_root) + os.pathsep + env.get("PYTHONPATH", "")
    env["PYTHONUNBUFFERED"] = "1"
    with open(log_path, "wb") as log_handle:
        completed = subprocess.run(
            command,
            stdout=log_handle,
            stderr=subprocess.STDOUT,
            cwd=str(repo_root),
            env=env,
            check=False,
        )
    return completed


def _baseline_child(db_path: str, metrics_path: str) -> int:
    db = store.open_database(db_path)
    db.close()
    metrics = {
        "role": "baseline",
        "peak_rss_bytes": store.rss_peak_bytes(),
        "peak_rss_mib": round(store.rss_peak_bytes() / MIB, 3),
        "python": sys.version.split()[0],
        "platform": sys.platform,
    }
    store.write_metrics(metrics_path, metrics)
    print(json.dumps(metrics), flush=True)
    return 0


def verify_imported_db(db_path: str, expected_rows: int, expected_segments: int) -> dict[str, Any]:
    conn = sqlite3.connect(db_path)
    try:
        total = int(conn.execute("SELECT COUNT(*) FROM events").fetchone()[0])
        distinct = int(conn.execute("SELECT COUNT(DISTINCT id) FROM events").fetchone()[0])
        segments = int(conn.execute("SELECT COUNT(*) FROM segment_ledger").fetchone()[0])
        contiguous = [
            row[0] for row in conn.execute("SELECT seq FROM segment_ledger ORDER BY seq").fetchall()
        ]
    finally:
        conn.close()
    return {
        "events_rows": total,
        "distinct_ids": distinct,
        "ledger_segments": segments,
        "ledger_contiguous": contiguous == list(range(1, segments + 1)),
        "expected_rows": expected_rows,
        "expected_segments": expected_segments,
        "correct": total == expected_rows and distinct == expected_rows
        and segments == expected_segments and contiguous == list(range(1, segments + 1)),
    }


def run_memory_bench(workdir: str | os.PathLike[str], target_mib: float = TARGET_MIB) -> dict[str, Any]:
    directory = Path(workdir)
    directory.mkdir(parents=True, exist_ok=True)
    source = directory / f"valid-{int(target_mib)}mib.log"
    import_db = directory / "memory_import.db"
    baseline_db = directory / "memory_baseline.db"
    import_metrics = directory / "import_metrics.json"
    baseline_metrics = directory / "baseline_metrics.json"
    import_log = directory / "importer.log"

    gen_stats = generate_source_file(
        source,
        target_bytes=int(target_mib * MIB),
        rows_per_segment=4000,
        body_chars=200,
    )

    python = sys.executable
    baseline_rc = _run_child(
        [
            python,
            "-m",
            "recovery_lab.memory_bench",
            "--baseline-child",
            "--db",
            str(baseline_db),
            "--metrics",
            str(baseline_metrics),
        ],
        directory / "baseline.log",
    )
    if baseline_rc.returncode != 0:
        raise RuntimeError(f"baseline child failed rc={baseline_rc.returncode}")
    baseline = json.loads(baseline_metrics.read_text(encoding="utf-8"))

    import_rc = _run_child(
        [
            python,
            "-m",
            "recovery_lab.importer",
            "--source",
            str(source),
            "--db",
            str(import_db),
            "--progress",
            str(directory / "memory_progress.json"),
            "--mode",
            "once",
            "--batch-size",
            "500",
            "--metrics",
            str(import_metrics),
        ],
        import_log,
    )
    if import_rc.returncode != 0:
        raise RuntimeError(
            f"import child failed rc={import_rc.returncode}; see {import_log}"
        )
    import_metrics_data = json.loads(import_metrics.read_text(encoding="utf-8"))

    correctness = verify_imported_db(
        str(import_db), gen_stats["rows"], gen_stats["segments"]
    )

    baseline_peak = int(baseline["peak_rss_bytes"])
    import_peak = int(import_metrics_data["peak_rss_bytes"])
    extra_bytes = max(0, import_peak - baseline_peak)
    report = {
        "stage": "memory-64mib",
        "target_mib": target_mib,
        "source": gen_stats,
        "baseline_peak_rss_bytes": baseline_peak,
        "baseline_peak_rss_mib": round(baseline_peak / MIB, 3),
        "import_peak_rss_bytes": import_peak,
        "import_peak_rss_mib": round(import_peak / MIB, 3),
        "extra_rss_bytes": extra_bytes,
        "extra_rss_mib": round(extra_bytes / MIB, 3),
        "limit_mib": MEMORY_LIMIT_MIB,
        "memory_pass": extra_bytes / MIB <= MEMORY_LIMIT_MIB,
        "correctness": correctness,
        "correctness_pass": correctness["correct"],
        "importer_stats": {
            "segments_committed": import_metrics_data.get("segments_committed"),
            "rows_inserted": import_metrics_data.get("rows_inserted"),
            "last_seq": import_metrics_data.get("last_seq"),
            "resume_seq": import_metrics_data.get("resume_seq"),
        },
        "python": sys.version.split()[0],
        "platform": sys.platform,
        "metrics_files": {
            "import": str(import_metrics),
            "baseline": str(baseline_metrics),
            "importer_log": str(import_log),
        },
    }
    return report


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="64 MiB streaming import memory benchmark")
    parser.add_argument("--target-mib", type=float, default=TARGET_MIB)
    parser.add_argument("--workdir", default=None)
    parser.add_argument("--out", default=None)
    parser.add_argument("--baseline-child", action="store_true", help=argparse.SUPPRESS)
    parser.add_argument("--db", default=None, help=argparse.SUPPRESS)
    parser.add_argument("--metrics", default=None, help=argparse.SUPPRESS)
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_arg_parser().parse_args(argv)
    if args.baseline_child:
        if not args.db or not args.metrics:
            raise SystemExit("--baseline-child requires --db and --metrics")
        return _baseline_child(args.db, args.metrics)
    if not args.workdir:
        raise SystemExit("--workdir is required unless --baseline-child is used")
    report = run_memory_bench(args.workdir, args.target_mib)
    text = json.dumps(report, ensure_ascii=False, indent=2)
    if args.out:
        Path(args.out).write_text(text + "\n", encoding="utf-8")
    print(text)
    return 0 if report["memory_pass"] and report["correctness_pass"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
