"""Independent physical readback of a LevelDB directory.

Scans every WAL (*.log) and SSTable (*.ldb/*.sst) with the streaming parser
in ``leveldb_raw`` and emits:
  * ``--versions`` JSONL: one physical internal-key version per line,
    including source file/offset, internal sequence, put/delete type and the
    embedded business ack token;
  * ``--summary`` JSON: per-file counts, per-key version chains, corruption
    boundaries and process memory metrics.

This channel is independent of Plyvel/LevelDB open and of ``repair_db``: it
reads the bytes as laid on disk.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import resource
import sys
import tracemalloc
from pathlib import Path

from leveldb_raw import (PhysicalEntry, classify_file_role, iter_sst, iter_wal,
                         scan_manifest)


def _utf8_or_hex(blob: bytes) -> dict:
    try:
        text = blob.decode("utf-8")
        if all(ch >= " " or ch in "\n\r\t" for ch in text):
            return {"encoding": "utf-8", "text": text}
    except UnicodeDecodeError:
        pass
    return {"encoding": "hex", "hex": blob.hex()}


def entry_to_row(entry: PhysicalEntry, scan_dir: Path) -> dict:
    key_info = _utf8_or_hex(entry.user_key)
    value_info = _utf8_or_hex(entry.value) if entry.value else {"encoding": "empty", "text": ""}
    return {
        "scan_dir": str(scan_dir),
        "source_file": entry.source_file,
        "source_rel": Path(entry.source_file).name,
        "role": entry.source_role,
        "offset": entry.offset,
        "user_key": key_info,
        "internal_seq": entry.internal_seq,
        "internal_type": entry.entry_type,
        "op": "put" if entry.entry_type == 1 else ("delete" if entry.entry_type == 0 else f"type{entry.entry_type}"),
        "value": value_info,
        "value_len": len(entry.value),
        "value_sha256": hashlib.sha256(entry.value).hexdigest(),
        "ack": entry.ack_token(),
        "batch_seq": entry.batch_seq,
        "note": entry.note,
    }


def scan_directory(directory: str, versions_path: Path) -> dict:
    root = Path(directory).resolve()
    tracemalloc.start()
    versions_path.parent.mkdir(parents=True, exist_ok=True)
    file_reports = []
    corruptions = []
    total_entries = 0
    key_counts: dict[str, int] = {}

    with open(versions_path, "w", encoding="utf-8") as out_fh:
        for path in sorted(root.rglob("*")):
            if not path.is_file():
                continue
            name = path.name
            role = classify_file_role(name)
            rel = path.relative_to(root).as_posix()
            report = {"file": rel, "role": role, "size": path.stat().st_size,
                      "entries": 0, "events": []}
            if role in ("sstable", "wal"):
                stream = iter_sst(str(path)) if role == "sstable" else iter_wal(str(path))
                for item in stream:
                    if item["type"] == "event":
                        event = item["event"]
                        report["events"].append(event)
                        if event.get("kind") == "corruption":
                            corruptions.append({"file": rel, **event})
                    else:
                        row = entry_to_row(item["entry"], root)
                        out_fh.write(json.dumps(row, ensure_ascii=False, sort_keys=True) + "\n")
                        total_entries += 1
                        report["entries"] += 1
                        key_label = row["user_key"].get("text") or row["user_key"].get("hex", "")
                        key_counts[key_label] = key_counts.get(key_label, 0) + 1
            elif role == "manifest":
                edits, events = scan_manifest(str(path))
                report["manifest_edits"] = edits
                report["events"] = events
                for event in events:
                    if event.get("kind") == "corruption":
                        corruptions.append({"file": rel, **event})
            else:
                file_reports.append(report)
                continue
            file_reports.append(report)

    current_py, peak_py = tracemalloc.get_traced_memory()
    tracemalloc.stop()
    rss_bytes = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
    summary = {
        "scan_dir": str(root),
        "versions_file": str(versions_path),
        "total_physical_versions": total_entries,
        "distinct_user_keys": len(key_counts),
        "key_version_counts": dict(sorted(key_counts.items())),
        "corruptions": corruptions,
        "files": file_reports,
        "memory": {
            "tracemalloc_peak_bytes": peak_py,
            "tracemalloc_current_bytes": current_py,
            "ru_maxrss_bytes": rss_bytes,
            "ru_maxrss_mib": round(rss_bytes / (1024 * 1024), 2),
            "note": "macOS ru_maxrss is resident bytes; tracemalloc tracks scanner Python allocations only.",
        },
    }
    return summary


def main() -> int:
    parser = argparse.ArgumentParser(description="Stream-scan LevelDB physical files")
    parser.add_argument("--dir", required=True)
    parser.add_argument("--versions", required=True)
    parser.add_argument("--summary", required=True)
    args = parser.parse_args()
    summary = scan_directory(args.dir, Path(args.versions))
    Path(args.summary).write_text(json.dumps(summary, ensure_ascii=False, indent=2, sort_keys=True) + "\n",
                                  encoding="utf-8")
    mem = summary["memory"]
    print(f"raw_scan {args.dir}: {summary['total_physical_versions']} versions, "
          f"{summary['distinct_user_keys']} keys, {len(summary['corruptions'])} corruption events; "
          f"py_peak={mem['tracemalloc_peak_bytes']/1024:.1f} KiB rss_peak={mem['ru_maxrss_mib']} MiB")
    return 0


if __name__ == "__main__":
    sys.exit(main())
