"""Original-directory file inventory with streaming SHA-256 summaries.

The inventory is the first evidence channel required by the task ("用原目录
文件清单").  It never opens a LevelDB database: every file is read as bytes
through plain read-only file handles, so the evidence directories cannot be
modified or have LOCK/LOG state created by this step.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
from datetime import datetime, timezone
from pathlib import Path

from leveldb_raw import classify_file_role


def sha256_file(path: Path, chunk_size: int = 1 << 20) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as fh:
        while True:
            chunk = fh.read(chunk_size)
            if not chunk:
                break
            digest.update(chunk)
    return digest.hexdigest()


def directory_digest(entries: list[dict]) -> str:
    """Canonical digest over sorted relative paths, sizes and hashes."""
    lines = [f"{e['relpath']}\t{e['size']}\t{e['sha256']}" for e in sorted(entries, key=lambda e: e["relpath"])]
    return hashlib.sha256("\n".join(lines).encode("utf-8")).hexdigest()


def inventory_directory(root: str | os.PathLike) -> dict:
    root = Path(root).resolve()
    entries: list[dict] = []
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames.sort()
        for name in sorted(filenames):
            full = Path(dirpath) / name
            st = full.stat()
            rel = full.relative_to(root).as_posix()
            entries.append({
                "relpath": rel,
                "size": st.st_size,
                "mtime_ns": st.st_mtime_ns,
                "sha256": sha256_file(full),
                "role": classify_file_role(name),
            })
    current_pointer = None
    current_path = root / "CURRENT"
    if current_path.is_file():
        current_pointer = current_path.read_text(encoding="utf-8", errors="replace").strip()
    return {
        "root": str(root),
        "generated_utc": datetime.now(timezone.utc).isoformat(),
        "file_count": len(entries),
        "total_bytes": sum(e["size"] for e in entries),
        "current_pointer": current_pointer,
        "directory_sha256": directory_digest(entries),
        "entries": entries,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description="Inventory a LevelDB directory with hashes")
    parser.add_argument("directory")
    parser.add_argument("--out", required=True)
    args = parser.parse_args()
    report = inventory_directory(args.directory)
    Path(args.out).write_text(json.dumps(report, ensure_ascii=False, indent=2, sort_keys=True) + "\n",
                              encoding="utf-8")
    print(f"inventory {args.directory}: {report['file_count']} files, "
          f"{report['total_bytes']} bytes, digest {report['directory_sha256'][:16]}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
