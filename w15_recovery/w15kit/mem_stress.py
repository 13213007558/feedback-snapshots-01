"""Build a ~16 MiB synthetic LevelDB case and scan it with the streaming checker.

Runs under the Plyvel-enabled interpreter (the workspace .venv).  The stress
database lives in ``$TMPDIR`` and is removed after the scan; only the measured
summary is written into ``case/out/memory-stress.json``.  The point is to show
the independent checker's working set stays bounded (block streaming) when the
input scale reaches the 16 MiB envelope named in the task.
"""

from __future__ import annotations

import json
import os
import random
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

import plyvel

from scenario import OUT_DIR, PACKAGE_DIR

KEY_COUNT = 4096
VALUE_BYTES = 4096
LOGICAL_MIB = KEY_COUNT * VALUE_BYTES // (1024 * 1024)  # 16


def main() -> int:
    scan_py = os.environ.get("SCAN_PY", "/usr/bin/python3")
    if not Path(scan_py).exists():
        scan_py = sys.executable
    stress_root = Path(tempfile.mkdtemp(prefix="w15-memstress-", dir=os.environ.get("TMPDIR")))
    db_path = stress_root / "stressdb"
    versions = stress_root / "versions.jsonl"
    summary_path = OUT_DIR / "memory-stress-raw-summary.json"
    try:
        rng = random.Random(20261208)
        db = plyvel.DB(str(db_path), create_if_missing=True)
        try:
            for i in range(KEY_COUNT):
                key = f"stress:key:{i:05d}".encode()
                value = rng.randbytes(VALUE_BYTES)
                db.put(key, value, sync=False)
            db.compact_range()
        finally:
            db.close()
        db_size = sum(p.stat().st_size for p in db_path.rglob("*") if p.is_file())
        proc = subprocess.run(
            [scan_py, str(PACKAGE_DIR / "raw_scan.py"),
             "--dir", str(db_path), "--versions", str(versions),
             "--summary", str(summary_path)],
            capture_output=True, text=True, timeout=300,
            env={**os.environ, "PYTHONDONTWRITEBYTECODE": "1"})
        scan_summary = json.loads(summary_path.read_text(encoding="utf-8")) if summary_path.exists() else {}
        result = {
            "key_count": KEY_COUNT,
            "value_bytes_per_key": VALUE_BYTES,
            "logical_mib": LOGICAL_MIB,
            "db_on_disk_bytes": db_size,
            "db_on_disk_mib": round(db_size / (1024 * 1024), 2),
            "scanner_python": scan_py,
            "scan_returncode": proc.returncode,
            "scan_stdout": proc.stdout.strip()[-500:],
            "scan_stderr": proc.stderr.strip()[-500:],
            "memory": scan_summary.get("memory", {}),
            "total_physical_versions": scan_summary.get("total_physical_versions"),
        }
        OUT_DIR.mkdir(parents=True, exist_ok=True)
        (OUT_DIR / "memory-stress.json").write_text(
            json.dumps(result, ensure_ascii=False, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        mem = result["memory"]
        print(f"mem_stress: logical={LOGICAL_MIB}MiB disk={result['db_on_disk_mib']}MiB "
              f"py_peak={mem.get('tracemalloc_peak_bytes', 0)/1048576:.2f}MiB "
              f"rss_peak={mem.get('ru_maxrss_mib')}MiB rc={proc.returncode}")
        return 0 if proc.returncode == 0 else 1
    finally:
        shutil.rmtree(stress_root, ignore_errors=True)


if __name__ == "__main__":
    raise SystemExit(main())
