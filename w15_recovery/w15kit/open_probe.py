"""Record the "database will not open" symptom on disposable clones.

The sealed evidence directories are never opened by Plyvel.  Each protected
directory is copied to ``case/work/open_probe_<label>`` (write-permission
restored) and opened with ``plyvel.DB(create_if_missing=False)``; the outcome
(exception text for the wreck, visible rows for the healthy pre copy) is saved
to ``case/out/open_probe.json``.
"""

from __future__ import annotations

import argparse
import json
import shutil
import stat
import os
from datetime import datetime, timezone
from pathlib import Path

import plyvel

from scenario import CASE_DIR, OUT_DIR


def make_writable(path: Path) -> None:
    for root, dirs, files in os.walk(path):
        for name in files:
            try:
                os.chmod(os.path.join(root, name), stat.S_IRUSR | stat.S_IWUSR | stat.S_IRGRP)
            except OSError:
                pass
        try:
            os.chmod(root, stat.S_IRWXU)
        except OSError:
            pass


def probe(label: str, src: Path, work_root: Path) -> dict:
    clone = work_root / f"open_probe_{label}"
    if clone.exists():
        make_writable(clone)
        shutil.rmtree(clone)
    shutil.copytree(src, clone)
    make_writable(clone)
    record = {"label": label, "src": str(src), "clone": str(clone),
              "probed_utc": datetime.now(timezone.utc).isoformat()}
    try:
        db = plyvel.DB(str(clone), create_if_missing=False)
        try:
            record["open_ok"] = True
            record["visible"] = [{"key": k.decode("utf-8", "replace"),
                                   "value": v.decode("utf-8", "replace")}
                                  for k, v in db]
        finally:
            db.close()
    except Exception as exc:  # noqa: BLE001
        record["open_ok"] = False
        record["error_type"] = type(exc).__name__
        record["error"] = str(exc)
    print(f"open_probe [{label}] open_ok={record['open_ok']} "
          f"{record.get('error_type', '')} {record.get('error', record.get('visible'))}")
    return record


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--out", default=str(OUT_DIR / "open_probe.json"))
    args = parser.parse_args()
    work_root = CASE_DIR / "work"
    work_root.mkdir(parents=True, exist_ok=True)
    targets = {
        "original": CASE_DIR / "original",
        "post_compaction": CASE_DIR / "copies" / "post_compaction",
        "pre_compaction": CASE_DIR / "copies" / "pre_compaction",
    }
    records = [probe(label, path, work_root) for label, path in targets.items()]
    out = Path(args.out)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps({"probes": records}, ensure_ascii=False, indent=2, sort_keys=True) + "\n",
                   encoding="utf-8")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
