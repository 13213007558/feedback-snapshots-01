"""Run LevelDB repair on a disposable clone and read back the result.

The sealed evidence directories (``case/original`` and ``case/copies/*``) are
never repaired or opened by Plyvel.  Each invocation copies a source directory
to a fresh drill path under ``case/work``, restores write permissions on the
clone, runs ``plyvel.repair_db`` there, then opens the repaired clone and
dumps the visible key/value set.  The resulting JSON is one of the evidence
channels for reconciliation.
"""

from __future__ import annotations

import argparse
import json
import os
import shutil
import stat
import sys
import traceback
from datetime import datetime, timezone
from pathlib import Path

import plyvel

from inventory import inventory_directory
from scenario import KEY_DELETED, KEY_HEALTHY, KEY_PRIMARY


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


def copy_clone(src: Path, drill: Path) -> None:
    if drill.exists():
        make_writable(drill)
        shutil.rmtree(drill)
    shutil.copytree(src, drill)
    make_writable(drill)


def read_visible(db_path: Path) -> dict:
    db = plyvel.DB(str(db_path), create_if_missing=False)
    try:
        visible = []
        for key, value in db:
            visible.append({
                "key": key.decode("utf-8", "replace"),
                "key_hex": key.hex(),
                "value": value.decode("utf-8", "replace"),
                "value_hex": value.hex(),
                "value_len": len(value),
                "ack": _ack(value),
            })
        gets = {}
        for label, key in (("primary", KEY_PRIMARY), ("deleted", KEY_DELETED),
                           ("healthy", KEY_HEALTHY)):
            val = db.get(key)
            gets[label] = None if val is None else {
                "value": val.decode("utf-8", "replace"), "ack": _ack(val), "len": len(val)}
        return {"visible": visible, "gets": gets}
    finally:
        db.close()


def _ack(blob: bytes) -> int | None:
    idx = blob.find(b"ack")
    if idx < 0:
        return None
    digits = b""
    j = idx + 3
    while j < len(blob) and 0x30 <= blob[j] <= 0x39:
        digits += bytes([blob[j]])
        j += 1
    return int(digits) if digits else None


def run_drill(src: str, drill: str, label: str, out_path: Path) -> dict:
    src_p, drill_p = Path(src), Path(drill)
    started = datetime.now(timezone.utc).isoformat()
    pre_inventory = inventory_directory(drill_p) if drill_p.exists() else None
    copy_clone(src_p, drill_p)
    pre_inventory = inventory_directory(drill_p)

    result = {"label": label, "src": str(src_p), "drill": str(drill_p),
              "started_utc": started, "plyvel_version": getattr(plyvel, "__version__", "unknown"),
              "pre_repair_files": [e["relpath"] for e in pre_inventory["entries"]],
              "repair_ok": False, "repair_error": None, "repair_traceback": None}
    try:
        plyvel.repair_db(str(drill_p))
        result["repair_ok"] = True
    except Exception as exc:  # noqa: BLE001 - recorded as evidence
        result["repair_error"] = f"{type(exc).__name__}: {exc}"
        result["repair_traceback"] = traceback.format_exc()

    if result["repair_ok"]:
        try:
            result["readback"] = read_visible(drill_p)
        except Exception as exc:  # noqa: BLE001
            result["readback_error"] = f"{type(exc).__name__}: {exc}"
            result["readback_traceback"] = traceback.format_exc()

    log_path = drill_p / "LOG"
    if log_path.is_file():
        result["repair_log"] = log_path.read_text(encoding="utf-8", errors="replace")[-4000:]
    result["post_repair_inventory"] = inventory_directory(drill_p)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(result, ensure_ascii=False, indent=2, sort_keys=True) + "\n",
                         encoding="utf-8")
    vis = result.get("readback", {}).get("visible", [])
    print(f"repair drill [{label}] ok={result['repair_ok']} visible_keys={len(vis)}")
    for item in vis:
        print(f"   {item['key']} = {item['value']} (ack {item['ack']})")
    if result.get("readback_error"):
        print("   readback error:", result["readback_error"])
    return result


def main() -> int:
    parser = argparse.ArgumentParser(description="Repair a disposable LevelDB clone and read it back")
    parser.add_argument("--src", required=True)
    parser.add_argument("--drill", required=True)
    parser.add_argument("--label", required=True)
    parser.add_argument("--out", required=True)
    args = parser.parse_args()
    run_drill(args.src, args.drill, args.label, Path(args.out))
    return 0


if __name__ == "__main__":
    sys.exit(main())
