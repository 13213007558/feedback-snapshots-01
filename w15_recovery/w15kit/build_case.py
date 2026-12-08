"""Materialise the deterministic W15 drill case from real LevelDB artifacts.

The task environment contains only the upstream Plyvel source tree, so the
incident described in SS-261208-W15 is reconstructed as a small, fully
reproducible drill case.  Every physical stratum is produced by Plyvel against
the bundled LevelDB (real SSTables, real WriteBatch WAL frames, real MANIFEST);
the only simulated crash damage is the deliberately torn MANIFEST/CURRENT in
the post-compaction directory, which is what makes a normal open fail while
``repair_db`` still salvages the tables.

Layout under ``case/``:
  original/                 sealed faulted maintenance directory (post-reorg)
  copies/pre_compaction/    preserved snapshot from before the reorg
  copies/post_compaction/   small preservation copy of the original
  confirmations.jsonl       writer-side confirmation sequence ledger (truth)
  BUILD_RECIPE.json         exact construction recipe / provenance
  _build/                   builder databases used to harvest strata
  seals/ out/ work/         seals, scan outputs and disposable repair clones
"""

from __future__ import annotations

import json
import os
import shutil
import stat
import sys
from datetime import datetime, timezone
from pathlib import Path

import plyvel

from scenario import (ALL_ACKS, RECIPE_PATH, CASE_DIR, CONFIRMATIONS_PATH,
                      ORIGINAL_DIR, POST_COPY_DIR, PRE_COPY_DIR, BUILD_DIR,
                      KEY_DELETED, KEY_HEALTHY, KEY_PRIMARY)

POST_MANIFEST_NAME = "MANIFEST-000002"
POST_MANIFEST_BYTES = (b"\xff\xfe\x00garbage-torn-manifest" * 4)


def force_writable(path: Path) -> None:
    if not path.exists() and not path.is_symlink():
        return
    for root, dirs, files in os.walk(path, topdown=False):
        for name in files:
            try:
                os.chmod(os.path.join(root, name), stat.S_IRUSR | stat.S_IWUSR | stat.S_IRGRP)
            except OSError:
                pass
        try:
            os.chmod(root, stat.S_IRWXU)
        except OSError:
            pass


def reset_case_dir() -> None:
    if CASE_DIR.exists():
        force_writable(CASE_DIR)
        shutil.rmtree(CASE_DIR)
    for sub in ("original", "copies/pre_compaction", "copies/post_compaction",
                "_build", "seals", "out", "work"):
        (CASE_DIR / sub).mkdir(parents=True, exist_ok=True)


def build_stratum_db(path: Path, items: list[tuple[bytes, bytes | None]],
                     full_compaction: bool = True) -> Path:
    """Create a small DB, write items, optionally force one full compaction.

    Returns the path of the single resulting SSTable (the workloads are tiny
    and one full compaction collapses them to one table).
    """
    if path.exists():
        force_writable(path)
        shutil.rmtree(path)
    db = plyvel.DB(str(path), create_if_missing=True)
    try:
        for key, value in items:
            if value is None:
                db.delete(key, sync=True)
            else:
                db.put(key, value, sync=True)
        if full_compaction:
            db.compact_range()
    finally:
        db.close()
    ldbs = sorted(path.glob("*.ldb")) + sorted(path.glob("*.sst"))
    if len(ldbs) != 1:
        raise RuntimeError(f"expected exactly one SST in {path}, got {[p.name for p in ldbs]}")
    return ldbs[0]


def write_confirmations() -> None:
    import hashlib
    lines = []
    for order, ack in enumerate(ALL_ACKS, start=1):
        value = ack.get("value")
        value_bytes = value.encode("utf-8") if value is not None else None
        record = {
            "confirm_no": ack["confirm_no"],
            "writer": "write-gateway",
            "submitted_order": order,
            "txn_id": ack["txn_id"],
            "txn_op": ack.get("txn_op"),
            "phase": ack["phase"],
            "key": ack["key"],
            "op": ack["op"],
            "value": value,
            "value_sha256": hashlib.sha256(value_bytes or b"").hexdigest(),
            "ack_token": ack["confirm_no"],
            "confirmed": True,
            "synthetic_fixture": True,
        }
        lines.append(json.dumps(record, ensure_ascii=False, sort_keys=True))
    CONFIRMATIONS_PATH.write_text("\n".join(lines) + "\n", encoding="utf-8")


def build_pre_copy() -> None:
    """Healthy pre-reorg snapshot: baseline SST + interleaved WAL batches."""
    pre_build = BUILD_DIR / "pre_build"
    db = plyvel.DB(str(pre_build), create_if_missing=True)
    try:
        # Old generation table (seq 1..3 after the baseline compaction).
        db.put(KEY_PRIMARY, b"PRIMARY-OLD-ack100", sync=True)
        db.put(KEY_DELETED, b"TEMP-LIVE-ack101", sync=True)
        db.put(KEY_HEALTHY, b"ROUTE-OLD-ack102", sync=True)
        db.compact_range()
        # Two interleaved transactions; op order T1.K / T2.K / T1.Del / T2.H.
        db.put(KEY_PRIMARY, b"PRIMARY-T1-ack201", sync=True)
        db.put(KEY_PRIMARY, b"PRIMARY-T2-FINAL-ack202", sync=True)
        db.delete(KEY_DELETED, sync=True)
        db.put(KEY_HEALTHY, b"ROUTE-NEW-ack204", sync=True)
    finally:
        db.close()
    shutil.copytree(pre_build, PRE_COPY_DIR, dirs_exist_ok=True)


def assemble_post_wreck() -> dict:
    """Assemble the sealed post-reorg directory from real salvage strata."""
    oldtab = BUILD_DIR / "oldtab"
    newtab = BUILD_DIR / "newtab"
    old_sst = build_stratum_db(oldtab, [
        (KEY_PRIMARY, b"PRIMARY-OLD-ack100"),
        (KEY_DELETED, b"TEMP-LIVE-ack101"),
    ])
    new_sst = build_stratum_db(newtab, [
        (KEY_HEALTHY, b"ROUTE-NEW-ack204"),
    ])

    recipe_files = []
    for target_dir in (ORIGINAL_DIR, POST_COPY_DIR):
        shutil.copy2(old_sst, target_dir / "000005.ldb")
        shutil.copy2(new_sst, target_dir / "000007.ldb")
        (target_dir / "000008.log").write_bytes(b"")
        (target_dir / "LOCK").write_bytes(b"")
        (target_dir / POST_MANIFEST_NAME).write_bytes(POST_MANIFEST_BYTES)
        (target_dir / "CURRENT").write_text(f"{POST_MANIFEST_NAME}\n", encoding="utf-8")
        # Authentic LevelDB LOG from the old-table builder as provenance.
        shutil.copy2(oldtab / "LOG", target_dir / "LOG")
        recipe_files.append({
            "dir": target_dir.name,
            "copied": [
                {"from": str(old_sst), "to": "000005.ldb", "role": "old-generation table (K old + D live)"},
                {"from": str(new_sst), "to": "000007.ldb", "role": "new-generation table (H latest)"},
            ],
            "damage": {
                "MANIFEST-000002": "torn/garbage VersionEdit bytes -> normal open fails",
                "CURRENT": "points at the damaged MANIFEST",
                "000008.log": "empty placeholder; the interleaved WAL generation is absent "
                              "from the post-reorg directory (it is preserved in copies/pre_compaction)",
            },
        })
    return {"strata": recipe_files,
            "expected_post_repair_visible": {
                KEY_PRIMARY.decode(): "PRIMARY-OLD-ack100",
                KEY_DELETED.decode(): "TEMP-LIVE-ack101",
                KEY_HEALTHY.decode(): "ROUTE-NEW-ack204"}}


def lock_protected(dir_path: Path) -> None:
    """Make sealed evidence read-only at the file and directory level."""
    for root, dirs, files in os.walk(dir_path):
        for name in files:
            os.chmod(os.path.join(root, name), stat.S_IRUSR | stat.S_IRGRP)
        os.chmod(root, stat.S_IRUSR | stat.S_IXUSR | stat.S_IRGRP | stat.S_IXGRP
                 | stat.S_IROTH | stat.S_IXOTH)


def main() -> int:
    print(f"[build_case] case root: {CASE_DIR}")
    reset_case_dir()
    write_confirmations()
    print(f"[build_case] wrote confirmation ledger: {CONFIRMATIONS_PATH}")
    build_pre_copy()
    print(f"[build_case] built pre-compaction copy: {PRE_COPY_DIR}")
    post_info = assemble_post_wreck()
    print(f"[build_case] assembled original + post copy wreckage")

    recipe = {
        "recipe_version": "w15-case-v1",
        "generated_utc": datetime.now(timezone.utc).isoformat(),
        "question_id": "SS-261208-W15",
        "nature": "synthetic deterministic drill case reproducing the W15 repair-salvage mechanism; "
                  "the benchmark workspace ships only the upstream Plyvel source, so the fault scene "
                  "is constructed from real Plyvel/LevelDB artifacts.",
        "scenario": {
            "transactions": [
                {"txn_id": "TX-A", "operations": [
                    {"confirm_no": 201, "key": KEY_PRIMARY.decode(), "op": "put",
                     "value": "PRIMARY-T1-ack201"},
                    {"confirm_no": 203, "key": KEY_DELETED.decode(), "op": "delete"}]},
                {"txn_id": "TX-B", "operations": [
                    {"confirm_no": 202, "key": KEY_PRIMARY.decode(), "op": "put",
                     "value": "PRIMARY-T2-FINAL-ack202"},
                    {"confirm_no": 204, "key": KEY_HEALTHY.decode(), "op": "put",
                     "value": "ROUTE-NEW-ack204"}]},
            ],
            "interleaved_commit_order": [201, 202, 203, 204],
            "business_truth": {
                KEY_PRIMARY.decode(): "PRIMARY-T2-FINAL-ack202 (confirm 202, latest)",
                KEY_DELETED.decode(): "deleted (confirm 203)",
                KEY_HEALTHY.decode(): "ROUTE-NEW-ack204 (confirm 204)",
            },
        },
        "post_wreck": post_info,
        "protection": "original/ and copies/* are hash-sealed by integrity.py and made read-only; "
                      "repair runs only on disposable clones under case/work.",
        "python": sys.executable,
        "plyvel_version": getattr(plyvel, "__version__", "unknown"),
    }
    RECIPE_PATH.write_text(json.dumps(recipe, ensure_ascii=False, indent=2, sort_keys=True) + "\n",
                           encoding="utf-8")
    lock_protected(ORIGINAL_DIR)
    lock_protected(PRE_COPY_DIR)
    lock_protected(POST_COPY_DIR)
    print("[build_case] protected directories sealed read-only.")
    print("[build_case] done. Next: integrity seal -> raw_scan -> repair_drill -> reconcile.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
