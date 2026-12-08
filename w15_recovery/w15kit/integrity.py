"""Seal and verify the protected evidence directories.

``seal`` records a hash manifest for the original directory and both
pre/post fault copies before any repair drill.  ``verify`` recomputes the
manifests and asserts the sealed bytes are unchanged after the whole
exercise.  Repair is only ever run on disposable clones under ``case/work``.
"""

from __future__ import annotations

import argparse
import json
import sys
from datetime import datetime, timezone
from pathlib import Path

from inventory import inventory_directory
from scenario import ORIGINAL_DIR, PRE_COPY_DIR, POST_COPY_DIR, SEAL_DIR

PROTECTED = {
    "original": ORIGINAL_DIR,
    "copy_pre_compaction": PRE_COPY_DIR,
    "copy_post_compaction": POST_COPY_DIR,
}


def build_seal() -> dict:
    sealed = {}
    for label, path in PROTECTED.items():
        if not path.exists():
            raise FileNotFoundError(f"protected evidence directory missing: {path}")
        sealed[label] = inventory_directory(path)
    return {
        "seal_version": "w15-seal-v1",
        "sealed_utc": datetime.now(timezone.utc).isoformat(),
        "protected": {label: str(path) for label, path in PROTECTED.items()},
        "directories": sealed,
    }


def seal(out_path: Path) -> None:
    SEAL_DIR.mkdir(parents=True, exist_ok=True)
    report = build_seal()
    out_path.write_text(json.dumps(report, ensure_ascii=False, indent=2, sort_keys=True) + "\n",
                         encoding="utf-8")
    for label, inv in report["directories"].items():
        print(f"SEAL {label:24s} files={inv['file_count']:3d} bytes={inv['total_bytes']:6d} "
              f"digest={inv['directory_sha256'][:20]}")
    print(f"seal written: {out_path}")


def verify(seal_path: Path) -> int:
    sealed = json.loads(seal_path.read_text(encoding="utf-8"))
    failures = []
    for label, path_str in sealed["protected"].items():
        path = Path(path_str)
        before = sealed["directories"][label]
        after = inventory_directory(path)
        if after["directory_sha256"] != before["directory_sha256"]:
            failures.append(f"{label}: directory digest changed "
                            f"{before['directory_sha256']} -> {after['directory_sha256']}")
            continue
        before_map = {e["relpath"]: e for e in before["entries"]}
        after_map = {e["relpath"]: e for e in after["entries"]}
        if set(before_map) != set(after_map):
            failures.append(f"{label}: file set changed "
                            f"added={sorted(set(after_map)-set(before_map))} "
                            f"removed={sorted(set(before_map)-set(after_map))}")
        for rel, be in before_map.items():
            ae = after_map.get(rel)
            if ae and ae["sha256"] != be["sha256"]:
                failures.append(f"{label}: {rel} sha256 changed")
    if failures:
        print("INTEGRITY CHECK FAILED:")
        for item in failures:
            print("  -", item)
        return 1
    print("INTEGRITY OK: original and both fault copies are byte-identical to the seal "
          f"({len(sealed['directories'])} directories, "
          f"{sum(d['file_count'] for d in sealed['directories'].values())} files).")
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description="Seal/verify W15 evidence directories")
    sub = parser.add_subparsers(dest="cmd", required=True)
    p_seal = sub.add_parser("seal")
    p_seal.add_argument("--out", default=str(SEAL_DIR / "manifest_before.json"))
    p_verify = sub.add_parser("verify")
    p_verify.add_argument("--seal", default=str(SEAL_DIR / "manifest_before.json"))
    args = parser.parse_args()
    if args.cmd == "seal":
        seal(Path(args.out))
        return 0
    return verify(Path(args.seal))


if __name__ == "__main__":
    sys.exit(main())
