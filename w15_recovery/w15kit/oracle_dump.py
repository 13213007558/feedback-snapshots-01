"""Cross-check physical files with the upstream LevelDB ``leveldbutil dump``.

This is a third read channel (the upstream utility shares the LevelDB format
code but is a separate executable from Plyvel).  Outputs are saved under
``case/out/oracle/`` and indexed in ``oracle_index.json``.  Best-effort: if
the utility is unavailable the step records that and the pure-Python scanner
remains the independent reader.
"""

from __future__ import annotations

import argparse
import json
import shutil
import subprocess
from pathlib import Path

from scenario import CASE_DIR, OUT_DIR


def find_tool() -> str | None:
    import os
    candidate = os.environ.get("LEVELDBUTIL")
    if candidate and Path(candidate).exists():
        return candidate
    for path in ("/opt/homebrew/opt/leveldb/bin/leveldbutil",
                 "/opt/homebrew/bin/leveldbutil"):
        if Path(path).exists():
            return path
    return shutil.which("leveldbutil")


def collect_targets() -> list[tuple[str, Path]]:
    targets = []
    for label, rel in (
        ("original", "original"),
        ("pre", "copies/pre_compaction"),
        ("post", "copies/post_compaction"),
        ("repair_original", "work/drill_original"),
        ("repair_pre", "work/drill_pre"),
        ("repair_post", "work/drill_post"),
    ):
        root = CASE_DIR / rel
        if not root.exists():
            continue
        for path in sorted(root.rglob("*")):
            if not path.is_file():
                continue
            name = path.name
            if name.endswith((".ldb", ".sst", ".log")) or name.startswith("MANIFEST-"):
                targets.append((f"{label}__{path.relative_to(root).as_posix().replace('/', '_')}", path))
    return targets


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--out-dir", default=str(OUT_DIR / "oracle"))
    args = parser.parse_args()
    out_dir = Path(args.out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    tool = find_tool()
    index = {"tool": tool, "dumps": []}
    if not tool:
        index["error"] = "leveldbutil not found; pure-Python scanner used as independent reader"
    else:
        for label, path in collect_targets():
            try:
                proc = subprocess.run([tool, "dump", str(path)], capture_output=True,
                                     text=True, timeout=60)
                text = f"$ {tool} dump {path}\n[exit {proc.returncode}]\n{proc.stdout}\n{proc.stderr}"
            except Exception as exc:  # noqa: BLE001
                text = f"dump failed: {exc}"
            out_file = out_dir / f"{label}.txt"
            out_file.write_text(text, encoding="utf-8")
            index["dumps"].append({"label": label, "file": str(path),
                                   "output": out_file.name, "chars": len(text)})
    (out_dir / "oracle_index.json").write_text(
        json.dumps(index, ensure_ascii=False, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print(f"oracle_dump: tool={tool}, dumps={len(index['dumps'])} -> {out_dir}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
