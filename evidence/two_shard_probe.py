#!/usr/bin/env python3
"""Build and inspect an isolated two-shard DiskCache evidence fixture."""

from __future__ import annotations

import hashlib
import json
import os
import shutil
import sqlite3
import sys
import time
import warnings
from pathlib import Path

ROOT = Path(__file__).resolve().parent
REPO = ROOT.parent
sys.path.insert(0, str(REPO))

from diskcache import Cache, FanoutCache  # noqa: E402


def sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as reader:
        for chunk in iter(lambda: reader.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def manifest(base: Path) -> list[dict[str, object]]:
    rows = []
    for path in sorted(base.rglob("*")):
        if not path.is_file():
            continue
        relative = path.relative_to(base).as_posix()
        if path.name.startswith("cache.db-"):
            continue
        stat = path.stat()
        row = {
            "path": relative,
            "size": stat.st_size,
            "mtime_ns": stat.st_mtime_ns,
            "sha256": sha256(path),
        }
        rows.append(row)
    return rows


def save_json(path: Path, value: object) -> None:
    path.write_text(json.dumps(value, ensure_ascii=False, indent=2, sort_keys=True) + "\n")


def content_manifest(rows: list[dict[str, object]]) -> list[dict[str, object]]:
    return [{key: row[key] for key in ("path", "size", "sha256")} for row in rows]


def jsonable(value: object) -> object:
    if isinstance(value, bytes):
        return {
            "type": "bytes",
            "size": len(value),
            "sha256": hashlib.sha256(value).hexdigest(),
            "utf8": value.decode("utf-8"),
        }
    return value


def sqlite_rows(base: Path) -> dict[str, list[dict[str, object]]]:
    result = {}
    for shard in ("000", "001"):
        database = base / shard / "cache.db"
        connection = sqlite3.connect(f"file:{database}?mode=ro", uri=True)
        try:
            rows = connection.execute(
                """
                SELECT rowid, key, raw, expire_time, tag, size, mode, filename, value
                  FROM Cache
                 ORDER BY rowid
                """
            ).fetchall()
        finally:
            connection.close()
        result[shard] = [
            {
                "rowid": row[0],
                "key": bytes(row[1]).hex() if isinstance(row[1], bytes) else row[1],
                "raw": row[2],
                "expire_time": row[3],
                "tag": bytes(row[4]).hex() if isinstance(row[4], bytes) else row[4],
                "size": row[5],
                "mode": row[6],
                "filename": row[7],
                "value_stored_in_db": row[8] is not None,
            }
            for row in rows
        ]
    return result


def readonly_audit(base: Path) -> dict[str, object]:
    files = {}
    for shard in ("000", "001"):
        database = base / shard / "cache.db"
        connection = sqlite3.connect(f"file:{database}?mode=ro", uri=True)
        try:
            referenced = {
                str((base / shard / row[0]).resolve())
                for row in connection.execute(
                    "SELECT filename FROM Cache WHERE filename IS NOT NULL"
                ).fetchall()
            }
        finally:
            connection.close()

        actual = {
            str(path.resolve())
            for path in (base / shard).rglob("*.val")
        }
        files[shard] = {
            "referenced_val_count": len(referenced),
            "actual_val_count": len(actual),
            "missing_referenced": sorted(referenced - actual),
            "unreferenced_val": sorted(actual - referenced),
        }

    foreign = sorted(
        path.relative_to(base).as_posix()
        for path in base.rglob("*")
        if path.is_file() and path.suffix != ".val" and "cache.db" not in path.name
    )
    return {"shards": files, "non_val_and_non_sqlite_files": foreign}


def get_results(base: Path) -> dict[str, object]:
    cache = FanoutCache(str(base), shards=2, timeout=1)
    try:
        values = {
            key: jsonable(cache.get(key, default="<EMPTY>"))
            for key in ("healthy-0", "healthy-1", "lost-index-0", "lost-index-1")
        }
        routes = {
            key: cache._hash(key) % cache._count
            for key in ("healthy-0", "healthy-1", "lost-index-0", "lost-index-1")
        }
        return {"routes": routes, "get": values}
    finally:
        cache.close()


def run_check(copy: Path, fix: bool) -> list[str]:
    all_warnings = []
    for shard in ("000", "001"):
        cache = Cache(str(copy / shard), timeout=1)
        try:
            with warnings.catch_warnings(record=True) as caught:
                warnings.simplefilter("always")
                returned = cache.check(fix=fix, retry=True)
                items = returned or caught
                all_warnings.extend(
                    f"{shard} {type(item.message).__name__}: {item.message}"
                    for item in items
                )
        finally:
            cache.close()
    return all_warnings


def write_report(run_dir: Path) -> None:
    before = json.loads((run_dir / "03-readonly-audit.json").read_text())
    readonly_builtin = json.loads((run_dir / "10-readonly-builtin-result.json").read_text())
    protected = json.loads((run_dir / "12-protected-result.json").read_text())
    builtin = json.loads((run_dir / "11-builtin-result.json").read_text())
    rows = json.loads((run_dir / "04-get-and-routes.json").read_text())
    lines = [
        "# Two-shard DiskCache evidence",
        "",
        f"Run directory: `{run_dir}`",
        "",
        "## Samples",
        "",
        "| Shard | Sample | File | Bytes | SHA-256 prefix | Read-only finding | Decision |",
        "| --- | --- | --- | ---: | --- | --- | --- |",
    ]
    for shard, findings in before["audit"]["shards"].items():
        for path in findings["unreferenced_val"]:
            file_path = Path(path)
            rel = file_path.relative_to(run_dir / "01-origin").as_posix()
            stat = file_path.stat()
            lines.append(
                f"| {shard} | repair candidate | `{rel}` | {stat.st_size} | "
                f"`{sha256(file_path)[:16]}` | no current Cache row references it | safe targeted cleanup |"
            )
    for rel in before["audit"]["non_val_and_non_sqlite_files"]:
        file_path = run_dir / "01-origin" / rel
        lines.append(
            f"| root | manual claim | `{rel}` | {file_path.stat().st_size} | "
            f"`{sha256(file_path)[:16]}` | outside `.val` contract and not SQLite metadata | retain until owner claims it |"
        )
    lines.extend(
        [
            "",
            "## Read-only GET results",
            "",
            "```json",
            json.dumps(rows, ensure_ascii=False, indent=2, sort_keys=True),
            "```",
            "",
            "## Source map",
            "",
            "- `diskcache/core.py:286` generates random two-level `.val` paths; the path does not encode the business key.",
            "- `diskcache/core.py:1151` makes GET query the SQLite `Cache` row before opening any `.val` file.",
            "- `diskcache/core.py:1965` walks the shard and treats every non-`cache.db` file not referenced by a row as unknown.",
            "- `diskcache/core.py:1977` deletes those unknown files only when `fix=True`.",
            "- `diskcache/fanout.py:121` and `diskcache/fanout.py:282` route both writes and GETs by the same key hash modulo shard count.",
            "- `diskcache/fanout.py:408` delegates checks per shard; its warning generator does not preserve all per-shard returned warnings in this baseline.",
            "",
            "## Read-only boundaries",
            "",
            f"- The custom audit opens SQLite with `mode=ro`; `manifest_unchanged_by_readonly_audit` is `{before['manifest_unchanged_by_readonly_audit']}`.",
            f"- The library's `check(fix=False)` still takes the write transaction from `diskcache/core.py:1925`; metadata changed: `{readonly_builtin['manifest_changed']}`, content changed: `{readonly_builtin['content_manifest_changed']}`.",
            "- Read-only evidence can prove current row references, physical presence, size, hash, route, and GET miss; it cannot reconstruct an unreferenced file's original business key or prove external ownership.",
            "",
            "## Repair outcomes",
            "",
            f"- Built-in `check(fix=True)`: {len(builtin['warnings'])} warnings; compare `09-before-builtin-manifest.json` and `13-after-builtin-manifest.json`.",
            f"- Protected repair: {len(protected['deleted_val'])} `.val` files deleted and {len(protected['kept_foreign'])} non-cache files retained.",
            "- The protected repair never issues a blanket delete; it removes only `.val` paths proven absent from both shard SQLite databases.",
            "",
        ]
    )
    (run_dir / "REPORT.md").write_text("\n".join(lines))


def main() -> None:
    run_dir = ROOT / f"run-{time.strftime('%Y%m%d-%H%M%S')}-{int(time.time() * 1_000_000) % 1_000_000:06d}"
    origin = run_dir / "01-origin"
    run_dir.mkdir(parents=True)

    cache = FanoutCache(str(origin), shards=2, timeout=1, disk_min_file_size=1024)
    payload = b"A" * 2048
    keys = ("healthy-0", "lost-index-0", "healthy-1", "lost-index-1")
    value_paths = {}
    try:
        for key in keys:
            cache.set(key, payload, retry=True)
        for key in keys:
            with cache.read(key) as reader:
                value_paths[key] = Path(reader.name).resolve()
    finally:
        cache.close()

    for key in ("lost-index-0", "lost-index-1"):
        value_path = value_paths[key]
        shard = value_path.relative_to(origin).parts[0]
        relative_file = value_path.relative_to(origin / shard).as_posix()
        connection = sqlite3.connect(origin / shard / "cache.db")
        try:
            with connection:
                connection.execute("DELETE FROM Cache WHERE filename = ?", (relative_file,))
        finally:
            connection.close()

    for shard in ("000", "001"):
        orphan_dir = origin / shard / "7f" / "7f"
        orphan_dir.mkdir(parents=True, exist_ok=True)
        marker = f"ORPHAN-DISKCACHE-{shard}; no Cache row exists after fixture preparation.\n".encode()
        (orphan_dir / f"orphan-{shard}.val").write_bytes(marker)

    (origin / "external-manual-claim.notes").write_text(
        "External operational file: deliberately not named *.val and not owned by Cache rows.\n"
    )
    (origin / "001" / "external-shard-manual-claim.notes").write_text(
        "External file inside a shard directory; suffix and contents are outside DiskCache naming.\n"
    )

    save_json(run_dir / "02-origin-manifest.json", manifest(origin))
    save_json(run_dir / "02-origin-sqlite-rows.json", sqlite_rows(origin))

    before_manifest = manifest(origin)
    audit = readonly_audit(origin)
    after_manifest = manifest(origin)
    save_json(
        run_dir / "03-readonly-audit.json",
        {
            "audit": audit,
            "manifest_unchanged_by_readonly_audit": before_manifest == after_manifest,
            "content_manifest_unchanged_by_readonly_audit": content_manifest(before_manifest)
            == content_manifest(after_manifest),
        },
    )
    get_copy = run_dir / "04-get-copy"
    shutil.copytree(origin, get_copy)
    save_json(run_dir / "04-get-and-routes.json", get_results(get_copy))
    save_json(run_dir / "05-origin-after-readonly-audit-manifest.json", manifest(origin))

    readonly_builtin = run_dir / "06-readonly-builtin-copy"
    builtin = run_dir / "07-builtin-copy"
    protected = run_dir / "08-protected-copy"
    shutil.copytree(origin, readonly_builtin)
    shutil.copytree(origin, builtin)
    shutil.copytree(origin, protected)
    save_json(run_dir / "09-before-builtin-manifest.json", manifest(builtin))
    readonly_before = manifest(readonly_builtin)
    readonly_warnings = run_check(readonly_builtin, fix=False)
    readonly_after = manifest(readonly_builtin)
    readonly_before_content = content_manifest(readonly_before)
    readonly_after_content = content_manifest(readonly_after)
    save_json(
        run_dir / "10-readonly-builtin-result.json",
        {
            "warnings": readonly_warnings,
            "manifest_before": readonly_before,
            "manifest_after": readonly_after,
            "manifest_changed": readonly_before != readonly_after,
            "content_manifest_changed": readonly_before_content != readonly_after_content,
        },
    )
    builtin_warnings = run_check(builtin, fix=True)
    save_json(
        run_dir / "11-builtin-result.json",
        {"warnings": builtin_warnings, "manifest": manifest(builtin)},
    )

    referenced = set()
    for database in sorted(protected.glob("[0-9][0-9][0-9]/cache.db")):
        shard_root = database.parent
        connection = sqlite3.connect(f"file:{database}?mode=ro", uri=True)
        try:
            referenced.update(
                str((shard_root / row[0]).resolve())
                for row in connection.execute(
                    "SELECT filename FROM Cache WHERE filename IS NOT NULL"
                ).fetchall()
            )
        finally:
            connection.close()

    deleted_val = []
    kept_foreign = []
    for path in sorted(protected.rglob("*")):
        if not path.is_file():
            continue
        resolved = str(path.resolve())
        if path.suffix == ".val" and resolved not in referenced:
            deleted_val.append(path.relative_to(protected).as_posix())
            path.unlink()
        elif path.suffix != ".val" and "cache.db" not in path.name:
            kept_foreign.append(path.relative_to(protected).as_posix())

    save_json(
        run_dir / "12-protected-result.json",
        {
            "deleted_val": deleted_val,
            "kept_foreign": kept_foreign,
            "audit_after": readonly_audit(protected),
            "manifest": manifest(protected),
        },
    )
    save_json(run_dir / "13-after-builtin-manifest.json", manifest(builtin))
    save_json(run_dir / "14-origin-remains-untouched.json", manifest(origin))
    write_report(run_dir)
    print(run_dir)


if __name__ == "__main__":
    main()
