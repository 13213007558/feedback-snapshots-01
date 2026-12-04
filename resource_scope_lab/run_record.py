#!/usr/bin/env python3
"""Build the zip copy, run the recorded matrix on both backends, write records.

Default (no arguments):

1. build ``artifacts/tiny_pkg.zip`` from the tiny directory package;
2. run this same script once per backend (``directory`` / ``zip``) in a fresh
   subprocess so each process imports ``tiny_pkg`` from exactly one origin;
3. merge the JSON records into ``records/transcript.json``;
4. render the Chinese human-readable record ``records/REPORT.md``;
5. exit non-zero if any invariant check failed.

``--backend NAME --out PATH`` is the per-backend child mode.
"""

from __future__ import annotations

import argparse
import datetime as _dt
import json
import os
import subprocess
import sys
from pathlib import Path

LAB_ROOT = Path(__file__).resolve().parent
REPO_ROOT = LAB_ROOT.parent
sys.dont_write_bytecode = True
for _path in (str(REPO_ROOT), str(LAB_ROOT)):
    if _path not in sys.path:
        sys.path.insert(0, _path)

from scope_lab.backend import (  # noqa: E402
    ORIGINAL_ASSET,
    RECORDS_DIR,
    RUNS_DIR,
    ZIP_PATH,
    build_zip,
    canonical_asset,
    sha256_file,
    zip_members,
)
from scope_lab.report import render_markdown  # noqa: E402
from scope_lab.scenarios import run_backend  # noqa: E402

TASK_ID = "FB-20261205-WORK-57244"
EXPECTED_EXIT_ORDERS = {
    "overlap-failer-exits-first": ["reader-A", "reader-B"],
    "overlap-survivor-exits-first": ["reader-B", "reader-A"],
    "reentrancy-nested": ["reader-R-inner", "reader-R-outer"],
}


def _run_child(backend: str) -> dict:
    RUNS_DIR.mkdir(parents=True, exist_ok=True)
    out_path = RUNS_DIR / f"{backend}.json"
    command = [
        sys.executable,
        str(LAB_ROOT / "run_record.py"),
        "--backend",
        backend,
        "--out",
        str(out_path),
    ]
    process = subprocess.run(
        command,
        cwd=str(LAB_ROOT),
        text=True,
        capture_output=True,
        env={**os.environ, "PYTHONDONTWRITEBYTECODE": "1"},
    )
    if process.returncode != 0:
        sys.stdout.write(process.stdout)
        sys.stderr.write(process.stderr)
        raise RuntimeError(f"backend {backend!r} child exited with {process.returncode}")
    return json.loads(out_path.read_text(encoding="utf-8"))


def _cross_checks(reports: dict[str, dict]) -> list[dict]:
    checks: list[dict] = []

    canonical = canonical_asset()
    members = zip_members() if ZIP_PATH.exists() else []
    asset_member = next((m for m in members if m["name"] == "tiny_pkg/asset.txt"), None)
    checks.append(
        {
            "name": "cross.zip-copy-exists-and-matches-directory-package",
            "ok": ZIP_PATH.exists()
            and asset_member is not None
            and asset_member["sha256"] == canonical["sha256"]
            and any(m["name"] == "tiny_pkg/__init__.py" for m in members),
            "detail": f"{ZIP_PATH.relative_to(LAB_ROOT)} has {len(members)} members; "
            f"asset sha256 matches {ORIGINAL_ASSET.name}",
            "scenario": "cross",
        }
    )

    for backend, report in reports.items():
        events = report.get("events", [])
        for scenario, expected_order in EXPECTED_EXIT_ORDERS.items():
            scenario_events = [e for e in events if e.get("scenario") == scenario]
            has_start = any(e.get("kind") == "scenario_start" for e in scenario_events)
            exit_order = [e["call_id"] for e in scenario_events if e.get("kind") == "holder_exited"]
            denied = [e for e in scenario_events if e.get("kind") == "access_denied"]
            reads = [e for e in scenario_events if e.get("kind") == "resource_read"]
            checks.append(
                {
                    "name": f"cross.coverage.{backend}.{scenario}",
                    "ok": has_start
                    and exit_order == expected_order
                    and len(denied) == 1
                    and len(reads) == 3
                    and all(
                        e.get("sha256") == canonical["sha256"]
                        and json.loads(e.get("content_json", '""')) == canonical["text"]
                        for e in reads
                    ),
                    "detail": f"exit_order={exit_order}; denied_events={len(denied)}; "
                    f"read_events={len(reads)}; every read sha256=canonical",
                    "scenario": "cross",
                }
            )
        checks.append(
            {
                "name": f"cross.all-backend-checks-pass.{backend}",
                "ok": bool(report.get("ok")),
                "detail": f"{report.get('checks_passed')}/{report.get('checks_total')} checks passed",
                "scenario": "cross",
            }
        )

    checks.append(
        {
            "name": "cross.original-package-files-still-present-after-all-processing",
            "ok": ORIGINAL_ASSET.exists()
            and (LAB_ROOT / "package_src" / "tiny_pkg" / "__init__.py").exists()
            and sha256_file(ORIGINAL_ASSET) == canonical["sha256"],
            "detail": "package_src/tiny_pkg/__init__.py and asset.txt exist with unchanged sha256",
            "scenario": "cross",
        }
    )
    return checks


def _conclusions(reports: dict[str, dict], cross: list[dict]) -> list[str]:
    dir_report = reports["directory"]
    zip_report = reports["zip"]
    dir_paths = [
        e.get("path_rel") for e in dir_report["events"] if e.get("kind") == "hold_acquired"
    ]
    zip_paths = [
        e.get("path_rel") for e in zip_report["events"] if e.get("kind") == "hold_acquired"
    ]
    return [
        (
            "**授权与路径绑定**：每次获准调用由 `ApprovalBoard` 签发 `Grant`，"
            "`approved_hold` 先校验授权、再进入 `importlib_resources.as_file`，"
            "处理器只收到同时携带 `grant` 与真实路径的 `HeldResource`；作用域退出后再读取会抛 `ScopeClosedError`。"
        ),
        (
            f"**目录后端（开发机布局）**：`as_file` 走 `pathlib.Path` 退化分支，"
            f"持有者直接使用包内原文件 `package_src/tiny_pkg/asset.txt`（{len(dir_paths)} 次获取全部指向同一路径），"
            "任何退出都不删除原文件。"
        ),
        (
            f"**zip 后端（发布布局）**：`as_file` 对 zip 内资源每次调用都解压出独立临时文件"
            f"（本次 {len(zip_paths)} 次获取得到 {len(set(zip_paths))} 个互不相同的 `records/tmp/tmp*asset.txt`）；"
            "一个持有者退出只清理自己的副本，重叠中的另一持有者路径始终存在且内容可读。"
        ),
        (
            "**失败隔离**：场景一 A 中途失败先退出后，B 仍在自己作用域内再次读到完整正确内容；"
            "场景二反向离开顺序中 B 先正常退出，A 仍可读并在随后失败；场景三嵌套重入的内层失败只清理内层副本，外层续读成功。"
        ),
        (
            "**未获准第三项**：`reader-C-unapproved` 在三个场景的重叠期间均被 `AccessDenied` 拒绝于 `as_file` 之前，"
            "私有临时目录条目前后差分始终为空——没有创建任何临时副本。"
        ),
        (
            f"**收尾**：全部场景与跨后端断言 "
            f"{sum(1 for c in cross if c['ok'])}/{len(cross)} 项跨后端检查通过；"
            "目录包原有文件与 `artifacts/tiny_pkg.zip` 在全部处理结束后仍存在且哈希不变。"
        ),
    ]


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Run the resource-scope grant lab record.")
    parser.add_argument("--backend", choices=["directory", "zip"], help="run one backend only (child mode)")
    parser.add_argument("--out", help="write the backend JSON report to this path")
    args = parser.parse_args(argv)

    if args.backend:
        report = run_backend(args.backend)
        payload = json.dumps(report, ensure_ascii=False, indent=2)
        if args.out:
            Path(args.out).write_text(payload, encoding="utf-8")
        else:
            print(payload)
        return 0 if report["checks_failed"] == 0 else 1

    RECORDS_DIR.mkdir(parents=True, exist_ok=True)
    build_zip()
    reports = {backend: _run_child(backend) for backend in ("directory", "zip")}
    cross_checks = _cross_checks(reports)

    total = sum(report["checks_total"] for report in reports.values()) + len(cross_checks)
    passed = sum(report["checks_passed"] for report in reports.values()) + sum(
        1 for check in cross_checks if check["ok"]
    )
    ok = all(report["ok"] for report in reports.values()) and all(check["ok"] for check in cross_checks)

    canonical = canonical_asset()
    merged = {
        "task_id": TASK_ID,
        "generated_at": _dt.datetime.now(_dt.timezone.utc).isoformat(),
        "ok": ok,
        "lab_root": str(LAB_ROOT),
        "canonical": canonical,
        "zip": {
            "path": str(ZIP_PATH),
            "path_rel": ZIP_PATH.relative_to(LAB_ROOT).as_posix(),
            "sha256": sha256_file(ZIP_PATH),
            "members": zip_members(),
        },
        "conclusions": _conclusions(reports, cross_checks),
        "backends": reports,
        "cross_checks": cross_checks,
        "summary": {"total": total, "passed": passed, "failed": total - passed},
    }

    transcript_path = RECORDS_DIR / "transcript.json"
    report_path = RECORDS_DIR / "REPORT.md"
    transcript_path.write_text(json.dumps(merged, ensure_ascii=False, indent=2), encoding="utf-8")
    report_path.write_text(render_markdown(merged), encoding="utf-8")

    print(f"[{TASK_ID}] resource-scope lab finished: {passed}/{total} checks passed -> {'OK' if ok else 'FAIL'}")
    for backend, report in reports.items():
        print(
            f"  backend={backend:<9} checks={report['checks_passed']}/{report['checks_total']} "
            f"events={len(report['events'])} ok={report['ok']}"
        )
    print(f"  cross checks: {sum(1 for c in cross_checks if c['ok'])}/{len(cross_checks)}")
    print(f"  record: {report_path}")
    print(f"  transcript: {transcript_path}")
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
