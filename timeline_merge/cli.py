"""命令行入口：``build`` / ``reopen`` / ``ui``。

示例（仓库根目录）::

    .venv/bin/python -m timeline_merge.cli build
    .venv/bin/python -m timeline_merge.cli reopen --check
    .venv/bin/python -m timeline_merge.cli ui
"""

from __future__ import annotations

import argparse
import sys
from typing import Sequence

from .checklist import build_checklist, check_verdict, render_markdown, verify_checklist
from .engine import convert_record
from .evidence import DEFAULT_CHECKLIST_DIR, DEFAULT_EVIDENCE, load_evidence


def _cmd_build(args: argparse.Namespace) -> int:
    json_path, md_path, report = build_checklist(args.evidence, args.out)
    print(f"checklist JSON : {json_path}")
    print(f"checklist MD   : {md_path}")
    print(f"all verified   : {report['all_verified']}")
    for check in report["checks"]:
        print(f"  [{'PASS' if check['verified'] else 'FAIL'}] {check['id']} {check['title']} -> {check_verdict(check)}")
    return 0 if report["all_verified"] else 1


def _cmd_reopen(args: argparse.Namespace) -> int:
    ok, diffs, fresh = verify_checklist(args.checklist, args.evidence)
    print(f"reopen: {args.checklist}")
    for check in fresh["checks"]:
        print(f"  [{'PASS' if check['verified'] else 'FAIL'}] {check['id']} -> {check_verdict(check)}")
    if ok:
        print("recompute match: 已存清单与从证据/plist 重算的结果逐字段一致，结论与原单位均可重算。")
        print("\n" + render_markdown(fresh))
        return 0
    print("recompute mismatch:")
    for diff in diffs[:50]:
        print(f"  - {diff}")
    return 1 if args.check else 0


def _cmd_ui(args: argparse.Namespace) -> int:
    evidence = load_evidence(args.evidence)
    print("界面层 datetime 视图（直接使用 dissect.util 入口返回的 aware datetime）")
    print(f"{'ID':<8} {'format':<9} {'ui datetime (UTC)':<28} {'raw':<22} entry")
    for record in evidence["records"]:
        conversion = convert_record(record)
        dt = conversion["ui_datetime"]
        print(
            f"{record['id']:<8} {record['format']:<9} {dt.isoformat():<28} "
            f"{conversion['raw_repr']:<22} {record['entry']}"
        )
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="python -m timeline_merge.cli",
        description="两条调查时间线合并前的 NSDate/FILETIME 可复算原型",
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    build_parser_cmd = subparsers.add_parser("build", help="从证据生成审阅清单 JSON+Markdown")
    build_parser_cmd.add_argument("--evidence", default=str(DEFAULT_EVIDENCE), help="evidence.json 路径")
    build_parser_cmd.add_argument("--out", default=str(DEFAULT_CHECKLIST_DIR), help="清单输出目录")
    build_parser_cmd.set_defaults(func=_cmd_build)

    reopen_parser = subparsers.add_parser("reopen", help="重开清单并从证据重算比对")
    reopen_parser.add_argument(
        "--checklist", default=str(DEFAULT_CHECKLIST_DIR / "checklist.json"), help="已存 checklist.json"
    )
    reopen_parser.add_argument("--evidence", default=str(DEFAULT_EVIDENCE), help="evidence.json 路径")
    reopen_parser.add_argument("--check", action="store_true", help="重算不一致时以退出码 1 失败")
    reopen_parser.set_defaults(func=_cmd_reopen)

    ui_parser = subparsers.add_parser("ui", help="打印界面层 datetime 视图")
    ui_parser.add_argument("--evidence", default=str(DEFAULT_EVIDENCE), help="evidence.json 路径")
    ui_parser.set_defaults(func=_cmd_ui)
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    return int(args.func(args))


if __name__ == "__main__":
    sys.exit(main())
