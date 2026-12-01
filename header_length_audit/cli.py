"""命令行入口：生成夹具 / 审计 pcapng / 连接对照 / 独立验证 / Markdown 渲染。

用法示例（在仓库根目录）::

    .venv/bin/python -m header_length_audit.cli make-fixtures
    .venv/bin/python -m header_length_audit.cli audit \\
        fixtures/ethernet_headlen.pcapng -o reports/ethernet_headlen.report.json
    .venv/bin/python -m header_length_audit.cli verify \\
        fixtures/ethernet_headlen.pcapng reports/ethernet_headlen.report.json \\
        -o reports/verify_ethernet.json
    .venv/bin/python -m header_length_audit.cli compare \\
        reports/ethernet_headlen.report.json reports/linux_sll_headlen.report.json \\
        -o reports/connection_compare.json
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import List, Optional

if __package__ in (None, ""):  # 允许直接 `python header_length_audit/cli.py`
    sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
    __package__ = "header_length_audit"

from header_length_audit.explain import (  # noqa: E402
    audit_file, build_connection_compare, render_markdown,
)
from header_length_audit.make_fixtures import main as make_fixtures_main  # noqa: E402
from header_length_audit.verify import verify_report  # noqa: E402


def _write_json(path: Optional[str], payload: dict) -> None:
    text = json.dumps(payload, ensure_ascii=False, indent=2) + "\n"
    if path:
        out = Path(path)
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(text, encoding="utf-8")
        print(f"wrote {out}")
    else:
        sys.stdout.write(text)


def _cmd_audit(args: argparse.Namespace) -> int:
    report = audit_file(args.capture)
    _write_json(args.output, report)
    if not args.output:
        return 0
    s = report["summary"]
    print(f"audit {Path(args.capture).name}: {s['records_total']} 条记录，"
          f"可纳入头部统计 {s['records_eligible_for_header_stats']}，"
          f"排除 {s['records_excluded']}")
    for rec in report["records"]:
        elig = "INCLUDE" if rec["eligibility"]["include_in_header_expansion_stats"] else "EXCLUDE"
        print(f"  #{rec['record_index']} {elig:7s} {rec['classification']:<24s} "
              f"boundary={rec['final_readable_boundary']['offset']:>3} "
              f"cap/pkt={rec['lengths']['captured_len']}/{rec['lengths']['declared_wire_len']} "
              f"{rec['timestamp']['utc']} iface=#{rec['interface']['interface_id']}")
    if args.markdown:
        md_path = Path(args.markdown)
        md_path.parent.mkdir(parents=True, exist_ok=True)
        md_path.write_text(render_markdown(report), encoding="utf-8")
        print(f"wrote {md_path}")
    return 0


def _cmd_verify(args: argparse.Namespace) -> int:
    result = verify_report(args.capture, args.report)
    _write_json(args.output, result)
    if args.output:
        print(f"verify {Path(args.capture).name}: ok={result['ok']} "
              f"{result['summary']['records_verified']}/{result['summary']['records_total']}")
        for rr in result["record_results"]:
            print(f"  #{rr['record_index']} {'PASS' if rr['ok'] else 'FAIL'} "
                  f"boundary={rr['recomputed_final_boundary']} "
                  f"cut={rr['recomputed_cut']}")
            for mismatch in rr["mismatches"]:
                print(f"      - {mismatch}")
    return 0 if result["ok"] else 1


def _cmd_compare(args: argparse.Namespace) -> int:
    reports = [json.loads(Path(p).read_text(encoding="utf-8")) for p in args.reports]
    compare = build_connection_compare(reports)
    _write_json(args.output, compare)
    if args.output:
        for conn in compare["connections"]:
            print(f"connection {conn['tuple']}")
            print(f"  captures={conn['captures']} cross_link={conn['cross_link_control']} "
                  f"eligible_obs={conn['eligible_observation_count']}")
            print(f"  proven lengths L2/L3/L4 = {conn['proven_header_lengths']} "
                  f"inner_consistent={conn['inner_header_length_consistent_across_links']}")
    return 0


def _cmd_md(args: argparse.Namespace) -> int:
    report = json.loads(Path(args.report).read_text(encoding="utf-8"))
    text = render_markdown(report)
    if args.output:
        Path(args.output).write_text(text, encoding="utf-8")
        print(f"wrote {args.output}")
    else:
        sys.stdout.write(text)
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="header_length_audit",
        description="pcapng 按记录头部长度解释与离线对照工具")
    sub = parser.add_subparsers(dest="command", required=True)

    p_fix = sub.add_parser("make-fixtures", help="用 dpkt 生成 Ethernet/SLL 三态对照夹具")
    p_fix.add_argument("--out", default=None)
    p_fix.set_defaults(func=lambda a: make_fixtures_main(["--out", a.out] if a.out else []))

    p_audit = sub.add_parser("audit", help="审计单个 pcapng，输出按记录长度解释 JSON")
    p_audit.add_argument("capture")
    p_audit.add_argument("-o", "--output", help="JSON 报告输出路径（缺省打印到 stdout）")
    p_audit.add_argument("--markdown", help="同时输出中文 Markdown 报告到该路径")
    p_audit.set_defaults(func=_cmd_audit)

    p_verify = sub.add_parser("verify", help="从原始捕获独立重算并核对报告")
    p_verify.add_argument("capture")
    p_verify.add_argument("report")
    p_verify.add_argument("-o", "--output")
    p_verify.set_defaults(func=_cmd_verify)

    p_compare = sub.add_parser("compare", help="汇总多份报告的相同连接头部长度对照")
    p_compare.add_argument("reports", nargs="+")
    p_compare.add_argument("-o", "--output")
    p_compare.set_defaults(func=_cmd_compare)

    p_md = sub.add_parser("md", help="把审计 JSON 渲染为 Markdown")
    p_md.add_argument("report")
    p_md.add_argument("-o", "--output")
    p_md.set_defaults(func=_cmd_md)
    return parser


def main(argv: Optional[List[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())
