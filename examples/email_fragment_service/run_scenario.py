#!/usr/bin/env python3
"""Run the email fragment-cache acceptance scenario.

Usage:
    .venv/bin/python examples/email_fragment_service/run_scenario.py \
        [--workdir DIR] [--report-dir DIR] [--no-artifacts]

Exit code 0 iff every acceptance check passes.  The human-readable ledger is
printed to stdout and ``acceptance-report.{json,md}`` are written next to
this script (or to ``--report-dir``).
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from email_fragment.scenario import run_full_scenario  # noqa: E402


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--workdir",
        default=None,
        help="runtime directory for the copied templates and backend state "
        "(default: a fresh directory under $TMPDIR)",
    )
    parser.add_argument(
        "--report-dir",
        default=None,
        help="directory for acceptance-report.json/md (default: this script's dir)",
    )
    parser.add_argument(
        "--no-artifacts",
        action="store_true",
        help="do not write JSON/Markdown report files",
    )
    args = parser.parse_args(argv)

    result = run_full_scenario(
        workdir=args.workdir,
        report_dir=args.report_dir,
        write_artifacts=not args.no_artifacts,
    )
    print(result.console_report)
    if result.json_report_path:
        print(f"机器可读台账: {result.json_report_path}")
        print(f"Markdown 报告: {result.markdown_report_path}")

    failed = result.failed_checks()
    if failed:
        print(f"\n{len(failed)} 项验收未通过:", file=sys.stderr)
        for check in failed:
            print(f"  - {check.name}: {check.detail}", file=sys.stderr)
        return 1
    print("\n验收完成：全部断言通过。")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
