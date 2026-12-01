#!/usr/bin/env python3
"""Run the multi-site Mako lookup-scope acceptance scenario.

Runs the full interleaved scenario for both compiled-cache sources
(Mako in-process collection and on-disk ``module_directory`` caches)
and prints an evidence report with the actual resolution trace, file
reads and HTML markers at every template level.

Exit code 0 iff every assertion in every cache mode passes.

Usage:
    .venv/bin/python examples/multisite_template_scope/verify_scenario.py
    .venv/bin/python examples/multisite_template_scope/verify_scenario.py --cache-source disk
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from multisite import run_all  # noqa: E402


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--cache-source",
        choices=("memory", "disk", "both"),
        default="both",
        help="compiled-cache source to exercise (default: both)",
    )
    args = parser.parse_args(argv)
    sources = ("memory", "disk") if args.cache_source == "both" else (args.cache_source,)

    reports = run_all(sources)
    for report in reports:
        print(report.render_text())
        print()

    total_checks = sum(len(r.checks) for r in reports)
    failed = [c for r in reports for c in r.checks if not c.ok]
    print("#" * 78)
    print(
        f"OVERALL: {total_checks - len(failed)}/{total_checks} checks passed "
        f"across {len(reports)} cache source(s): "
        f"{'PASS' if not failed else 'FAIL'}"
    )
    if failed:
        for check in failed:
            print(f"  FAILED: {check.name} -- {check.detail}")
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
