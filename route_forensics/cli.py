"""Command-line entry point for local route/documentation forensics.

Run from the repository root with the project virtualenv::

    python -m route_forensics            # human-readable reconciliation report
    python -m route_forensics --json     # machine-readable rows
    python -m route_forensics --find     # non-zero exit if any gap is present
"""

import argparse
import json
import sys

from .audit import (
    DECLARATION_LOST,
    INTENTIONAL,
    UNMOUNTED,
    build_lookup_index,
    collect_findings,
    render_report,
    summarize,
)
from .demo_app import create_app

GAP_STATUSES = (INTENTIONAL, DECLARATION_LOST, UNMOUNTED)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Reconcile live Flask routes against the generated OpenAPI doc.",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="Emit every finding as a JSON array instead of a text table.",
    )
    parser.add_argument(
        "--find",
        action="store_true",
        help="Exit non-zero when any intentional/lost/unmounted gap is found.",
    )
    parser.add_argument(
        "--lookup",
        metavar="PATH:METHOD",
        help="Resolve a single prefix+method back to its real route and verdict.",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    app = create_app()
    findings = collect_findings(app)

    if args.lookup:
        path, _, method = args.lookup.partition(":")
        index = build_lookup_index(findings)
        finding = index.get((path, method.lower()))
        if finding is None:
            print(f"No finding for {path} {method.upper()}", file=sys.stderr)
            return 2
        print(json.dumps(finding.to_dict(), indent=2, sort_keys=True))
        return 0

    if args.json:
        print(json.dumps([f.to_dict() for f in findings], indent=2, sort_keys=True))
    else:
        print(render_report(findings))

    gaps = [f for f in findings if f.status in GAP_STATUSES]
    print(f"\n{len(gaps)} gap(s); counts={summarize(findings)}", file=sys.stderr)
    return 1 if args.find and gaps else 0


if __name__ == "__main__":
    raise SystemExit(main())
