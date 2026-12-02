"""Command line entry point: ``python -m config_contract check FILE...``.

Prints the explicit path contract and every violation location.  Exits with
status 1 when any checked document violates a contract (or a file cannot be
parsed), so it can be used as a deployment gate.
"""

from __future__ import annotations

import argparse
import dataclasses
import json
import sys
from typing import Sequence

import yaml

from .contract import DEFAULT_CONTRACTS, ContractReport, validate_file


def _print_contracts(contracts: Sequence) -> None:
    print("Path type contract (PyYAML SafeLoader; other dates keep default rules):")
    for contract in contracts:
        print(f"  - {contract.path:<28} must be {contract.expected_name}")


def _print_report(report: ContractReport) -> bool:
    ok = True
    for document in report.documents:
        label = f"{report.source}#document[{document.index}]" if len(report.documents) > 1 else str(report.source)
        if document.ok:
            print(f"OK   {label}")
            continue
        ok = False
        print(f"FAIL {label}: {len(document.violations)} contract violation(s)")
        for violation in document.violations:
            print(f"       - {violation.render(include_document=False)}")
    return ok


def _reports_to_json(reports: Sequence[ContractReport]) -> str:
    payload = []
    for report in reports:
        payload.append(
            {
                "source": report.source,
                "ok": report.ok,
                "documents": [
                    {
                        "index": doc.index,
                        "ok": doc.ok,
                        "violations": [dataclasses.asdict(v) for v in doc.violations],
                    }
                    for doc in report.documents
                ],
            }
        )
    return json.dumps(payload, ensure_ascii=False, indent=2)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="python -m config_contract",
        description="Check YAML config files against explicit path type contracts.",
    )
    sub = parser.add_subparsers(dest="command", required=True)
    check = sub.add_parser("check", help="validate one or more YAML files")
    check.add_argument("files", nargs="+", help="YAML config files (each may contain multiple documents)")
    check.add_argument("--json", action="store_true", help="emit violations as JSON")
    check.add_argument("--quiet", action="store_true", help="only print the JSON/error summary")
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    if args.command != "check":
        return 2

    reports: list[ContractReport] = []
    parse_failed = False
    for path in args.files:
        try:
            reports.append(validate_file(path))
        except (OSError, yaml.YAMLError) as exc:
            parse_failed = True
            print(f"ERROR {path}: {type(exc).__name__}: {exc}", file=sys.stderr)

    if args.json:
        print(_reports_to_json(reports))
    elif not args.quiet:
        _print_contracts(DEFAULT_CONTRACTS)
        print()
        for report in reports:
            _print_report(report)

    if parse_failed or any(not report.ok for report in reports):
        return 1
    if not args.quiet and not args.json:
        print(f"\nAll {len(reports)} file(s) satisfy the path type contract.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
