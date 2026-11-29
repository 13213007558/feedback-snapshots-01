"""Command line entry point for the safe export gate.

Usage:
    python -m secure_export.cli --manifest POLICY.yaml \\
        --output-dir out configs/services/a.yaml configs/services/b.yaml

Exits 0 only when every source is admitted and published. A rejected source is
reported with located problems and leaves the originals untouched; the process
exits non-zero so CI can block the release.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
from typing import List

from .exporter import export_configuration
from .policy import load_policy


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="secure_export",
        description="Validate and safely export YAML configs against a "
                    "consumer admission manifest.",
    )
    parser.add_argument("sources", nargs="+", help="source YAML files")
    parser.add_argument("--manifest", required=True,
                        help="consumer admission manifest (YAML)")
    parser.add_argument("--output-dir", required=True,
                        help="directory for published artifacts")
    parser.add_argument("--json", action="store_true",
                        help="emit machine-readable JSON reports")
    return parser


def main(argv: List[str] = None) -> int:
    args = build_parser().parse_args(argv)
    with open(args.manifest, "r", encoding="utf-8") as handle:
        policy = load_policy(handle.read())
    os.makedirs(args.output_dir, exist_ok=True)

    all_ok = True
    payload = []
    for source in args.sources:
        destination = os.path.join(args.output_dir, os.path.basename(source))
        result = export_configuration(source, destination, policy)
        payload.append({
            "source": result.source,
            "destination": result.destination,
            "published": result.published,
            "report": result.report.to_dict(),
            "anchor_checks": [
                {"anchor": c.anchor, "alias_count": c.alias_count,
                 "shared_identity_preserved": c.shared_identity_preserved}
                for c in result.anchor_checks
            ],
        })
        if not result.published:
            all_ok = False

    if args.json:
        print(json.dumps(payload, indent=2, ensure_ascii=False))
    else:
        for entry in payload:
            status = "PUBLISHED" if entry["published"] else "REJECTED"
            print(f"[{status}] {entry['source']} -> {entry['destination']}")
            for problem in entry["report"]["problems"]:
                line = problem.get("line")
                col = problem.get("column")
                loc = f":{line}:{col}" if line else ""
                print(f"    {problem['code']}{loc} {problem['message']}")
            for anchor in entry["anchor_checks"]:
                print(f"    anchor {anchor['anchor']}: "
                      f"{anchor['alias_count']} alias(es), "
                      f"shared={anchor['shared_identity_preserved']}")

    return 0 if all_ok else 1


if __name__ == "__main__":  # pragma: no cover
    sys.exit(main())
