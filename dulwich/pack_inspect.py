# pack_inspect.py -- Command line entry point for bounded pack inspection.
#
# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-or-later
# Dulwich is dual-licensed under the Apache License, Version 2.0 and the GNU
# General Public License as published by the Free Software Foundation; version 2.0
# or (at your option) any later version.

"""Command-line interface for :func:`dulwich.pack.inspect_pack_file`.

Usage::

    python -m dulwich.pack_inspect <pack-file> [--json] [--objects]
                                              [--hash-algo sha1|sha256]

The command prints the independent object-read, checksum and tail-fault
states, the verified byte range and the elapsed time. It exits with status
0 only when the inspected pack is fully valid; a report for a damaged or
partial pack is still printed and exits with status 1.
"""

from __future__ import annotations

import argparse
import sys
from collections.abc import Sequence

from .pack import PackInspectionReport, inspect_pack_file


def build_parser() -> argparse.ArgumentParser:
    """Build the argument parser for the pack inspection command."""
    parser = argparse.ArgumentParser(
        prog="python -m dulwich.pack_inspect",
        description="Quick bounded inspection of a Git pack file.",
    )
    parser.add_argument("pack", help="Path to the .pack file to inspect")
    parser.add_argument(
        "--hash-algo",
        choices=("sha1", "sha256"),
        default="sha1",
        help="Object/checksum hash algorithm used by the pack (default: sha1)",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        dest="as_json",
        help="Print the full structured report as JSON",
    )
    parser.add_argument(
        "--objects",
        action="store_true",
        help="List every confirmed object with offset, type and ID",
    )
    parser.add_argument(
        "--with-ids",
        action="store_true",
        help="Hash object contents and include object IDs in the JSON/report",
    )
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    """Run the pack inspection CLI.

    Args:
        argv: Optional argument list (defaults to ``sys.argv[1:]``).

    Returns:
        Process exit code: 0 for a fully valid pack, 1 for a damaged or
        partial pack, 2 for a usage or file-access error.
    """
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        report: PackInspectionReport = inspect_pack_file(
            args.pack,
            hash_algo=args.hash_algo,
            compute_object_ids=args.objects or args.with_ids or args.as_json,
        )
    except OSError as exc:
        print(f"pack inspection failed: {exc}", file=sys.stderr)
        return 2

    if args.as_json:
        print(report.to_json(indent=2))
    else:
        print(report.format_text(show_objects=args.objects))
    return 0 if report.valid else 1


if __name__ == "__main__":
    raise SystemExit(main())
