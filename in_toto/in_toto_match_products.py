# Copyright New York University and the in-toto contributors
# SPDX-License-Identifier: Apache-2.0

"""CLI to check local artifacts."""

import argparse
import json
import logging
import sys

from in_toto.common_args import (
    BASE_PATH_ARGS,
    BASE_PATH_KWARGS,
    LSTRIP_PATHS_ARGS,
    LSTRIP_PATHS_KWARGS,
    VERBOSE_ARGS,
    VERBOSE_KWARGS,
    sort_action_groups,
    title_case_action_groups,
)
from in_toto.models.metadata import Metadata
from in_toto.runlib import in_toto_match_products as match_products

LOG = logging.getLogger(__name__)


def create_parser():
    """Create parser."""
    parser = argparse.ArgumentParser(
        formatter_class=argparse.RawDescriptionHelpFormatter,
        description="Check if local artifacts match products in passed link.",
    )
    required = parser.add_argument_group("required named arguments")
    required.add_argument(
        "-l",
        "--link",
        type=str,
        required=True,
        metavar="<path>",
        help="path to link metadata file.",
    )
    parser.add_argument(
        "-p",
        "--paths",
        type=str,
        required=False,
        nargs="+",
        metavar="<path>",
        help="file or directory paths to local artifacts. Default is CWD.",
    )

    parser.add_argument(
        "-e",
        "--exclude",
        required=False,
        metavar="<pattern>",
        nargs="+",
        help="gitignore-style patterns to exclude artifacts from matching.",
    )

    parser.add_argument(
        "--json",
        dest="json",
        action="store_true",
        help="print a machine-readable report of read and unread artifacts.",
    )

    parser.add_argument(*BASE_PATH_ARGS, **BASE_PATH_KWARGS)
    parser.add_argument(*LSTRIP_PATHS_ARGS, **LSTRIP_PATHS_KWARGS)
    parser.add_argument(*VERBOSE_ARGS, **VERBOSE_KWARGS)

    title_case_action_groups(parser)
    sort_action_groups(parser)

    return parser


def _normalize_report(result):
    """Return report for a match result, including plain three-way results."""
    only_products, not_in_products, differ = result
    report = getattr(result, "report", None)

    if report is not None:
        return report

    return {
        "read": [],
        "read_paths": {},
        "not_read": [],
        "not_read_reasons": {},
        "missing": sorted(only_products),
        "differ": sorted(differ),
        "not_in_products": sorted(not_in_products),
    }


def _failed(report):
    """Return True if the scoped check has findings that must not pass.

    Products outside the selected paths, or excluded on purpose, are reported
    but do not make an otherwise scoped check fail.
    """
    return bool(
        report["missing"] or report["differ"] or report["not_in_products"]
    )


def _print_report(report):
    """Print human-readable report."""
    for name in report["read"]:
        print(f"Read: {name} ({report['read_paths'][name]})")

    for name in report["not_read"]:
        print(f"Not read: {name} ({report['not_read_reasons'][name]})")

    for name in report["missing"]:
        print(f"Missing: {name}")

    for name in report["not_in_products"]:
        print(f"Not in products: {name}")

    for name in report["differ"]:
        print(f"Hashes differ: {name}")


def main():
    """CLI."""
    parser = create_parser()
    args = parser.parse_args()

    metadata = Metadata.load(args.link)
    kwargs = {
        "paths": args.paths,
        "exclude_patterns": args.exclude,
        "lstrip_paths": args.lstrip_paths,
    }
    if args.base_path is not None:
        kwargs["base_path"] = args.base_path

    report = _normalize_report(match_products(metadata.signed, **kwargs))
    failed = _failed(report)

    if args.json:
        print(json.dumps(report, indent=2, sort_keys=True))

    if args.verbose:
        if failed:
            print("Local artifacts don't match products in passed link.")
        else:
            print("Local artifacts match products in passed link.")
        _print_report(report)

    sys.exit(1 if failed else 0)
