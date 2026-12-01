#!/usr/bin/env python3
# Copyright New York University and the in-toto contributors
# SPDX-License-Identifier: Apache-2.0

"""Marker-only local step program for the in-toto usage-isolation drill.

The program performs exactly one side effect: it writes a small marker file
at the path given by ``--marker``. It does not access the network, does not
read or modify anything else, and is safe to run repeatedly inside the
per-record working directories created by ``run_drill.py``.

With ``--fail`` the marker is still written (the simulated step completes its
local effect) but the process exits with ``--exit-code`` (default 3), so
in-toto records the non-zero return value in the link byproducts while the
drill harness can also exercise hard generator failures separately.
"""

import argparse
import sys
from pathlib import Path


def main(argv=None):
    parser = argparse.ArgumentParser(
        description="Write a local marker file and exit, optionally failing."
    )
    parser.add_argument("--marker", required=True, type=Path,
                        help="path of the marker file to write")
    parser.add_argument("--label", default="marker",
                        help="free-form label embedded in the marker content")
    parser.add_argument("--fail", action="store_true",
                        help="simulate a failing step by returning non-zero")
    parser.add_argument("--exit-code", type=int, default=3,
                        help="exit code used with --fail (default: 3)")
    args = parser.parse_args(argv)

    args.marker.parent.mkdir(parents=True, exist_ok=True)
    marker_content = (
        "in-toto usage-isolation drill marker\n"
        f"label: {args.label}\n"
        "effect: write-local-marker-only\n"
    )
    args.marker.write_text(marker_content, encoding="utf-8")
    print(
        f"[marker_step] wrote marker '{args.marker}' "
        f"label={args.label!r} bytes={len(marker_content)}"
    )

    if args.fail:
        print(
            f"[marker_step] simulated step failure; exiting {args.exit_code}",
            file=sys.stderr,
        )
        return args.exit_code

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
