#!/usr/bin/env python3
# Purpose: Freeze an explicit field scope from one EVTX record into an
#   offline, provenance-marked event summary.  Freezing happens inside the
#   Evtx context; the rendered report is printed (and/or the JSON summary
#   is written) only after the context and its mmap have been closed, so the
#   tool demonstrates that the frozen summary no longer depends on the
#   closed mapping.
#
#   Usage:
#     python -m evtx_scripts.evtx_freeze_summary /path/to/log.evtx \
#         --record 1 --fields EventID,Channel,Computer,Data:UtcTime
import sys
import argparse

import Evtx.Evtx as evtx
import Evtx.summary as frozen

DEFAULT_FIELDS = [
    "EventRecordID",
    "EventID",
    "Channel",
    "Computer",
    "Provider@Name",
    "TimeCreated@SystemTime",
]


def parse_fields(text):
    return [item.strip() for item in text.split(",") if item.strip()]


def main(argv=None):
    parser = argparse.ArgumentParser(
        description="Freeze selected EVTX event fields into an offline summary "
        "that records the actual source file and record location, and keeps "
        "read / missing / unverified field states."
    )
    parser.add_argument("evtx", type=str, help="Path to the Windows EVTX file")
    parser.add_argument(
        "--record",
        type=int,
        default=None,
        help="Record number to freeze (default: the first record in the file)",
    )
    parser.add_argument(
        "--fields",
        type=str,
        default=",".join(DEFAULT_FIELDS),
        help="Comma-separated field selectors, e.g. EventID,Channel,Provider@Name,Data:UtcTime "
        "(default: %(default)s)",
    )
    parser.add_argument("--label", type=str, default=None, help="Optional label for the summary")
    parser.add_argument("--json", action="store_true", help="Print the frozen summary as JSON")
    parser.add_argument(
        "--output",
        "-o",
        type=str,
        default=None,
        help="Write the frozen JSON summary to this file (offline artifact)",
    )
    args = parser.parse_args(argv)

    fields = parse_fields(args.fields)
    if not fields:
        parser.error("at least one --fields selector is required")

    with evtx.Evtx(args.evtx) as log:
        record_num = args.record
        if record_num is None:
            first_record = next(log.records(), None)
            if first_record is None:
                print("no records found in {}".format(args.evtx), file=sys.stderr)
                return 2
            record_num = first_record.record_num()
        summary = frozen.freeze_evtx_record(log, record_num, fields, label=args.label)

    # The Evtx context (and mmap) is closed here; everything below uses only
    # the detached frozen summary.
    if args.output:
        summary.save_json(args.output)
        print("wrote frozen summary to {}".format(args.output), file=sys.stderr)

    if args.json:
        print(summary.to_json())
    else:
        print(summary.render())

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
