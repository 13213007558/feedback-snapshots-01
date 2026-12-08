"""Fault injectors and source-state probes for the truncate-tail window.

``truncate-tail`` rewrites the source so its last complete frame is left with
only a fraction of its payload (a torn tail).  ``repair-tail`` truncates the
file back to the end of the last CRC-valid frame, which is the standard
append-only log tail recovery before a writer re-appends the segment.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path
from typing import Any

from . import frame as frame_mod


def truncate_tail(source_path: str, fraction: float = 0.35) -> dict[str, Any]:
    """Cut the last frame down to its header plus ``fraction`` of payload."""
    if not 0.0 <= fraction <= 1.0:
        raise ValueError("fraction must be within [0, 1]")
    inspection = frame_mod.inspect_source(source_path)
    if not inspection.frames:
        raise RuntimeError(f"no complete frames in {source_path} to truncate")
    last = inspection.frames[-1]
    keep_payload = int(last.payload_len * fraction)
    new_size = last.start + frame_mod.HEADER_SIZE + keep_payload
    old_size = inspection.size
    os.truncate(source_path, new_size)
    result = {
        "action": "truncate-tail",
        "source": source_path,
        "target_seq": last.seq,
        "target_start": last.start,
        "original_frame_end": last.end,
        "original_size": old_size,
        "fraction": fraction,
        "kept_payload_bytes": keep_payload,
        "new_size": new_size,
        "torn_frame_declared_end": last.end,
    }
    return result


def repair_tail(source_path: str) -> dict[str, Any]:
    """Remove any trailing partial frame by truncating at the last valid end."""
    inspection = frame_mod.inspect_source(source_path)
    target_size = inspection.last_end
    old_size = inspection.size
    if old_size != target_size:
        os.truncate(source_path, target_size)
    return {
        "action": "repair-tail",
        "source": source_path,
        "old_size": old_size,
        "new_size": target_size,
        "last_valid_seq": inspection.last_seq,
        "removed_tail": inspection.tail.to_dict() if inspection.tail else None,
    }


def source_state(source_path: str) -> dict[str, Any]:
    return frame_mod.inspect_source(source_path).to_dict()


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Tail fault injector / source probe")
    sub = parser.add_subparsers(dest="command", required=True)

    truncate = sub.add_parser("truncate-tail")
    truncate.add_argument("--source", required=True)
    truncate.add_argument("--fraction", type=float, default=0.35)

    repair = sub.add_parser("repair-tail")
    repair.add_argument("--source", required=True)

    state = sub.add_parser("state")
    state.add_argument("--source", required=True)
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_arg_parser().parse_args(argv)
    if args.command == "truncate-tail":
        result = truncate_tail(args.source, args.fraction)
    elif args.command == "repair-tail":
        result = repair_tail(args.source)
    else:
        result = source_state(args.source)
    print(json.dumps(result, ensure_ascii=False, indent=2), flush=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
