#!/usr/bin/env python3
"""Local, controlled demonstration of the registry work-order value view.

The script builds a tiny real REGF hive with:

* one ordinary ``REG_SZ`` string (``PlainString``) that decodes normally;
* one value that needs segmented reading (``SegmentedMulti``): a
  ``REG_MULTI_SZ`` stored through a ``db`` BigData cell and two segment
  cells. Its concatenated bytes contain a lone UTF-16 surrogate, so the
  interpretation fails with a stable ``UnicodeDecodeError`` *after* the
  cells are joined.

It then runs :class:`dissect.regf.WorkOrderView` over the branch and writes,
into the output directory:

* ``workorder-ticket.txt`` -- the outbound work-order text using only the
  approved vocabulary (registered types, public branch/location codes and
  failure stages);
* ``workorder-public-tickets.json`` -- the same tickets as structured JSON;
* ``workorder-internal-report.json`` -- the internal investigation record
  with full content, exception text and the real cell/file locations read;
* ``controlled-workorder.regf`` -- the original hive used for the run, so
  the failure location can be re-checked from the raw material.

Run:

    .venv/bin/python examples/workorder_demo.py
    .venv/bin/python examples/workorder_demo.py --out /tmp/wo-demo
"""

from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from dissect.regf import (  # noqa: E402
    BranchRegistry,
    RecordingBinaryIO,
    RegistryHive,
    WorkOrderView,
    jsonable,
)
from dissect.regf.workorder_fixture import (  # noqa: E402
    BRANCH_CODENAME,
    HIVE_FILENAME,
    KEY_PATH,
    SEGMENTED_VALUE_NAME,
    build_controlled_hive,
)


def _write_json(path: Path, payload: Any) -> None:
    path.write_text(
        json.dumps(payload, indent=2, ensure_ascii=False, default=jsonable) + "\n",
        encoding="utf-8",
    )


def _verify_raw_locations(hive_path: Path, record: Any) -> list[str]:
    """Re-read the cited cell size fields straight from the original file."""
    lines: list[str] = []
    with hive_path.open("rb") as raw:
        for location in record.locations:
            if location.file_offset is None or location.role not in {
                "value_cell",
                "big_data_cell",
                "segment_cell",
                "data_cell",
            }:
                continue
            raw.seek(location.file_offset)
            size_bytes = raw.read(4)
            if len(size_bytes) < 4:
                lines.append(f"  {location.role}@{location.file_offset:#x}: short size read")
                continue
            signed_size = int.from_bytes(size_bytes, "little", signed=True)
            payload_head = raw.read(8)
            expected_sig = location.signature.encode() if location.signature else None
            sig_note = ""
            if expected_sig is not None:
                sig_note = f" signature={payload_head[:2]!r} expected={expected_sig!r}"
            lines.append(
                f"  {location.role:<20} cell={location.cell_offset:#08x} "
                f"file={location.file_offset:#07x} cell_size={signed_size}{sig_note} "
                f"observed={location.observed}"
            )
    return lines


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument(
        "--out",
        default=os.environ.get("WORKORDER_DEMO_OUT", "workorder_demo_out"),
        help="Directory for tickets, internal report and the generated hive (default: %(default)s)",
    )
    parser.add_argument(
        "--hive",
        default=None,
        help="Path for the generated hive (default: <out>/controlled-workorder.regf)",
    )
    args = parser.parse_args(argv)

    out_dir = Path(args.out)
    out_dir.mkdir(parents=True, exist_ok=True)
    hive_path = Path(args.hive) if args.hive else out_dir / "controlled-workorder.regf"

    spec = build_controlled_hive(hive_path)

    with RecordingBinaryIO(hive_path.open("rb")) as recording_fh:
        hive = RegistryHive(recording_fh)
        branches = BranchRegistry({(spec.hive_filename, spec.key_path): spec.branch_codename})
        view = WorkOrderView(hive, branches=branches)
        key = hive.open(spec.key_path)
        records = view.read_key(key)

    ticket_text = "\n\n".join(record.ticket.render_text() for record in records) + "\n"
    public_tickets = [record.ticket.to_public_dict() for record in records]
    internal_report = view.ledger.internal_report()

    ticket_path = out_dir / "workorder-ticket.txt"
    public_path = out_dir / "workorder-public-tickets.json"
    internal_path = out_dir / "workorder-internal-report.json"
    ticket_path.write_text(ticket_text, encoding="utf-8")
    _write_json(public_path, public_tickets)
    _write_json(internal_path, internal_report)

    print("=== Registry investigation work-order demo ===")
    print(f"original hive (raw material): {hive_path} ({hive_path.stat().st_size} bytes)")
    print(f"hive filename header         : {HIVE_FILENAME}")
    print(f"investigation branch path   : {KEY_PATH} -> public codename {BRANCH_CODENAME}")
    print()
    print("--- outbound work-order tickets (approved vocabulary only) ---")
    for record in records:
        print(record.ticket.render_text())
        print()

    print("--- shared-result / correlation reconciliation (internal) ---")
    for record in records:
        source_value = record.value_object
        type_label = record.type_name or f"UNREGISTERED(0x{record.type_id:x})"
        if record.status == "DECODE_FAILED":
            replay_text = None
            replay_type = None
            try:
                source_value.value  # type: ignore[union-attr]
            except Exception as replay_exc:  # The controlled failure is expected here.
                replay_type = type(replay_exc).__name__
                replay_text = str(replay_exc)
            correlation_ok = replay_type == record.error_type and replay_text == record.error_text
            print(
                f"{record.access_id}  name={record.value_name:<16} type={type_label:<24} "
                f"status={record.status:<13} error_text_matches_internal_replay={correlation_ok}"
            )
        else:
            shared_same = source_value is not None and record.result is getattr(source_value, "__dict__", {}).get(
                "value"
            )
            print(
                f"{record.access_id}  name={record.value_name:<16} type={type_label:<24} "
                f"status={record.status:<13} shared_result_identity={shared_same}"
            )

    failed = [record for record in records if record.status == "DECODE_FAILED"]
    print()
    print("--- controlled interpretation failure ---")
    assert len(failed) == 1, f"expected exactly one failed access, got {len(failed)}"
    failure = failed[0]
    assert failure.value_name == SEGMENTED_VALUE_NAME
    print(f"access_id      : {failure.access_id}")
    print(f"value          : {failure.value_name} (type {failure.type_name}, type id 0x{failure.type_id:x})")
    print(f"failure stage  : {failure.failure_stage}")
    print(f"exception type : {failure.error_type}")
    print(f"exception text : {failure.error_text}")
    print(f"assembled bytes: {len(failure.raw_data or b'')} bytes from {failure.segment_count} segment cells")
    print("cited locations re-read from the original file:")
    for line in _verify_raw_locations(hive_path, failure):
        print(line)

    unknown = view.ledger.find(value_name="UnknownType")
    assert unknown is not None and unknown.status == "UNKNOWN_TYPE"
    print()
    print(
        f"unknown-type control: {unknown.access_id} status={unknown.status} "
        f"(type id 0x{unknown.type_id:x} is not in the registered catalog; raw bytes retained internally)"
    )

    print()
    print("--- artifacts written ---")
    for path in (ticket_path, public_path, internal_path, hive_path):
        print(f"  {path}")

    print()
    print("Demo completed: the controlled failure is captured on the internal record;")
    print("the outbound ticket carries only the approved stage and location codename.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
