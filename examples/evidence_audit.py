"""Demonstrate the optional cell-access evidence trail of ``dissect.regf``.

The scenario mirrors an audit review:

1. A counting in-memory file backs the first hive.  Review one enumerates the
   root keys, so the cells that are physically read are recorded.
2. Review two looks the same key up by name (and queries a missing subkey).
   The evidence should show cache-served cells and the index blocks scanned,
   with no new physical reads for the warm cache.
3. A second, normal hive (the shipped ``FastLeaf.gz`` sample) contains the same
   key names at the same offsets; its evidence is attributed to its own source.

Run with the project virtualenv from the repository root::

    .venv/bin/python examples/evidence_audit.py
    .venv/bin/python examples/evidence_audit.py /path/to/SYSTEM
"""

from __future__ import annotations

import gzip
import sys
from pathlib import Path
from typing import BinaryIO

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from dissect.regf import CountingFile, EvidenceTracer, RegistryHive  # noqa: E402
from dissect.regf.exceptions import RegistryKeyNotFoundError  # noqa: E402

DEFAULT_HIVE = REPO_ROOT / "tests" / "_data" / "FastLeaf.gz"
TARGET_NAME = "Администратор"
MISSING_NAME = "AuditDoesNotExist"


def print_cell_events(title: str, events: list) -> None:
    print(f"\n  {title} ({len(events)})")
    for event in events:
        name = f" name={event.name!r}" if event.name else ""
        print(
            f"    seq={event.seq:>2} {event.kind:<13} "
            f"offset=0x{event.offset:<6x} category={event.category:<8} "
            f"kind={event.cell_kind:<10} sig={event.signature.hex()}{name}"
        )


def print_lookups(session: object) -> None:
    print(f"\n  Lookups ({len(session.lookups)})")
    for lookup in session.lookups:
        target = "-"
        if lookup.target is not None:
            target = f"{lookup.target.category}:{lookup.target.kind}@0x{lookup.target.offset:x}"
        print(
            f"    [{lookup.status:<9}] {lookup.lookup_kind} {lookup.name!r} served={lookup.served_from} target={target}"
        )
        for scan in lookup.scans:
            entries = ",".join(f"0x{offset:x}" for offset in scan.entry_offsets)
            matched = f"0x{scan.matched_offset:x}" if scan.matched_offset is not None else "none"
            print(
                f"        scanned index {scan.index.kind}@0x{scan.index.offset:x} entries=[{entries}] matched={matched}"
            )
        if lookup.error:
            print(f"        error: {lookup.error}")


def audit_counting_hive(image: bytes, source: str, target_name: str) -> tuple[CountingFile, object, object]:
    counter = CountingFile(image, name=source)
    tracer = EvidenceTracer(source=source)

    with tracer.session("review-1-enumerate") as review_enum:
        hive = RegistryHive(counter, source=source, evidence=tracer)
        root = hive.root()
        enumerated = [key.name for key in root.subkeys()]
        print(f"[hive A] {source}: enumerated {enumerated}")

    print_cell_events("Review 1 - cells physically read from the original", review_enum.reads)

    calls_before_lookup = counter.read_calls
    bytes_before_lookup = counter.bytes_read
    with hive.evidence_session("review-2-by-name") as review_lookup:
        target = root.subkey(target_name)
        print(f"\n[hive A] review 2 resolved {target.name!r} at cell offset 0x{target.offset:x}")
        root.subkey(target_name)  # repeated query -> KeyNode name cache
        try:
            root.subkey(MISSING_NAME)
        except RegistryKeyNotFoundError:
            print(f"[hive A] missing subkey {MISSING_NAME!r} correctly raised RegistryKeyNotFoundError")

    print_cell_events("Review 2 - cells physically read", review_lookup.reads)
    print_cell_events("Review 2 - cells served from the parsed-cell cache", review_lookup.cache_hits)
    print_lookups(review_lookup)

    print(
        f"\n[hive A] counting file ground truth: {counter.read_calls} read calls, "
        f"{counter.bytes_read} bytes total; review-2 added "
        f"{counter.read_calls - calls_before_lookup} read calls / "
        f"{counter.bytes_read - bytes_before_lookup} bytes"
    )
    return counter, review_enum, review_lookup


def audit_normal_hive(fh: BinaryIO, source: str, target_name: str) -> object:
    tracer = EvidenceTracer(source=source)

    with tracer.session("normal-enumerate") as review_enum:
        hive = RegistryHive(fh, source=source, evidence=tracer)
        root = hive.root()
        enumerated = [key.name for key in root.subkeys()]
        print(f"[hive B] {source}: enumerated {enumerated}")

    with hive.evidence_session("normal-lookup") as review_lookup:
        root.subkey(target_name)
        try:
            root.subkey(MISSING_NAME)
        except RegistryKeyNotFoundError:
            pass

    target_ref = next(lookup.target for lookup in review_lookup.lookups if lookup.served_from == "index_scan")
    scan_ref = review_lookup.lookups[0].scans[0].index
    print(
        f"[hive B] same name {target_name!r} at offset 0x{target_ref.offset:x} "
        f"(index {scan_ref.kind}@0x{scan_ref.offset:x}); source={target_ref.source}"
    )
    print(f"[hive B] enumeration physical reads: {[f'0x{e.offset:x}' for e in review_enum.reads]}")
    return review_lookup


def open_hive_file(path: Path) -> BinaryIO:
    if path.suffix == ".gz":
        return gzip.open(path, "rb")
    return path.open("rb")


def main() -> None:
    print("=== dissect.regf cell-access evidence audit ===")

    image = gzip.decompress(DEFAULT_HIVE.read_bytes())
    _, _, review_lookup_a = audit_counting_hive(image, "counting-memory://FastLeaf", TARGET_NAME)

    with open_hive_file(DEFAULT_HIVE) as normal_fh:
        review_lookup_b = audit_normal_hive(normal_fh, f"original:{DEFAULT_HIVE.name}", TARGET_NAME)

    target_a = next(lookup.target for lookup in review_lookup_a.lookups if lookup.served_from == "index_scan")
    target_b = next(lookup.target for lookup in review_lookup_b.lookups if lookup.served_from == "index_scan")
    print("\n=== source isolation ===")
    print(f"hive A target: offset=0x{target_a.offset:x} name={target_a.name!r} source={target_a.source}")
    print(f"hive B target: offset=0x{target_b.offset:x} name={target_b.name!r} source={target_b.source}")
    print(
        "same name and location:",
        target_a.offset == target_b.offset and target_a.name == target_b.name,
        "| evidence sources distinct:",
        target_a.source != target_b.source,
    )

    if len(sys.argv) > 1:
        path = Path(sys.argv[1])
        print(f"\n=== additional hive: {path} ===")
        with open_hive_file(path) as fh:
            tracer = EvidenceTracer(source=str(path))
            with tracer.session("custom-enumerate") as enum_session:
                hive = RegistryHive(fh, source=str(path), evidence=tracer)
                root = hive.root()
                first = next(root.subkeys())
            print_cell_events(f"Enumeration reads for {path}", enum_session.reads)
            with hive.evidence_session("custom-lookup") as lookup_session:
                root.subkey(first.name)
                try:
                    root.subkey(MISSING_NAME)
                except RegistryKeyNotFoundError:
                    pass
            print_cell_events("Lookup cache hits", lookup_session.cache_hits)
            print_lookups(lookup_session)

    print("\nDone.")


if __name__ == "__main__":
    main()
