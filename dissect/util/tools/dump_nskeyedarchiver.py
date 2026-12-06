from __future__ import annotations

import argparse
from typing import Any

from dissect.util.plist import NSKeyedArchiver, NSObject


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("file", type=argparse.FileType("rb"), help="NSKeyedArchiver plist file to dump")
    parser.add_argument("--evidence", metavar="FILE", help="write a verifiable evidence package as JSON")
    parser.add_argument("--root", action="append", dest="roots", help="top-level root to include (repeatable)")
    parser.add_argument("--allow", action="append", dest="allowed", help="allowed traversal path (repeatable)")
    parser.add_argument("--deny", action="append", dest="denied", help="denied traversal path (repeatable)")
    args = parser.parse_args()

    with args.file as fh:
        try:
            obj = NSKeyedArchiver(fh)
        except ValueError as e:
            parser.exit(str(e))

        if args.evidence:
            from dissect.util.nskeyed_evidence import EvidenceExporter

            package = EvidenceExporter(obj, allowed_paths=args.allowed, denied_paths=args.denied).export(args.roots)
            with open(args.evidence, "wb") as evidence_fh:
                package.dump(evidence_fh)
            return

        print(obj)
        print_object(obj.top)


def print_object(obj: Any, indent: int = 0, seen: set | None = None) -> None:
    if seen is None:
        seen = set()

    try:
        if obj in seen:
            print(fmt(f"Recursive -> {obj}", indent))
            return
    except Exception:  # noqa: S110
        pass

    if isinstance(obj, list):
        for i, v in enumerate(obj):
            print(fmt(f"[{i}]:", indent))
            print_object(v, indent + 1, seen)

    elif isinstance(obj, dict | NSObject):
        if isinstance(obj, NSObject):
            print(fmt(obj, indent))
            try:
                seen.add(obj)
            except TypeError:
                pass

        for k in sorted(obj.keys()):
            print(fmt(f"{k}:", indent + 1))
            print_object(obj[k], indent + 2, seen)

    else:
        print(fmt(obj, indent))


def fmt(obj: Any, indent: int) -> str:
    return f"{' ' * (indent * 4)}{obj}"


def verify_main() -> None:
    parser = argparse.ArgumentParser(description="Verify an NSKeyedArchiver evidence package")
    parser.add_argument("evidence", type=argparse.FileType("rb"), help="evidence package to verify")
    args = parser.parse_args()

    from dissect.util.nskeyed_evidence import EvidenceError, load

    try:
        package = load(args.evidence)
    except EvidenceError as e:
        parser.exit(1, f"{e}\n")

    print(f"verified {len(package.objects)} objects with {len(package.unresolved)} unresolved references")
    if package.forbidden:
        print(f"{len(package.forbidden)} edges were not permitted")
    if package.retained:
        print(f"{len(package.retained)} relationship(s) retained but not expanded")


if __name__ == "__main__":
    main()
