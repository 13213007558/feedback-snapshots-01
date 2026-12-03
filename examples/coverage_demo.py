"""Demonstrate verifiable EVT/EVTX coverage with equal visible counts.

Run from the repository root::

    python examples/coverage_demo.py [tests/_data/TestLogX.evtx]

The demo performs two collections over the same source:

1. a complete pass that reads every record but keeps only one matching event;
2. an early pass that stops after the first visible event.

Both can return the same number of records. The coverage reports show that only
the first pass examined the whole source and where the second pass actually
stopped.
"""

from __future__ import annotations

import sys
from pathlib import Path
from typing import TYPE_CHECKING

from dissect.eventlog import Evt, Evtx

if TYPE_CHECKING:
    from collections.abc import Callable

    from dissect.eventlog import CoverageReport


def _describe(label: str, report: CoverageReport) -> None:
    print(f"--- {label} ---")
    print(report)
    print()


def _evt(predicate: Callable[[object], bool]) -> None:
    sample = Path("tests/_data/TestLog.evt")

    with sample.open("rb") as fh:
        filtered = list(Evt(fh).scan(predicate=predicate))

    with sample.open("rb") as fh:
        early_scan = Evt(fh).scan(limit=1)
        early = list(early_scan)

    print(f"visible records: filtered={len(filtered)} early={len(early)}")
    with sample.open("rb") as fh:
        scan = Evt(fh).scan(predicate=predicate)
        list(scan)
    _describe("EVT complete filtered", scan.coverage)

    _describe("EVT early stop", early_scan.coverage)


def _evtx(path: Path, predicate: Callable[[object], bool]) -> None:
    with path.open("rb") as fh:
        filtered = list(Evtx(fh).scan(predicate=predicate))

    with path.open("rb") as fh:
        early_scan = Evtx(fh).scan(limit=1)
        early = list(early_scan)

    print(f"visible records: filtered={len(filtered)} early={len(early)}")
    with path.open("rb") as fh:
        scan = Evtx(fh).scan(predicate=predicate)
        list(scan)
    _describe("EVTX complete filtered", scan.coverage)

    _describe("EVTX early stop", early_scan.coverage)


def main() -> None:
    _evt(lambda record: record.EventID == 3)

    path = Path(sys.argv[1]) if len(sys.argv) > 1 else Path("tests/_data/TestLogX.evtx")
    _evtx(path, lambda record: record["EventID"] == 5)


if __name__ == "__main__":
    main()
