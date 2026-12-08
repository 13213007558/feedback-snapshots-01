"""Cross-database reconciliation and precision verification.

After a scenario runs, the same batch must be visible on both ends keyed by
``business_seq``. The two stores legitimately differ in timestamp precision,
so reconciliation compares the *identity* columns exactly and bounds the
timestamp delta to the legacy precision rather than demanding byte-equal
timestamps.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime
from typing import Iterable, Sequence

from .endpoints import MemoryBackend
from .model import Target

# Legacy timestamp(3) rounds/truncates to the millisecond.
LEGACY_PRECISION_US = 1000


@dataclass(frozen=True, slots=True)
class StoredRow:
    business_seq: int
    captured_at: datetime
    payload: bytes
    sensor: str


def rows_from_memory(backend: MemoryBackend) -> list[StoredRow]:
    return [
        StoredRow(
            business_seq=row[0],
            captured_at=row[1],
            payload=row[2],
            sensor=row[3],
        )
        for row in backend.stored()
    ]


def _by_seq(rows: Iterable[StoredRow]) -> dict[int, StoredRow]:
    return {row.business_seq: row for row in rows}


@dataclass(slots=True)
class ReconcileReport:
    shared_seqs: list[int]
    only_legacy: list[int]
    only_staging: list[int]
    payload_mismatches: list[int]
    precision_violations: list[int]
    legacy_micros_ok: bool
    staging_micros_ok: bool

    @property
    def exact_match(self) -> bool:
        return not (
            self.only_legacy
            or self.only_staging
            or self.payload_mismatches
            or self.precision_violations
        )


def _all_truncated_to(rows: Sequence[StoredRow], step_us: int) -> bool:
    return all(row.captured_at.microsecond % step_us == 0 for row in rows)


def reconcile(
    legacy_rows: Sequence[StoredRow],
    staging_rows: Sequence[StoredRow],
) -> ReconcileReport:
    legacy = _by_seq(legacy_rows)
    staging = _by_seq(staging_rows)
    shared = sorted(legacy.keys() & staging.keys())
    only_legacy = sorted(legacy.keys() - staging.keys())
    only_staging = sorted(staging.keys() - legacy.keys())

    payload_mismatches: list[int] = []
    precision_violations: list[int] = []
    for seq in shared:
        left = legacy[seq]
        right = staging[seq]
        if left.payload != right.payload or left.sensor != right.sensor:
            payload_mismatches.append(seq)
            continue
        delta_us = abs(
            _epoch_us(right.captured_at) - _epoch_us(left.captured_at)
        )
        if delta_us >= LEGACY_PRECISION_US:
            precision_violations.append(seq)

    return ReconcileReport(
        shared_seqs=shared,
        only_legacy=only_legacy,
        only_staging=only_staging,
        payload_mismatches=payload_mismatches,
        precision_violations=precision_violations,
        legacy_micros_ok=_all_truncated_to(legacy_rows, LEGACY_PRECISION_US),
        staging_micros_ok=_all_truncated_to(staging_rows, 1),
    )


def reconcile_scope(
    legacy_rows: Sequence[StoredRow],
    staging_rows: Sequence[StoredRow],
    expected_seqs: Sequence[int],
) -> ReconcileReport:
    """Reconcile only the sequences belonging to one retried segment."""
    wanted = set(expected_seqs)
    return reconcile(
        [r for r in legacy_rows if r.business_seq in wanted],
        [r for r in staging_rows if r.business_seq in wanted],
    )


def _epoch_us(ts: datetime) -> int:
    base = datetime(1970, 1, 1, tzinfo=ts.tzinfo)
    return int((ts - base).total_seconds() * 1_000_000)


def assert_complete_for_segment(
    report: ReconcileReport,
    expected_seqs: Sequence[int],
    *,
    target: Target,
    rows: Sequence[StoredRow],
) -> None:
    """A retried segment must end with one complete copy on the target."""
    scoped = [row for row in rows if row.business_seq in expected_seqs]
    present = {row.business_seq for row in scoped}
    missing = [seq for seq in expected_seqs if seq not in present]
    if missing:
        raise AssertionError(f"{target.value} missing seqs {missing} after retry")
    duplicates = len(scoped) - len(present)
    if duplicates != 0:
        raise AssertionError(
            f"{target.value} has {duplicates} duplicate rows; retry not idempotent"
        )
    if not report.exact_match:
        raise AssertionError(
            f"{target.value} segment did not reconcile: {report}"
        )
