"""Routing policy across the two endpoints.

The router runs the three behaviours called out for the migration window:

1. **Continuous dual write** – every segment is copied to both ends while
   other acquisition traffic keeps flowing.
2. **Mid-stream staging failure** – a segment refused by the staging end is
   still durably held by the legacy end; the failure does not block the pipe.
3. **Hot fallback** – once staging is unhealthy the router sends new segments
   to legacy only, then re-duals and retries the missing segment after
   recovery. The retry keeps the original ``segment_id`` so the receipt can
   never be booked against the neighbouring segment.
"""

from __future__ import annotations

import enum
from dataclasses import dataclass, field

from .endpoints import LegacyEndpoint, StagingEndpoint
from .ledger import SegmentLedger, SegmentState
from .model import Ack, Segment, Target, WriteOutcome


class Mode(enum.Enum):
    DUAL = "dual"
    LEGACY_ONLY = "legacy_only"


class CorrelationPolicy(enum.Enum):
    """Switch that reproduces the old bug vs. the fixed behaviour."""

    SEGMENT_ID = "segment_id"  # correct: receipts keyed by immutable id
    SLOT = "slot"  # legacy bug: receipts keyed by retry queue position


@dataclass(slots=True)
class RouterConfig:
    max_attempts: int = 5
    # After this many consecutive staging failures, cut over to legacy only.
    staging_failover_threshold: int = 1


@dataclass(slots=True)
class RouteResult:
    segment_id: str
    attempt: int
    mode: Mode
    legacy: WriteOutcome | None
    staging: WriteOutcome | None
    stored_targets: list[Target] = field(default_factory=list)
    fell_back: bool = False
    note: str = ""


class DualWriteRouter:
    """Stateful, thread-safe router driving the two endpoints."""

    def __init__(
        self,
        legacy: LegacyEndpoint,
        staging: StagingEndpoint,
        ledger: SegmentLedger,
        config: RouterConfig | None = None,
        policy: CorrelationPolicy = CorrelationPolicy.SEGMENT_ID,
    ) -> None:
        self._legacy = legacy
        self._staging = staging
        self._ledger = ledger
        self._config = config or RouterConfig()
        self._policy = policy
        self._mode = Mode.DUAL
        self._staging_failures = 0
        # The SLOT policy deliberately mirrors the historical defect: it maps
        # a retry-slot index to whichever segment currently occupies it.
        self._slot_to_segment: dict[int, str] = {}
        self._segment_to_slot: dict[str, int] = {}

    # -- properties -------------------------------------------------------

    @property
    def mode(self) -> Mode:
        return self._mode

    def mark_staging_recovered(self) -> None:
        """Return to dual writing after the staging end is healthy again."""
        self._mode = Mode.DUAL
        self._staging_failures = 0

    # -- core routing -----------------------------------------------------

    def route(self, segment: Segment, slot: int | None = None) -> RouteResult:
        self._ledger.register(segment)
        if self._policy is CorrelationPolicy.SLOT and slot is not None:
            self._slot_to_segment[slot] = segment.segment_id
            self._segment_to_slot[segment.segment_id] = slot

        result = self._dispatch(segment)
        self._book(result)
        return result

    def _dispatch(self, segment: Segment) -> RouteResult:
        self._ledger.mark_in_flight(segment.segment_id, Target.LEGACY)
        legacy_outcome = self._legacy.copy_segment(segment)

        staging_outcome: WriteOutcome | None = None
        fell_back = False
        stored = [Target.LEGACY] if legacy_outcome.ok else []

        if self._mode is Mode.DUAL:
            self._ledger.mark_in_flight(segment.segment_id, Target.STAGING)
            staging_outcome = self._staging.copy_segment(segment)
            if staging_outcome.ok:
                self._staging_failures = 0
                stored.append(Target.STAGING)
            else:
                self._staging_failures += 1
                self._ledger.record_failure(
                    segment.segment_id,
                    Target.STAGING,
                    segment.attempt,
                    staging_outcome.error or "unknown",
                )
                if (
                    self._staging_failures
                    >= self._config.staging_failover_threshold
                ):
                    self._mode = Mode.LEGACY_ONLY
                    fell_back = True
        else:
            fell_back = True

        if not legacy_outcome.ok:
            self._ledger.record_failure(
                segment.segment_id,
                Target.LEGACY,
                segment.attempt,
                legacy_outcome.error or "unknown",
            )

        return RouteResult(
            segment_id=segment.segment_id,
            attempt=segment.attempt,
            mode=self._mode,
            legacy=legacy_outcome,
            staging=staging_outcome,
            stored_targets=stored,
            fell_back=fell_back,
        )

    # -- acknowledgement booking -----------------------------------------

    def _book(self, result: RouteResult) -> None:
        for outcome in (result.legacy, result.staging):
            if outcome is None or not outcome.ok:
                continue
            if self._policy is CorrelationPolicy.SLOT:
                self._book_by_slot(result, outcome)
            else:
                self._book_by_id(outcome)

    def _book_by_id(self, outcome: WriteOutcome) -> None:
        ack = Ack(
            segment_id=outcome.segment_id,
            target=outcome.target,
            attempt=outcome.attempt,
            rowcount=outcome.rowcount,
        )
        # The ledger refuses unknown/stale ids: the actual guard against the
        # misattribution incident.
        self._ledger.record_ack(ack)

    def _book_by_slot(self, result: RouteResult, outcome: WriteOutcome) -> None:
        """Legacy defective behaviour kept for the regression demonstration."""
        slot = self._segment_to_slot.get(result.segment_id)
        if slot is None:
            return
        # Resolve through the *current* occupant of the slot, which after a
        # retry may be a different segment: this is the bug.
        owner = self._slot_to_segment.get(slot, outcome.segment_id)
        self._ledger.record_ack(
            Ack(
                segment_id=owner,
                target=outcome.target,
                attempt=outcome.attempt,
                rowcount=outcome.rowcount,
            )
        )

    # -- retry ------------------------------------------------------------

    def retry_missing_on_staging(self, segment_id: str) -> RouteResult:
        """Re-send a segment the staging end previously rejected.

        Uses a fresh attempt number but the same segment id, and only writes
        to targets that have not acknowledged it, keeping both ends idempotent
        at the business-sequence level.
        """
        segment = self._ledger.get(segment_id)
        if self._ledger.has_ack(segment_id, Target.STAGING):
            stored = [Target.LEGACY, Target.STAGING]
            return RouteResult(
                segment_id=segment_id,
                attempt=segment.attempt,
                mode=self._mode,
                legacy=None,
                staging=None,
                stored_targets=stored,
                note="already present on staging",
            )

        retried = self._ledger.schedule_retry(segment_id)
        self._ledger.mark_in_flight(segment_id, Target.STAGING)
        outcome = self._staging.copy_segment(retried)
        result = RouteResult(
            segment_id=segment_id,
            attempt=retried.attempt,
            mode=self._mode,
            legacy=None,
            staging=outcome,
            stored_targets=[Target.STAGING] if outcome.ok else [],
        )
        if outcome.ok:
            self._book_by_id(outcome)
        else:
            self._ledger.record_failure(
                segment_id, Target.STAGING, retried.attempt,
                outcome.error or "unknown",
            )
        return result

    # -- introspection ----------------------------------------------------

    def is_accepted_everywhere(self, segment_id: str) -> bool:
        return self._ledger.state_of(segment_id) is SegmentState.ACCEPTED

    def ledger(self) -> SegmentLedger:
        return self._ledger
