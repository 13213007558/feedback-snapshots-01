"""In-flight acknowledgement ledger keyed by the immutable segment id.

The production incident this package reproduces was an *ack correlation* bug:
a segment rejected by the staging end was retried, and the next segment's
receipt was booked against the retry slot, so the retry looked acknowledged
while the real owner was never confirmed.

The root cause was identifying in-flight work by its position in a retry
queue. Here every entry is held under :attr:`Segment.segment_id`, which is
stable across attempts, and an ack for an unknown or already-superseded id is
refused instead of being silently applied to a neighbour.
"""

from __future__ import annotations

import enum
import threading
from collections import OrderedDict
from dataclasses import dataclass, field
from datetime import datetime, timezone

from .model import Ack, Segment, Target


class LedgerClosed(RuntimeError):
    """Raised when a segment is submitted after the ledger was sealed."""


class SegmentState(enum.Enum):
    QUEUED = "queued"
    IN_FLIGHT = "in_flight"
    ACCEPTED = "accepted"
    FAILED = "failed"
    RETRYING = "retrying"


@dataclass(slots=True)
class _Entry:
    segment: Segment
    state: SegmentState
    acks: dict[Target, Ack] = field(default_factory=dict)
    last_error: dict[Target, str] = field(default_factory=dict)
    # Expected attempt per target rejects stale receipts from older retries.
    expected_attempt: dict[Target, int] = field(default_factory=dict)


class SegmentLedger:
    """Thread-safe registry of segment lifecycle and per-target receipts."""

    def __init__(self, max_inflight: int) -> None:
        if max_inflight < 1:
            raise ValueError("max_inflight must be positive")
        self._max_inflight = max_inflight
        self._entries: "OrderedDict[str, _Entry]" = OrderedDict()
        self._cond = threading.Condition()
        self._closed = False

    # -- admission / lifecycle -------------------------------------------

    def register(self, segment: Segment) -> None:
        """Admit a brand-new segment id."""
        with self._cond:
            if self._closed:
                raise LedgerClosed("ledger is sealed")
            if segment.segment_id in self._entries:
                raise KeyError(f"duplicate segment_id {segment.segment_id}")
            if len(self._entries) >= self._max_inflight:
                raise OverflowError("in-flight capacity reached")
            self._entries[segment.segment_id] = _Entry(
                segment=segment, state=SegmentState.QUEUED
            )
            self._cond.notify_all()

    def mark_in_flight(self, segment_id: str, target: Target) -> None:
        with self._cond:
            entry = self._require(segment_id)
            entry.state = SegmentState.IN_FLIGHT
            entry.expected_attempt[target] = entry.segment.attempt

    def schedule_retry(self, segment_id: str) -> Segment:
        """Bump the attempt while keeping the same segment id."""
        with self._cond:
            entry = self._require(segment_id)
            retried = entry.segment.next_attempt()
            entry.segment = retried
            entry.state = SegmentState.RETRYING
            self._cond.notify_all()
            return retried

    def close(self) -> None:
        with self._cond:
            self._closed = True
            self._cond.notify_all()

    # -- acknowledgement --------------------------------------------------

    def record_ack(self, ack: Ack) -> bool:
        """Apply a receipt if it matches the currently expected attempt.

        Returns ``True`` when booked, ``False`` when it is stale or unknown.
        A stale receipt (e.g. a late success for an attempt that already
        failed) must never overwrite the state owned by the current attempt.
        """
        with self._cond:
            entry = self._entries.get(ack.segment_id)
            if entry is None:
                return False
            expected = entry.expected_attempt.get(ack.target)
            if expected is not None and ack.attempt != expected:
                return False
            entry.acks[ack.target] = ack
            if entry.state in (SegmentState.IN_FLIGHT, SegmentState.RETRYING):
                entry.state = SegmentState.ACCEPTED
            self._cond.notify_all()
            return True

    def record_failure(
        self, segment_id: str, target: Target, attempt: int, error: str
    ) -> bool:
        with self._cond:
            entry = self._entries.get(segment_id)
            if entry is None:
                return False
            expected = entry.expected_attempt.get(target)
            if expected is not None and attempt != expected:
                return False
            entry.last_error[target] = error
            if target not in entry.acks:
                entry.state = SegmentState.FAILED
            self._cond.notify_all()
            return True

    # -- inspection -------------------------------------------------------

    def _require(self, segment_id: str) -> _Entry:
        try:
            return self._entries[segment_id]
        except KeyError:
            raise KeyError(f"unknown segment_id {segment_id}") from None

    def get(self, segment_id: str) -> Segment:
        with self._cond:
            return self._require(segment_id).segment

    def state_of(self, segment_id: str) -> SegmentState:
        with self._cond:
            return self._require(segment_id).state

    def ack_for(self, segment_id: str, target: Target) -> Ack | None:
        with self._cond:
            return self._require(segment_id).acks.get(target)

    def has_ack(self, segment_id: str, target: Target) -> bool:
        return self.ack_for(segment_id, target) is not None

    def pending(self) -> list[str]:
        with self._cond:
            return [
                sid
                for sid, entry in self._entries.items()
                if entry.state
                not in (SegmentState.ACCEPTED,)
            ]

    def wait_drained(self, timeout: float | None = None) -> bool:
        """Block until every registered segment reached ACCEPTED."""
        with self._cond:
            return self._cond.wait_for(
                lambda: all(
                    e.state == SegmentState.ACCEPTED for e in self._entries.values()
                ),
                timeout=timeout,
            )

    def snapshot(self) -> dict[str, dict[str, object]]:
        with self._cond:
            out: dict[str, dict[str, object]] = {}
            for sid, entry in self._entries.items():
                out[sid] = {
                    "state": entry.state.value,
                    "attempt": entry.segment.attempt,
                    "acks": {t.value: a.attempt for t, a in entry.acks.items()},
                    "errors": dict(entry.last_error),
                }
            return out

    @property
    def now(self) -> datetime:
        return datetime.now(tz=timezone.utc)
