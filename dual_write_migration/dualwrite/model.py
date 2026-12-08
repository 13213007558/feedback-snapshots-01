"""Domain model for segmented acquisition data.

A *segment* is the unit that travels through a Psycopg ``COPY`` statement.
The identity that matters for acknowledgement is :attr:`Segment.segment_id`:
it is generated once and **never changes on retry**. The business ordering is
:attr:`Segment.start_seq`, a gapless monotonic counter shared by both
databases so the two ends can reconcile the same batch.
"""

from __future__ import annotations

import enum
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Mapping


class Target(enum.Enum):
    """The two physical databases kept in sync during the migration."""

    LEGACY = "legacy"
    STAGING = "staging"


def _utcnow() -> datetime:
    return datetime.now(tz=timezone.utc)


def new_segment_id() -> str:
    """Return a fresh, globally unique segment identifier."""
    return uuid.uuid4().hex


@dataclass(frozen=True, slots=True)
class SegmentRecord:
    """One acquisition row.

    ``captured_at`` keeps microsecond precision in Python regardless of what
    the destination column can store; each endpoint truncates to the precision
    it supports rather than forcing the source to lose information.
    """

    business_seq: int
    captured_at: datetime
    payload: bytes
    sensor: str

    def __post_init__(self) -> None:
        if not isinstance(self.business_seq, int):
            raise TypeError("business_seq must be an int")
        if self.business_seq < 0:
            raise ValueError("business_seq must be non-negative")
        if self.captured_at.tzinfo is None:
            raise ValueError("captured_at must be timezone-aware")
        if not isinstance(self.payload, (bytes, bytearray)):
            raise TypeError("payload must be bytes")
        if not isinstance(self.sensor, str) or not self.sensor:
            raise ValueError("sensor must be a non-empty string")

    def as_dict(self) -> Mapping[str, Any]:
        return {
            "business_seq": self.business_seq,
            "captured_at": self.captured_at,
            "payload": bytes(self.payload),
            "sensor": self.sensor,
        }


@dataclass(frozen=True, slots=True)
class Segment:
    """An immutable batch of records addressed by a stable id."""

    segment_id: str
    start_seq: int
    records: tuple[SegmentRecord, ...]
    attempt: int = 1
    created_at: datetime = field(default_factory=_utcnow)

    def __post_init__(self) -> None:
        if not self.segment_id:
            raise ValueError("segment_id is required")
        if self.attempt < 1:
            raise ValueError("attempt starts at 1")
        if not self.records:
            raise ValueError("a segment must contain at least one record")
        expected = tuple(range(self.start_seq, self.start_seq + len(self.records)))
        actual = tuple(r.business_seq for r in self.records)
        if actual != expected:
            raise ValueError(
                "record business_seq values must be gapless and start at"
                f" start_seq: expected {expected[:3]}..., got {actual[:3]}..."
            )

    @property
    def end_seq(self) -> int:
        return self.start_seq + len(self.records) - 1

    @property
    def size(self) -> int:
        return len(self.records)

    def next_attempt(self) -> "Segment":
        """Return the same logical segment tagged with an incremented attempt.

        The ``segment_id`` is preserved on purpose: an acknowledgement for a
        retry must resolve to the original segment, never to whatever segment
        happens to be in flight at the same time.
        """
        return Segment(
            segment_id=self.segment_id,
            start_seq=self.start_seq,
            records=self.records,
            attempt=self.attempt + 1,
            created_at=self.created_at,
        )


@dataclass(frozen=True, slots=True)
class WriteOutcome:
    """Result of sending one segment to one target."""

    target: Target
    segment_id: str
    attempt: int
    ok: bool
    rowcount: int
    error: str | None = None
    finished_at: datetime = field(default_factory=_utcnow)


@dataclass(frozen=True, slots=True)
class Ack:
    """An acknowledgement resolved strictly by ``segment_id``."""

    segment_id: str
    target: Target
    attempt: int
    rowcount: int
    accepted_at: datetime = field(default_factory=_utcnow)
