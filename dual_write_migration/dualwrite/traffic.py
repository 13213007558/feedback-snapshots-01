"""Deterministic acquisition traffic and bounded in-memory queues.

The generator produces gapless business sequences and lets a caller mark one
segment malformed so the staging end rejects it while the legacy end accepts
it. Queues are deliberately bounded: a full queue applies backpressure instead
of buffering without limit, which is what keeps each route under its memory
budget.
"""

from __future__ import annotations

import queue
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Iterator

from .model import Segment, SegmentRecord, new_segment_id

_ENVELOPE_OPEN = 0x5A
_ENVELOPE_CLOSE = 0xA5
_EPOCH = datetime(2026, 1, 1, tzinfo=timezone.utc)


def make_payload(body: bytes, *, strict: bool = True) -> bytes:
    """Wrap a body in the strict framing expected by the staging end."""
    if strict:
        return bytes([_ENVELOPE_OPEN]) + body + bytes([_ENVELOPE_CLOSE])
    return body


@dataclass(slots=True)
class SegmentSpec:
    records: int
    strict_payload: bool = True


class TrafficGenerator:
    """Emits segments with gapless, cross-database business sequences."""

    def __init__(self, batch_size: int = 8, start_seq: int = 0) -> None:
        if start_seq < 0:
            raise ValueError("start_seq must be non-negative")
        self._batch_size = batch_size
        self._next_seq = start_seq

    def segment(
        self,
        *,
        records: int | None = None,
        strict_payload: bool = True,
        bad_record_index: int | None = None,
        base_time: datetime | None = None,
    ) -> Segment:
        n = self._batch_size if records is None else records
        start = self._next_seq
        rows: list[SegmentRecord] = []
        origin = base_time or _EPOCH
        for offset in range(n):
            seq = start + offset
            # Microsecond-distinct timestamps prove precision preservation.
            captured_at = origin + timedelta(
                microseconds=seq * 1234 + 123  # keeps sub-ms detail
            )
            body = f"sensor-{seq}".encode()
            is_bad = bad_record_index is not None and offset == bad_record_index
            payload = make_payload(body, strict=strict_payload and not is_bad)
            if is_bad:
                # Loose legacy bytea accepts this; strict staging rejects it.
                payload = b"raw-" + body
            rows.append(
                SegmentRecord(
                    business_seq=seq,
                    captured_at=captured_at,
                    payload=payload,
                    sensor=f"sensor-{seq % 4}",
                )
            )
        self._next_seq += n
        return Segment(
            segment_id=new_segment_id(),
            start_seq=start,
            records=tuple(rows),
        )

    def stream(self, count: int, **kwargs: object) -> Iterator[Segment]:
        for _ in range(count):
            yield self.segment(**kwargs)  # type: ignore[arg-type]

    @property
    def next_seq(self) -> int:
        return self._next_seq


class BoundedQueue:
    """A small blocking queue used between the receiver and a route."""

    def __init__(self, capacity: int) -> None:
        if capacity < 1:
            raise ValueError("capacity must be positive")
        self._q: "queue.Queue[Segment]" = queue.Queue(maxsize=capacity)

    def put(self, segment: Segment, timeout: float | None = None) -> None:
        self._q.put(segment, timeout=timeout)

    def get(self, timeout: float | None = None) -> Segment:
        return self._q.get(timeout=timeout)

    def qsize(self) -> int:
        return self._q.qsize()

    def empty(self) -> bool:
        return self._q.empty()
