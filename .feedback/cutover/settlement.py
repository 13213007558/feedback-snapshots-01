"""Session-bound settlement: the safety core of the cutover consumer.

A :class:`ConsumerSession` owns one AMQP channel (real pika channel or the
exercise simulator). Every :class:`~cutover.model.DeliveryRecord` is bound to
that session at delivery time, and every ack/nack is sent through the record's
own channel. A late batch rejection from the old session therefore cannot be
routed onto the new connection's channel even when both sides use the same
business sequence numbers and overlapping delivery-tag ranges.

For a batch rejection the module applies the AMQP ``basic.nack(multiple=True)``
range only when that range's outstanding set is exactly the rejected segment;
otherwise it falls back to one ``multiple=False`` frame per tag, which is the
only exact way to reject a non-contiguous subset on one channel.
"""
from __future__ import annotations

import time
from typing import Any, Callable, Iterable, Optional

from model import (ACK, NACK, CrossSessionSettlement, DeliveryRecord,
                    SegmentBoundaryError)


class ConsumerSession:
    """One consumer generation bound to one channel."""

    def __init__(self,
                 session_id: str,
                 side: str,
                 generation: int,
                 channel: Any,
                 *,
                 clock: Callable[[], float] = time.monotonic,
                 sink: Optional[Callable[[dict[str, Any]], None]] = None):
        self.session_id = session_id
        self.side = side
        self.generation = generation
        self.channel = channel
        self.channel_number = getattr(channel, 'channel_number', None)
        self._clock = clock
        self._sink = sink
        self._records_by_tag: dict[int, DeliveryRecord] = {}
        self.outstanding_tags: set[int] = set()
        self.inflight = 0
        self.ack_count = 0
        self.nack_count = 0
        self.multiple_nacks: list[dict[str, Any]] = []
        self.per_tag_nacks = 0
        self.close_started_at: Optional[float] = None
        self.closed_at: Optional[float] = None
        self.closed = False

    def _emit(self, kind: str, **detail: Any) -> None:
        if self._sink is not None:
            self._sink({'at': self._clock(), 'session_id': self.session_id,
                        'side': self.side, 'kind': kind, **detail})

    def register(self, *, delivery_tag: int, batch_no: int, seq: int,
                 batch_id: str, business_id: str, payload: dict[str, Any],
                 redelivered: bool, attempt: int) -> DeliveryRecord:
        record = DeliveryRecord(
            session_id=self.session_id, side=self.side,
            generation=self.generation, channel=self.channel,
            channel_number=self.channel_number or 0,
            delivery_tag=int(delivery_tag), batch_no=batch_no, seq=seq,
            batch_id=batch_id, business_id=business_id, payload=payload,
            redelivered=redelivered, attempt=attempt)
        if record.delivery_tag in self._records_by_tag:
            raise SegmentBoundaryError(
                f'delivery tag {record.delivery_tag} reused on {self.session_id}')
        self._records_by_tag[record.delivery_tag] = record
        self.outstanding_tags.add(record.delivery_tag)
        self.inflight += 1
        return record

    def record_for_tag(self, delivery_tag: int) -> DeliveryRecord:
        return self._records_by_tag[delivery_tag]

    def _check_owner(self, record: DeliveryRecord) -> None:
        if record.session_id != self.session_id or record.channel is not self.channel:
            raise CrossSessionSettlement(
                f'settlement for {record.business_id} belongs to session '
                f'{record.session_id} but was routed through {self.session_id}')

    def _mark_settled(self, record: DeliveryRecord, settlement: str,
                      frame: dict[str, Any]) -> None:
        record.settled = True
        record.settlement = settlement
        record.settle_frame = frame
        self.outstanding_tags.discard(record.delivery_tag)
        self.inflight = max(0, self.inflight - 1)

    def ack(self, record: DeliveryRecord) -> dict[str, Any]:
        """Acknowledge one delivery on its owning channel."""
        self._check_owner(record)
        frame = {'method': 'basic.ack', 'delivery_tag': record.delivery_tag,
                 'multiple': False, 'channel_number': self.channel_number}
        self.channel.basic_ack(record.delivery_tag)
        self._mark_settled(record, ACK, frame)
        self.ack_count += 1
        self._emit('settle_ack', business_id=record.business_id,
                   delivery_tag=record.delivery_tag)
        return frame

    def nack_one(self, record: DeliveryRecord, *, requeue: bool = True) -> dict[str, Any]:
        """Reject one delivery on its owning channel."""
        self._check_owner(record)
        frame = {'method': 'basic.nack', 'delivery_tag': record.delivery_tag,
                 'multiple': False, 'requeue': requeue,
                 'channel_number': self.channel_number}
        self.channel.basic_nack(record.delivery_tag, False, requeue)
        self._mark_settled(record, NACK, frame)
        self.nack_count += 1
        self.per_tag_nacks += 1
        self._emit('settle_nack_one', business_id=record.business_id,
                   delivery_tag=record.delivery_tag, requeue=requeue)
        return frame

    def reject_segment(self, records: Iterable[DeliveryRecord], *,
                       requeue: bool = True) -> dict[str, Any]:
        """Reject a whole failed segment owned by this session.

        Uses one ``basic.nack(multiple=True)`` at the segment's highest tag
        when that frame's affected outstanding range is exactly the segment.
        Otherwise rejects the segment tags individually. The decision is
        recorded in the returned frame description so the batch boundary is
        auditable.
        """
        segment = list(records)
        if not segment:
            raise SegmentBoundaryError('cannot reject an empty segment')
        for record in segment:
            self._check_owner(record)

        tags = sorted(record.delivery_tag for record in segment)
        rejected = set(tags)
        boundary = tags[-1]
        affected = {tag for tag in self.outstanding_tags if tag <= boundary}

        if affected == rejected:
            frame = {'method': 'basic.nack', 'delivery_tag': boundary,
                     'multiple': True, 'requeue': requeue,
                     'channel_number': self.channel_number,
                     'affected_tags': sorted(affected), 'strategy': 'multiple'}
            self.channel.basic_nack(boundary, True, requeue)
            for record in segment:
                self._mark_settled(record, NACK, frame)
            self.nack_count += len(segment)
            self.multiple_nacks.append(frame)
            self._emit('settle_segment_multiple', boundary=boundary,
                       tags=tags, requeue=requeue, business_ids=[
                           r.business_id for r in segment])
            return frame

        frames = []
        for record in segment:
            frames.append(self.nack_one(record, requeue=requeue))
        return {'method': 'basic.nack', 'strategy': 'per-tag-fallback',
                'tags': tags, 'requeue': requeue, 'frames': frames}

    def mark_close_started(self) -> None:
        self.close_started_at = self._clock()

    def mark_closed(self) -> None:
        self.closed_at = self._clock()
        self.closed = True

    @property
    def idle(self) -> bool:
        """Channel has no delivery awaiting settlement."""
        return not self.closed and self.inflight == 0
