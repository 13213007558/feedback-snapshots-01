"""Identity types for a cutover exercise.

AMQP delivery tags are assigned per channel and restart at one for every new
channel. A business sequence number (``batch_no``/``seq``) is only a payload
field and is never used as a delivery tag or as a routing key for settlement.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Optional

OLD = 'old'
NEW = 'new'
SIDES = (OLD, NEW)

ACK = 'ack'
NACK = 'nack'


class CutoverError(RuntimeError):
    """Base class for exercise contract violations."""


class CrossSessionSettlement(CutoverError):
    """A settlement directive targets a channel that does not own the record."""


class SegmentBoundaryError(CutoverError):
    """A batch rejection cannot be expressed with one multiple frame."""


@dataclass(frozen=True)
class BatchRef:
    """The business identity of one numbered task within one experiment."""

    experiment: str
    batch_no: int
    seq: int

    @property
    def batch_id(self) -> str:
        return f'b{self.batch_no:03d}'

    def business_id(self, side: str) -> str:
        return f'{self.experiment}:{side}:b{self.batch_no:03d}-s{self.seq:03d}'

    @classmethod
    def from_payload(cls, experiment: str, payload: dict[str, Any]) -> 'BatchRef':
        return cls(experiment, int(payload['batch_no']), int(payload['seq']))


@dataclass
class DeliveryRecord:
    """One broker delivery bound to the session/channel that received it."""

    session_id: str
    side: str
    generation: int
    channel: Any
    channel_number: int
    delivery_tag: int
    batch_no: int
    seq: int
    batch_id: str
    business_id: str
    payload: dict[str, Any]
    redelivered: bool
    attempt: int
    settled: bool = False
    settlement: Optional[str] = None
    settle_frame: Optional[dict[str, Any]] = None


@dataclass
class JobSpec:
    """Planned processing behaviour for one business task on one side."""

    side: str
    batch_no: int
    seq: int
    delay_s: float
    fail_first_attempt: bool = False
    retry_delay_s: float = 0.02

    @property
    def key(self) -> tuple[str, int, int]:
        return self.side, self.batch_no, self.seq
