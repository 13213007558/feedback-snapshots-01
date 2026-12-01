# Copyright 2026 The NATS Authors
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
# http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.
"""Delivery-instance-bound acknowledgment results for JetStream.

The ordinary :meth:`nats.aio.msg.Msg.ack` call stays a fire-and-forget
interface and is intentionally untouched.  This module provides the
optional result model used by :meth:`nats.aio.msg.Msg.ack_result` so a
business can tell apart the three outcomes that matter when an ACK may
have been submitted without a usable server answer:

* :attr:`AckState.SENT` -- the ACK for *this delivery attempt* was written
  to the connection and addressed to that attempt's own
  ``$JS.ACK.<stream>.<consumer>.<delivered>...`` destination.  This is the
  "this delivery's acknowledgment" result of a one-way call.
* :attr:`AckState.CONFIRMED` -- the server returned a receipt for this
  exact attempt's ACK (only possible when the caller waited for it).
* :attr:`AckState.UNKNOWN` -- the ACK frame was sent, but no server receipt
  arrived inside the wait window.  The server may or may not have applied
  the ACK; the caller must not assume the delivery is settled.
* :attr:`AckState.EXPIRED` -- the local handle is bound to a delivery
  attempt that has been superseded by a newer delivery of the same stored
  message (a redelivery with a higher ``num_delivered``).  A late server
  receipt for the old attempt is recorded on the old identity only and can
  never settle the new attempt.

The tracker is owned by a :class:`~nats.js.client.JetStreamContext` and
registers every message produced by the real push callback, push
``next_msg`` and pull ``fetch`` paths.  Results are therefore bound to a
concrete delivery instance (stream sequence plus delivered counter),
never just to the stream message.
"""

from __future__ import annotations

import enum
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any, Dict, List, Optional, Tuple

if TYPE_CHECKING:
    from nats.aio.msg import Msg

# Identity of a stored stream message across redeliveries: domain, stream,
# consumer and the stable stream sequence.  The delivered counter is what
# distinguishes one attempt from the next.
MessageKey = Tuple[str, str, str, int]


class AckState(str, enum.Enum):
    """Outcome/state of a delivery-bound acknowledgment."""

    PENDING = "pending"
    """The delivery is registered but no ACK has been sent for it yet."""

    SENT = "sent"
    """The ACK for this delivery attempt was submitted to the connection.

    This is the result of a one-way ``ack_result(wait=False)`` call; no
    server receipt was requested or observed.
    """

    CONFIRMED = "confirmed"
    """The server acknowledged this exact delivery attempt's ACK."""

    UNKNOWN = "unknown"
    """The ACK was sent but the server result is not known within the wait."""

    EXPIRED = "expired"
    """This local handle's attempt was superseded by a redelivery."""


@dataclass(frozen=True)
class DeliveryId:
    """Stable identity of one JetStream delivery attempt.

    The same stored message redelivered gets a new ``num_delivered`` and a
    new ACK reply subject (the ``<delivered>`` token changes), while
    ``stream_seq`` stays stable.
    """

    stream: str
    consumer: str
    stream_seq: int
    consumer_seq: int
    num_delivered: int
    reply: str
    domain: Optional[str] = None

    @property
    def message_key(self) -> MessageKey:
        """Key identifying the stored message across its redelivery attempts."""
        return (self.domain or "", self.stream, self.consumer, self.stream_seq)

    @property
    def attempt_key(self) -> Tuple[str, str, str, int, int]:
        """Key identifying exactly one delivery attempt."""
        return self.message_key + (self.num_delivered,)

    @classmethod
    def from_message(cls, msg: "Msg") -> "DeliveryId":
        """Build a delivery identity from a real JetStream message object.

        Raises:
            nats.errors.NotJSMessageError: If the message reply subject is not
                a JetStream ACK metadata subject.
        """
        metadata = msg.metadata
        return cls(
            stream=metadata.stream,
            consumer=metadata.consumer,
            stream_seq=metadata.sequence.stream,
            consumer_seq=metadata.sequence.consumer,
            num_delivered=metadata.num_delivered,
            reply=msg.reply,
            domain=metadata.domain,
        )


@dataclass
class AckResult:
    """Structured result of an optional :meth:`Msg.ack_result` call.

    The object is deliberately informational: it never mutates the consumer
    or the new attempt.  ``state`` is the authoritative verdict for the
    handle the call was made on.
    """

    state: AckState
    delivery: DeliveryId
    ack_subject: str
    mode: str
    timeout: Optional[float] = None
    server_confirmed: Optional[bool] = None
    superseded_by: Optional[DeliveryId] = None
    detail: str = ""

    @property
    def status(self) -> AckState:
        """Alias for :attr:`state` for callers that prefer ``result.status``."""
        return self.state

    @property
    def ack_sent(self) -> bool:
        """Whether the ACK frame for this attempt was handed to the client."""
        return self.state in (AckState.SENT, AckState.CONFIRMED, AckState.EXPIRED)

    @property
    def confirmed(self) -> bool:
        """Whether the server receipt matched this attempt (possibly late)."""
        if self.state is AckState.CONFIRMED:
            return True
        return self.state is AckState.EXPIRED and self.server_confirmed is True

    @property
    def unknown(self) -> bool:
        """Whether the server result could not be determined."""
        return self.state is AckState.UNKNOWN

    @property
    def expired(self) -> bool:
        """Whether this handle was superseded by a newer delivery attempt."""
        return self.state is AckState.EXPIRED or self.superseded_by is not None

    def as_dict(self) -> Dict[str, Any]:
        """Return a JSON-friendly representation (used by reports/tests)."""
        return {
            "state": self.state.value,
            "mode": self.mode,
            "ack_subject": self.ack_subject,
            "timeout": self.timeout,
            "server_confirmed": self.server_confirmed,
            "detail": self.detail,
            "delivery": {
                "domain": self.delivery.domain or "",
                "stream": self.delivery.stream,
                "consumer": self.delivery.consumer,
                "stream_seq": self.delivery.stream_seq,
                "consumer_seq": self.delivery.consumer_seq,
                "num_delivered": self.delivery.num_delivered,
                "reply": self.delivery.reply,
            },
            "superseded_by": (
                None
                if self.superseded_by is None
                else {
                    "stream": self.superseded_by.stream,
                    "consumer": self.superseded_by.consumer,
                    "stream_seq": self.superseded_by.stream_seq,
                    "num_delivered": self.superseded_by.num_delivered,
                    "reply": self.superseded_by.reply,
                }
            ),
        }


@dataclass
class AckHandle:
    """Local handle bound to one concrete delivery attempt.

    The handle is attached to the real :class:`~nats.aio.msg.Msg` object
    by the tracker when the consumer hands the message to the business.
    It tracks whether that attempt's ACK has been sent and whether a
    redelivery has made the handle stale.
    """

    delivery: DeliveryId
    msg: Any = None
    ack_subject: Optional[str] = None
    ack_sent: bool = False
    expired: bool = False
    superseded_by: Optional[DeliveryId] = None
    last_result: Optional[AckResult] = None
    notes: List[str] = field(default_factory=list)

    def record_sent(self, ack_subject: str) -> None:
        self.ack_sent = True
        self.ack_subject = ack_subject

    def record_result(self, result: AckResult) -> None:
        self.last_result = result

    def expire(self, superseded_by: DeliveryId) -> None:
        """Mark this attempt's handle as stale because a redelivery started."""
        self.expired = True
        self.superseded_by = superseded_by
        self.notes.append(f"superseded by delivered={superseded_by.num_delivered} " f"on {superseded_by.reply}")

    @property
    def state(self) -> AckState:
        """Best-known state of this handle."""
        if self.last_result is not None:
            return self.last_result.state
        if self.expired:
            return AckState.EXPIRED
        if self.ack_sent:
            return AckState.SENT
        return AckState.PENDING

    @property
    def is_current(self) -> bool:
        """True while this handle is the newest attempt for its message key."""
        return not self.expired


class AckTracker:
    """Registry binding ACK outcomes to delivery instances.

    One tracker exists per :class:`~nats.js.client.JetStreamContext`.  It is
    populated by the consumer layer for messages arriving through push
    callbacks, synchronous push ``next_msg`` and pull ``fetch``.  The
    tracker never sends anything itself; it only observes delivery
    identities so that a late ACK result for an old attempt can be
    distinguished from the current redelivery.
    """

    def __init__(self) -> None:
        self._current: Dict[MessageKey, AckHandle] = {}
        self._handles: List[AckHandle] = []

    def register(self, msg: "Msg") -> Optional[AckHandle]:
        """Register a freshly delivered real message and return its handle.

        If the same stored message (same stream/consumer/stream sequence)
        was already registered under an older delivered counter, the old
        handle is marked expired and linked to the new attempt.

        Returns ``None`` for frames that are not JetStream delivery
        messages (for example 100/408 status or flow-control frames), so
        tracking never changes the behaviour of the underlying consumer.
        """
        try:
            delivery = DeliveryId.from_message(msg)
        except Exception:
            # Invalid/missing $JS.ACK reply metadata: not an ackable delivery.
            return None

        key = delivery.message_key
        handle = AckHandle(delivery=delivery, msg=msg)

        previous = self._current.get(key)
        if previous is not None and previous.delivery.attempt_key != delivery.attempt_key:
            previous.expire(delivery)

        self._current[key] = handle
        self._handles.append(handle)

        # Attach the handle to the original consumer message object so
        # Msg.ack_result() can bind its verdict to this exact attempt.
        try:
            msg._ack_handle = handle  # type: ignore[attr-defined]
        except Exception:
            # Msg is a regular dataclass without slots; assignment is expected
            # to succeed.  Keep the tracker usable even if a custom message
            # implementation rejects extra attributes.
            pass

        return handle

    def get(self, key: MessageKey) -> Optional[AckHandle]:
        """Return the current handle for a stored-message identity key."""
        return self._current.get(key)

    def current_for(self, delivery: DeliveryId) -> Optional[AckHandle]:
        """Return the current handle for the given delivery's message key."""
        return self._current.get(delivery.message_key)

    def is_current(self, handle: AckHandle) -> bool:
        """Whether ``handle`` is still the newest attempt for its message."""
        current = self._current.get(handle.delivery.message_key)
        return current is handle

    @property
    def handles(self) -> Tuple[AckHandle, ...]:
        """All handles registered in delivery order."""
        return tuple(self._handles)

    def expired_handles(self) -> Tuple[AckHandle, ...]:
        """All handles superseded by a later redelivery."""
        return tuple(handle for handle in self._handles if handle.expired)

    def reset(self) -> None:
        """Forget all registered deliveries (mainly for tests)."""
        self._current.clear()
        self._handles.clear()


__all__ = [
    "AckState",
    "AckResult",
    "AckHandle",
    "AckTracker",
    "DeliveryId",
    "MessageKey",
]
