"""Optional, safe chain diagnostics for the v2 proxy nesting entry.

A two-hop outbound chain is built by nesting proxies through the
``forward`` argument::

    second_hop = Proxy(..., forward=first_hop)
    second_hop.connect(dest, port, diagnostics=ChainDiagnostics())

The first hop (``forward``) establishes the transport and negotiates a
tunnel to the second hop; once it returns a stream the handle is handed
to the second hop, which runs its own protocol negotiation over that
stream.  Failures can therefore happen in three genuinely different
places:

* the first hop fails before it hands a stream over
  (``ChainOutcome.PRIOR_HOP_FAILED``);
* the second hop starts its negotiation but the peer rejects it
  (``ChainOutcome.REJECTED``);
* the second hop is actively cancelled while negotiating
  (``ChainOutcome.CANCELLED``);
* or the whole chain completes
  (``ChainOutcome.COMPLETED``).

The receipt deliberately only carries the allow-listed hop labels and
phase names defined here.  It never copies proxy addresses, credentials
or destination configuration into its structured view.  The original
exception that escaped the connect call and its ``__cause__`` are kept
as object references on the receipt so the original exception chain is
preserved.

The recorder is opt-in: when ``diagnostics`` is omitted the connect
paths behave exactly as before and no diagnostic objects are created.
"""

from __future__ import annotations

import enum
from dataclasses import dataclass, field
from typing import Any

__all__ = (
    "ChainDiagnostics",
    "ChainOutcome",
    "ChainPhase",
    "ChainReceipt",
    "HopLabel",
    "HopRecord",
    "HopStatus",
    "HandoffRecord",
    "PhaseRecord",
    "PhaseStatus",
)


class ChainOutcome(str, enum.Enum):
    """Terminal result of one traced two-hop connect attempt."""

    COMPLETED = "completed"
    PRIOR_HOP_FAILED = "prior_hop_failed"
    REJECTED = "rejected"
    CANCELLED = "cancelled"
    FAILED = "failed"


class HopLabel(str, enum.Enum):
    """Allow-listed hop labels.

    ``HOP_1`` is the previous/forward hop that hands its stream over;
    ``HOP_2`` is the proxy entry the caller invoked, which owns the
    handed-over stream while its negotiation runs.
    """

    FIRST = "hop-1"
    SECOND = "hop-2"


class ChainPhase(str, enum.Enum):
    """Allow-listed protocol/connection phases recorded per hop."""

    CONNECT = "connect"
    PROXY_TLS = "proxy_tls"
    NEGOTIATE = "negotiate"
    DEST_TLS = "dest_tls"


class PhaseStatus(str, enum.Enum):
    STARTED = "started"
    COMPLETED = "completed"
    FAILED = "failed"


class HopStatus(str, enum.Enum):
    NOT_STARTED = "not_started"
    IN_PROGRESS = "in_progress"
    COMPLETED = "completed"
    FAILED = "failed"


# Failure kinds are internal attribution tags; the public receipt only
# exposes them through the terminal :class:`ChainOutcome` and the phase
# statuses/error codes.
FAILURE_CONNECT = "connect_error"
FAILURE_REJECTED = "rejected"
FAILURE_CANCELLED = "cancelled"
FAILURE_TIMEOUT = "timeout"
FAILURE_PROTOCOL = "protocol_error"
FAILURE_ERROR = "error"


@dataclass
class PhaseRecord:
    phase: ChainPhase
    status: PhaseStatus = PhaseStatus.STARTED
    error_code: int | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "phase": self.phase.value,
            "status": self.status.value,
            **({"error_code": self.error_code} if self.error_code is not None else {}),
        }


@dataclass
class HandoffRecord:
    source: HopLabel
    target: HopLabel
    stream_id: int

    def to_dict(self) -> dict[str, Any]:
        return {
            "from": self.source.value,
            "to": self.target.value,
            "stream_id": self.stream_id,
        }


@dataclass
class HopRecord:
    label: HopLabel
    status: HopStatus = HopStatus.NOT_STARTED
    phases: list[PhaseRecord] = field(default_factory=list)
    stream_id: int | None = None
    handoff_received: bool = False
    closed: bool = False
    close_owner: HopLabel | None = None
    failure_phase: ChainPhase | None = None
    failure_kind: str | None = None
    error: BaseException | None = None

    def current_phase(self) -> PhaseRecord | None:
        for record in reversed(self.phases):
            if record.status is PhaseStatus.STARTED:
                return record
        return None

    def to_dict(self) -> dict[str, Any]:
        return {
            "label": self.label.value,
            "status": self.status.value,
            "phases": [phase.to_dict() for phase in self.phases],
            "stream_id": self.stream_id,
            "handoff_received": self.handoff_received,
            "closed": self.closed,
            "close_owner": (
                self.close_owner.value if self.close_owner is not None else None
            ),
        }


@dataclass(frozen=True)
class ChainReceipt:
    """Immutable snapshot of one traced connect attempt.

    ``error`` is the exception that escaped the public ``connect`` call
    (when the attempt failed) and ``cause`` is its ``__cause__``.  Both
    are kept as live object references so the original exception chain
    is preserved; :meth:`to_dict` emits only the allow-listed
    diagnostic vocabulary plus exception type names.
    """

    outcome: ChainOutcome
    hops: tuple[HopRecord, ...]
    handoffs: tuple[HandoffRecord, ...]
    error: BaseException | None = None
    cause: BaseException | None = None

    def hop(self, label: HopLabel) -> HopRecord | None:
        for record in self.hops:
            if record.label is label:
                return record
        return None

    def to_dict(self) -> dict[str, Any]:
        return {
            "outcome": self.outcome.value,
            "hops": [hop.to_dict() for hop in self.hops],
            "handoffs": [handoff.to_dict() for handoff in self.handoffs],
            "error": _error_summary(self.error),
            "cause": _error_summary(self.cause),
        }


def _error_summary(error: BaseException | None) -> dict[str, Any] | None:
    if error is None:
        return None
    summary: dict[str, Any] = {"type": type(error).__name__}
    error_code = getattr(error, "error_code", None)
    if isinstance(error_code, int):
        summary["error_code"] = error_code
    return summary


class HopTrace:
    """Mutable per-hop recording facade used by the proxy connect paths."""

    def __init__(self, record: HopRecord) -> None:
        self._record = record

    @property
    def record(self) -> HopRecord:
        return self._record

    def start_phase(self, phase: ChainPhase) -> None:
        self._record.status = HopStatus.IN_PROGRESS
        self._record.phases.append(PhaseRecord(phase=phase))

    def complete_phase(self, phase: ChainPhase) -> None:
        current = self._record.current_phase()
        if current is not None and current.phase is phase:
            current.status = PhaseStatus.COMPLETED
        else:  # pragma: no cover - defensive: instrumentation ordering
            self._record.phases.append(
                PhaseRecord(phase=phase, status=PhaseStatus.COMPLETED)
            )

    def fail_phase(
        self,
        phase: ChainPhase,
        error: BaseException,
        kind: str = FAILURE_ERROR,
        error_code: int | None = None,
    ) -> None:
        current = self._record.current_phase()
        if current is not None and current.phase is phase:
            current.status = PhaseStatus.FAILED
            current.error_code = error_code
        else:
            self._record.phases.append(
                PhaseRecord(
                    phase=phase,
                    status=PhaseStatus.FAILED,
                    error_code=error_code,
                )
            )
        self._record.status = HopStatus.FAILED
        self._record.failure_phase = phase
        self._record.failure_kind = kind
        self._record.error = error
        if error_code is None:
            code = getattr(error, "error_code", None)
            if isinstance(code, int):
                self._record.phases[-1].error_code = code

    def fail_current(
        self,
        error: BaseException,
        kind: str = FAILURE_ERROR,
        error_code: int | None = None,
    ) -> None:
        """Mark the phase currently in progress as failed."""
        current = self._record.current_phase()
        if current is None:  # pragma: no cover - defensive ordering guard
            current = PhaseRecord(phase=ChainPhase.NEGOTIATE)
            self._record.phases.append(current)

        current.status = PhaseStatus.FAILED
        code = error_code
        if code is None:
            raw_code = getattr(error, "error_code", None)
            if isinstance(raw_code, int):
                code = raw_code
        if code is not None:
            current.error_code = code

        self._record.status = HopStatus.FAILED
        self._record.failure_phase = current.phase
        self._record.failure_kind = kind
        self._record.error = error

    def acquire_stream(self, stream: Any) -> int:
        stream_id = id(stream)
        self._record.stream_id = stream_id
        return stream_id

    def receive_handoff(self, stream: Any) -> int:
        stream_id = id(stream)
        self._record.stream_id = stream_id
        self._record.handoff_received = True
        self._record.status = HopStatus.IN_PROGRESS
        return stream_id

    def note_closed(self, owner: HopLabel) -> None:
        self._record.closed = True
        self._record.close_owner = owner

    def complete(self) -> None:
        if self._record.status is not HopStatus.FAILED:
            self._record.status = HopStatus.COMPLETED


class NullHopTrace(HopTrace):
    """Hop trace that discards every record on the default path.

    Used when ``diagnostics`` is not supplied, so the connect paths can
    call the same recording methods unconditionally without any branch
    and without changing observable behaviour.
    """

    def __init__(self) -> None:
        super().__init__(HopRecord(label=HopLabel.FIRST))


class ChainDiagnostics:
    """Opt-in recorder for a single ``Proxy.connect`` attempt.

    Create one instance per connect attempt (and a fresh one for every
    retry), pass it as ``diagnostics=`` and read :attr:`receipt` after
    the call returns or raises.
    """

    def __init__(self) -> None:
        self._records: dict[HopLabel, HopRecord] = {}
        self._order: list[HopLabel] = []
        self._handoffs: list[HandoffRecord] = []
        self._receipt: ChainReceipt | None = None
        self._chain_shape = False

    def begin_root(self, *, chain: bool) -> None:
        """Initialise the allow-listed hop slots for a top-level call."""
        self._chain_shape = chain
        labels = (HopLabel.FIRST, HopLabel.SECOND) if chain else (HopLabel.FIRST,)
        for label in labels:
            if label not in self._records:
                self._records[label] = HopRecord(label=label)
                self._order.append(label)

    def hop(self, label: HopLabel) -> HopTrace:
        if label not in self._records:
            self._records[label] = HopRecord(label=label)
            self._order.append(label)
        return HopTrace(self._records[label])

    def record_handoff(
        self,
        source: HopLabel,
        target: HopLabel,
        stream: Any,
    ) -> HandoffRecord:
        handoff = HandoffRecord(
            source=source,
            target=target,
            stream_id=id(stream),
        )
        self._handoffs.append(handoff)
        return handoff

    @property
    def receipt(self) -> ChainReceipt | None:
        return self._receipt

    def finalize(self, error: BaseException | None) -> ChainReceipt:
        if self._receipt is not None:  # pragma: no cover - idempotent guard
            return self._receipt

        ordered = [self._records[label] for label in self._order]
        # In chain shape the two approved labels are always present, even
        # when the second hop never started.
        if self._chain_shape:
            for label in (HopLabel.FIRST, HopLabel.SECOND):
                if label not in self._records:
                    record = HopRecord(label=label, status=HopStatus.NOT_STARTED)
                    self._records[label] = record
                    ordered.append(record)
            ordered = [
                self._records[label] for label in (HopLabel.FIRST, HopLabel.SECOND)
            ]

        outcome = self._classify(error, ordered)
        cause = error.__cause__ if error is not None else None
        self._receipt = ChainReceipt(
            outcome=outcome,
            hops=tuple(ordered),
            handoffs=tuple(self._handoffs),
            error=error,
            cause=cause,
        )
        return self._receipt

    @staticmethod
    def _classify(  # noqa: PLR0911
        error: BaseException | None,
        hops: list[HopRecord],
    ) -> ChainOutcome:
        if error is None:
            return ChainOutcome.COMPLETED

        first = next((hop for hop in hops if hop.label is HopLabel.FIRST), None)
        second = next((hop for hop in hops if hop.label is HopLabel.SECOND), None)

        # A handoff exists exactly when the first hop produced a stream
        # and the second hop recorded receiving it.  Attribution is
        # derived from this state rather than from the final exception
        # type, so identical ``ProxyError`` failures on different hops
        # are classified correctly.
        handed_over = (
            first is not None
            and first.stream_id is not None
            and second is not None
            and second.handoff_received
        )

        second_failed = second is not None and second.status is HopStatus.FAILED
        second_kind = second.failure_kind if second is not None else None

        # Active cancellation is authoritative from the exception that
        # escaped the root call.  A timeout also cancels the in-flight
        # await internally, but the connect wrapper translates it into
        # ProxyTimeoutError before the receipt is finalized.
        root_is_cancellation = isinstance(error, asyncio_cancelled_error())

        # Cancellation after the handle was handed to the second hop.
        if root_is_cancellation and handed_over:
            return ChainOutcome.CANCELLED

        # The first (previous) hop never handed a stream over: whatever
        # the final exception type is, the second hop never ran.
        if not handed_over:
            return ChainOutcome.PRIOR_HOP_FAILED

        # The chain reached the second hop and its negotiation was
        # rejected by the peer.
        if second_failed and second_kind == FAILURE_REJECTED:
            return ChainOutcome.REJECTED
        if _chain_has_reply_error(error):
            return ChainOutcome.REJECTED

        # Cancellation at the chain edge (no recorded handoff) or any
        # other failure such as a timeout translated to ProxyTimeoutError.
        if root_is_cancellation:
            return ChainOutcome.CANCELLED
        return ChainOutcome.FAILED


def asyncio_cancelled_error() -> type[BaseException]:
    """Return asyncio.CancelledError without importing asyncio at module
    import time for the sync-only users of this module."""
    import asyncio

    return asyncio.CancelledError


def _chain_has_reply_error(error: BaseException | None) -> bool:
    seen: set[int] = set()
    current: BaseException | None = error
    while current is not None and id(current) not in seen:
        seen.add(id(current))
        if type(current).__name__ == "ReplyError":
            return True
        current = current.__cause__ or current.__context__
    return False
