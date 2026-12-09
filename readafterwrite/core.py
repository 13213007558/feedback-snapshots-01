"""Read-your-writes visibility protocol across two independent PostgreSQL instances.

The incident behind FB-20261209-SS-T13: a write is committed and its
confirmation number is returned on one PostgreSQL timeline, while the follow-up
query is routed to a second, independent instance.  Instance-global positions
(sequence high-water marks, WAL LSNs, transaction counters) are produced by
separate histories and therefore cannot be compared across the two sides.

The protocol here never compares global progress.  Satisfaction of a confirmed
write is decided per confirmation number with a *per-number monotonic version
gate*:

* the write receipt records the exact ``(number, version)`` that was confirmed
  on its origin side;
* a read against any target side inspects the newest committed version of that
  same number visible on *that* side;
* ``observed >= required``  -> ``READY`` (the answer satisfies the receipt);
* absent or older            -> ``WAITING`` with the observed version/reason
                                 (never an empty "not found", never the stale
                                 payload presented as the confirmed version).

The waiting decision is returned immediately: reads for other numbers keep
being served instead of blocking the whole fleet on catch-up.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Optional


class Side(str, Enum):
    """One of the two independent PostgreSQL timelines in a cutover drill."""

    OLD = "old"
    NEW = "new"

    @property
    def other(self) -> "Side":
        return Side.NEW if self is Side.OLD else Side.OLD

    @classmethod
    def parse(cls, value: str) -> "Side":
        try:
            return cls(value.lower())
        except ValueError as exc:  # pragma: no cover - defensive
            raise ValueError(f"unknown database side: {value!r}") from exc


class GateStatus(str, Enum):
    """Result of evaluating a confirmed number against one read target."""

    READY = "ready"
    WAITING = "waiting"


class WaitReason(str, Enum):
    VISIBLE = "visible"
    ABSENT = "absent"
    BEHIND = "behind_generation"


@dataclass(frozen=True)
class Receipt:
    """The call receipt handed to the customer after a healthy confirmed write."""

    number: str
    version: int
    origin: Side
    xid: Optional[int] = None
    seq: Optional[int] = None
    payload: Optional[str] = None

    @property
    def coordinate(self) -> tuple[str, int]:
        return (self.number, self.version)


@dataclass(frozen=True)
class SideView:
    """What one concrete instance can currently show for one confirmation number.

    All evidence fields are local to that instance's own transaction history.
    ``lsn``/``snapshot_xid`` are displayed for the terminal side-by-side
    comparison only; they are never used in the cross-side version gate.
    """

    side: Side
    present: bool
    version: Optional[int] = None
    origin: Optional[Side] = None
    xid: Optional[int] = None
    seq: Optional[int] = None
    payload: Optional[str] = None
    committed_at: Optional[str] = None
    snapshot_xid: Optional[int] = None
    lsn: Optional[str] = None
    total_versions: Optional[int] = None
    max_seq: Optional[int] = None


@dataclass(frozen=True)
class GateDecision:
    """The explicit read state for one confirmation number on one target."""

    status: GateStatus
    number: str
    target: Side
    required_version: int
    observed_version: Optional[int]
    reason: WaitReason
    view: SideView
    row: Optional[dict[str, Any]] = None

    @property
    def is_ready(self) -> bool:
        return self.status is GateStatus.READY

    def public_dict(self) -> dict[str, Any]:
        return {
            "status": self.status.value,
            "number": self.number,
            "target": self.target.value,
            "required_version": self.required_version,
            "observed_version": self.observed_version,
            "reason": self.reason.value,
            "served_version": self.observed_version if self.is_ready else None,
        }


def decide_gate(
    *,
    number: str,
    target: Side,
    required_version: int,
    view: SideView,
    row: Optional[dict[str, Any]] = None,
) -> GateDecision:
    """Apply the per-number version gate to one side's committed view.

    This is the single correctness chokepoint used by both the asyncpg
    gateway and the in-memory test backend.  It is intentionally pure.
    """

    if not view.present or view.version is None:
        return GateDecision(
            status=GateStatus.WAITING,
            number=number,
            target=target,
            required_version=required_version,
            observed_version=None,
            reason=WaitReason.ABSENT,
            view=view,
            row=None,
        )

    if view.version < required_version:
        # The side has a row for the number, but it is an older generation.
        # Returning its payload as the answer would be the read-your-writes
        # regression ("过一会儿又读出更旧版本").  Report WAITING instead.
        return GateDecision(
            status=GateStatus.WAITING,
            number=number,
            target=target,
            required_version=required_version,
            observed_version=view.version,
            reason=WaitReason.BEHIND,
            view=view,
            row=row,
        )

    return GateDecision(
        status=GateStatus.READY,
        number=number,
        target=target,
        required_version=required_version,
        observed_version=view.version,
        reason=WaitReason.VISIBLE,
        view=view,
        row=row,
    )


@dataclass
class CutoverState:
    """Routing generation for the interface layer.

    ``write_side`` is the single authoritative instance that accepts new
    confirmations; ``read_side`` is where customer queries are routed.  A
    cutover/switch-back bumps ``generation`` and moves both pointers, which
    also drives asyncpg pool generation invalidation so pooled connections can
    never carry session state across a topology change.
    """

    write_side: Side = Side.OLD
    read_side: Side = Side.OLD
    generation: int = 0
    history: list[tuple[int, str, str]] = field(default_factory=list)

    def switch(
        self,
        target: Side,
        *,
        note: str = "cutover",
    ) -> int:
        self.generation += 1
        previous_write = self.write_side
        previous_read = self.read_side
        self.write_side = target
        self.read_side = target
        self.history.append(
            (self.generation, f"{previous_write.value}->{target.value}", note)
        )
        return self.generation

    def route_reads_to(self, side: Side) -> None:
        """Move only the read pointer (used by mixed-routing drills)."""

        self.read_side = side


class ReceiptLedger:
    """Process-local authority for receipts issued by this interface process.

    In a multi-process deployment the same information is durably stored in
    the ``t13_versions`` tables on the origin instances and discovered via
    :meth:`ReadAfterWriteGateway.resolve_required`; the in-process ledger is
    the fast path for the process that served the confirming write and gave
    the customer the number.
    """

    def __init__(self) -> None:
        self._receipts: dict[str, Receipt] = {}

    def remember(self, receipt: Receipt) -> Receipt:
        existing = self._receipts.get(receipt.number)
        if existing is None or receipt.version >= existing.version:
            self._receipts[receipt.number] = receipt
        return receipt

    def get(self, number: str) -> Optional[Receipt]:
        return self._receipts.get(number)

    def all(self) -> list[Receipt]:
        return [self._receipts[k] for k in sorted(self._receipts)]

    def __len__(self) -> int:
        return len(self._receipts)
