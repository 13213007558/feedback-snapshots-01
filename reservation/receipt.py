"""Client receipts.

A receipt is the durable record of what a client should be told for a given
reservation number. Each reservation owns exactly one receipt category, so the
old/new database feedback cannot be merged into a single ambiguous response:
the receipt is always keyed by reservation id and read back as a whole.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime
from typing import Optional, Protocol

from .enums import ReservationOutcome


@dataclass(frozen=True, slots=True)
class Receipt:
    reservation_id: str
    outcome: ReservationOutcome
    message: str
    attempt: int
    owner_reservation: Optional[str] = None
    created_at: Optional[datetime] = None

    def to_dict(self) -> dict:
        return {
            "reservation_id": self.reservation_id,
            "outcome": self.outcome.value,
            "message": self.message,
            "attempt": self.attempt,
            "owner_reservation": self.owner_reservation,
            "created_at": self.created_at.isoformat() if self.created_at else None,
        }


class ReceiptStore(Protocol):
    async def save(self, receipt: Receipt) -> None: ...

    async def get(self, reservation_id: str) -> Optional[Receipt]: ...


def build_receipt(
    *,
    reservation_id: str,
    outcome: ReservationOutcome,
    message: str,
    attempt: int,
    owner_reservation: Optional[str] = None,
) -> Receipt:
    """Single constructor so every receipt carries the same required fields."""
    return Receipt(
        reservation_id=reservation_id,
        outcome=outcome,
        message=message,
        attempt=attempt,
        owner_reservation=owner_reservation,
    )
