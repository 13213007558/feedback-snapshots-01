"""Recovery for in-doubt reservations and cross-database cutover.

A reservation only stays ``pending`` when its COMMIT could not be confirmed to
the client. Recovery turns every such reservation into a terminal state by
asking the source of truth:

* if the commit actually landed (the row is confirmed / a slot is occupied),
  the number becomes ``RECOVERED_CONFIRMED``;
* otherwise it becomes ``RECOVERED_ABORTED`` and the slot stays free.

For a database cutover the same logic runs against both the old and the new
store, so reservations created before the switch still reach one terminal
state afterwards.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Optional

from .database import ReservationGateway, ReservationRow
from .enums import ReservationOutcome, ReservationState
from .errors import UnknownReservationError
from .receipt import Receipt, build_receipt


@dataclass(frozen=True, slots=True)
class RecoveryResult:
    reservation_id: str
    outcome: ReservationOutcome
    previous_state: ReservationState


class RecoveryCoordinator:
    def __init__(
        self,
        current: ReservationGateway,
        *,
        legacy: Optional[ReservationGateway] = None,
        receipt_sink: Optional["ReceiptSink"] = None,
    ):
        self._current = current
        self._legacy = legacy
        self._receipts = receipt_sink

    async def recover_one(self, reservation_id: str) -> RecoveryResult:
        row, gateway = await self._find(reservation_id)
        if row is None:
            raise UnknownReservationError(reservation_id)
        if row.state is ReservationState.PENDING:
            return await self._resolve(row, gateway)
        # A non-pending row is already durable. A plain ``confirmed`` row that
        # we are asked to recover represents a commit that landed while the
        # client was in-doubt; normalise it to the explicit recovered terminal
        # state so its origin and outcome are unambiguous.
        if row.state is ReservationState.CONFIRMED:
            await gateway.set_state(
                reservation_id,
                ReservationState.RECOVERED_CONFIRMED,
                row.last_error,
            )
            return RecoveryResult(
                reservation_id=reservation_id,
                outcome=ReservationOutcome.RECOVERED_CONFIRMED,
                previous_state=row.state,
            )
        return RecoveryResult(
            reservation_id=reservation_id,
            outcome=self._outcome_for(row.state),
            previous_state=row.state,
        )

    async def recover_all_pending(self) -> list[RecoveryResult]:
        results: list[RecoveryResult] = []
        pending = await self._current.list_pending()
        if self._legacy is not None:
            pending.extend(await self._legacy.list_pending())
        # De-duplicate by id; the current store wins if both know the number.
        seen: set[str] = set()
        for row in pending:
            if row.reservation_id in seen:
                continue
            seen.add(row.reservation_id)
            results.append(await self.recover_one(row.reservation_id))
        return results

    async def query(self, reservation_id: str) -> Receipt:
        """Return a current, queryable receipt for any reservation.

        In-doubt rows are resolved on demand so a recovered item can always be
        queried, satisfying "pending items become queryable after recovery".
        """
        row, _gateway = await self._find(reservation_id)
        if row is None:
            raise UnknownReservationError(reservation_id)
        if row.state is ReservationState.PENDING:
            result = await self.recover_one(reservation_id)
            row, _gateway = await self._find(reservation_id)
            assert row is not None
            outcome = result.outcome
        else:
            outcome = self._outcome_for(row.state)
        receipt = build_receipt(
            reservation_id=reservation_id,
            outcome=outcome,
            message=f"state={row.state.value}",
            attempt=row.attempts,
        )
        return receipt

    async def _find(
        self, reservation_id: str
    ) -> tuple[Optional[ReservationRow], Optional[ReservationGateway]]:
        row = await self._current.get(reservation_id)
        if row is not None:
            return row, self._current
        if self._legacy is not None:
            legacy_row = await self._legacy.get(reservation_id)
            if legacy_row is not None:
                return legacy_row, self._legacy
        return None, None

    async def _resolve(
        self, row: ReservationRow, gateway: ReservationGateway
    ) -> RecoveryResult:
        previous = row.state
        committed = await self._was_committed(gateway, row)
        if committed:
            new_state = ReservationState.RECOVERED_CONFIRMED
            outcome = ReservationOutcome.RECOVERED_CONFIRMED
        else:
            new_state = ReservationState.RECOVERED_ABORTED
            outcome = ReservationOutcome.RECOVERED_ABORTED
        await gateway.set_state(
            row.reservation_id,
            new_state,
            None if committed else "commit did not take effect",
        )
        result = RecoveryResult(
            reservation_id=row.reservation_id,
            outcome=outcome,
            previous_state=previous,
        )
        if self._receipts is not None:
            await self._receipts.save(
                build_receipt(
                    reservation_id=row.reservation_id,
                    outcome=outcome,
                    message=f"recovered from {previous.value}",
                    attempt=row.attempts,
                )
            )
        return result

    async def _was_committed(
        self, gateway: ReservationGateway, row: ReservationRow
    ) -> bool:
        """Determine the real commit outcome.

        A direct row read is authoritative when the row has already left
        ``pending``. If it is still pending we ask the slot itself: if this
        reservation owns the slot occupancy the commit landed, otherwise it did
        not. The lookup is idempotent and safe to repeat.
        """
        fresh = await gateway.get(row.reservation_id)
        if fresh is not None and fresh.state.is_confirmed:
            return True
        if fresh is not None and fresh.state is ReservationState.REJECTED:
            return False
        owner = await gateway.confirmed_owner(row.resource_id, row.slot_start)
        return owner == row.reservation_id

    @staticmethod
    def _outcome_for(state: ReservationState) -> ReservationOutcome:
        mapping = {
            ReservationState.CONFIRMED: ReservationOutcome.CONFIRMED,
            ReservationState.RECOVERED_CONFIRMED:
                ReservationOutcome.RECOVERED_CONFIRMED,
            ReservationState.REJECTED: ReservationOutcome.RETRYABLE,
            ReservationState.RECOVERED_ABORTED:
                ReservationOutcome.RECOVERED_ABORTED,
        }
        return mapping[state]


class InMemoryReceiptStore:
    """Dict-backed :class:`~reservation.receipt.ReceiptStore`."""

    def __init__(self) -> None:
        self._receipts: dict[str, Receipt] = {}

    async def save(self, receipt: Receipt) -> None:
        # One receipt per reservation number; later recovery receipts supersede
        # earlier in-doubt ones rather than blending two categories together.
        self._receipts[receipt.reservation_id] = receipt

    async def get(self, reservation_id: str) -> Optional[Receipt]:
        return self._receipts.get(reservation_id)

    def all(self) -> dict[str, Receipt]:
        return dict(self._receipts)


class ReceiptSink:  # pragma: no cover - structural typing aid
    async def save(self, receipt: Receipt) -> None:
        raise NotImplementedError
