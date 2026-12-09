"""The reservation use-case.

``reserve`` is deliberately one transactional, idempotent operation. The flow
is the same against PostgreSQL and the in-memory gateway:

1. Serialise same-number writers with an advisory/transaction lock.
2. Read any existing row for the reservation number.
   * a confirmed row  -> idempotent ``DUPLICATE`` (never a second slot);
   * a rejected  row  -> safe to retry, bump the attempt counter;
   * a pending   row  -> the previous outcome is unknown, return ``IN_DOUBT``.
3. For a fresh attempt, check whether a *different* reservation already
   occupies the slot; if so return a hard ``CONFLICT``.
4. Insert a ``pending`` row, then commit the confirmation inside the same
   logical unit. A failure before the durable commit is ``RETRYABLE``; a failure
   whose commit status cannot be established becomes ``IN_DOUBT``.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime
from typing import Optional

from .database import ReservationGateway, ReservationRow
from .enums import ReservationOutcome, ReservationState
from .errors import (
    AlreadyOccupiedError,
    InDoubtError,
    RetryableReservationError,
    UnknownReservationError,
)
from .receipt import Receipt, build_receipt


# Connection/transient errors that leave the transaction uncommitted and are
# therefore safe to retry. Everything else propagates as an unexpected error.
_RETRIABLE_HINTS = (
    "connection",
    "timeout",
    "temporarily",
    "deadlock detected",
    "could not serialize",
    "server closed",
    "connection refused",
    "reset by peer",
    "broken pipe",
)


def _is_transient(exc: BaseException) -> bool:
    text = f"{type(exc).__name__} {exc}".lower()
    return any(hint in text for hint in _RETRIABLE_HINTS)


@dataclass(frozen=True, slots=True)
class ReservationRequest:
    reservation_id: str
    resource_id: str
    slot_start: datetime
    slot_end: datetime


class ReservationService:
    def __init__(
        self,
        gateway: ReservationGateway,
        *,
        receipt_store: Optional["ReceiptSink"] = None,
    ):
        self._db = gateway
        self._receipts = receipt_store

    # ------------------------------------------------------------------ API

    async def reserve(
        self, request: ReservationRequest
    ) -> ReservationOutcome:
        """Idempotently reserve a slot and persist the matching receipt."""
        receipt = await self._reserve_inner(request, attempt=1)
        if self._receipts is not None:
            await self._receipts.save(receipt)
        return receipt.outcome

    async def reserve_with_receipt(
        self, request: ReservationRequest
    ) -> Receipt:
        receipt = await self._reserve_inner(request, attempt=1)
        if self._receipts is not None:
            await self._receipts.save(receipt)
        return receipt

    async def get_state(self, reservation_id: str) -> ReservationState:
        row = await self._db.get(reservation_id)
        if row is None:
            raise UnknownReservationError(reservation_id)
        return row.state

    # ------------------------------------------------------------- internals

    async def _reserve_inner(
        self, request: ReservationRequest, *, attempt: int
    ) -> Receipt:
        transaction = getattr(self._db, "reservation_transaction", None)
        if transaction is not None:
            # SQL backend: one pinned connection, advisory lock and transaction
            # cover the whole read/check/write sequence atomically.
            async with transaction(request.reservation_id):
                return await self._reserve_locked(request, attempt=attempt)

        await self._db.acquire_reservation_lock(request.reservation_id)
        try:
            return await self._reserve_locked(request, attempt=attempt)
        finally:
            release = getattr(self._db, "release_lock", None)
            if release is not None:
                await release()

    async def _reserve_locked(
        self, request: ReservationRequest, *, attempt: int
    ) -> Receipt:
        existing = await self._db.get(request.reservation_id)
        if existing is not None:
            return await self._handle_existing(request, existing)
        return await self._create_new(request, attempt=attempt)

    async def _handle_existing(
        self, request: ReservationRequest, existing: ReservationRow
    ) -> Receipt:
        # Already committed: idempotent replay. The slot stays occupied once.
        if existing.state.is_confirmed:
            return build_receipt(
                reservation_id=request.reservation_id,
                outcome=ReservationOutcome.DUPLICATE,
                message="reservation already confirmed; no second slot occupied",
                attempt=existing.attempts,
            )

        # A prior attempt is still waiting on an unknown commit decision.
        if existing.state is ReservationState.PENDING:
            return build_receipt(
                reservation_id=request.reservation_id,
                outcome=ReservationOutcome.IN_DOUBT,
                message="previous commit outcome unknown; run recovery",
                attempt=existing.attempts,
            )

        # Rejected rows may be resubmitted. Confirm now if the slot is free.
        owner = await self._db.confirmed_owner(
            request.resource_id, request.slot_start
        )
        if owner is not None:
            return build_receipt(
                reservation_id=request.reservation_id,
                outcome=ReservationOutcome.CONFLICT,
                message="slot occupied by a different reservation",
                attempt=existing.attempts,
                owner_reservation=owner,
            )
        row = ReservationRow(
            reservation_id=request.reservation_id,
            resource_id=request.resource_id,
            slot_start=request.slot_start,
            slot_end=request.slot_end,
            state=ReservationState.PENDING,
            attempts=existing.attempts + 1,
        )
        return await self._commit_pending(row, prior_row=existing)

    async def _create_new(
        self, request: ReservationRequest, *, attempt: int
    ) -> Receipt:
        owner = await self._db.confirmed_owner(
            request.resource_id, request.slot_start
        )
        if owner is not None:
            return build_receipt(
                reservation_id=request.reservation_id,
                outcome=ReservationOutcome.CONFLICT,
                message="slot occupied by a different reservation",
                attempt=attempt,
                owner_reservation=owner,
            )

        row = ReservationRow(
            reservation_id=request.reservation_id,
            resource_id=request.resource_id,
            slot_start=request.slot_start,
            slot_end=request.slot_end,
            state=ReservationState.PENDING,
            attempts=attempt,
        )
        return await self._commit_pending(row, prior_row=None)

    async def _commit_pending(
        self, row: ReservationRow, *, prior_row: Optional[ReservationRow]
    ) -> Receipt:
        try:
            if prior_row is None:
                await self._db.insert_pending(row)
            confirmed = await self._db.confirm(row.reservation_id)
        except AlreadyOccupiedError as exc:
            # The partial unique index caught a real, cross-reservation race.
            return build_receipt(
                reservation_id=row.reservation_id,
                outcome=ReservationOutcome.CONFLICT,
                message="slot occupied by a different reservation",
                attempt=row.attempts,
                owner_reservation=exc.owner_reservation,
            )
        except InDoubtError:
            raise
        except Exception as exc:  # noqa: BLE001 - classified below
            return await self._classify_failure(row, exc)

        return build_receipt(
            reservation_id=confirmed.reservation_id,
            outcome=ReservationOutcome.CONFIRMED,
            message="slot reserved",
            attempt=confirmed.attempts,
        )

    async def _classify_failure(
        self, row: ReservationRow, exc: BaseException
    ) -> Receipt:
        """Decide whether a failed write is safely retriable or in-doubt.

        A transient error raised before the commit can take effect leaves no
        occupancy, so it is ``RETRYABLE``. If we cannot tell whether the commit
        reached the server (connection lost at commit time), the row remains
        ``pending`` and the caller gets ``IN_DOUBT`` until recovery resolves it.
        """
        in_doubt = isinstance(exc, InDoubtError) or self._happens_at_commit(exc)
        if in_doubt:
            try:
                await self._db.mark_in_doubt(
                    row.reservation_id, f"{type(exc).__name__}: {exc}"
                )
            except Exception:  # pragma: no cover - best-effort marker
                pass
            return build_receipt(
                reservation_id=row.reservation_id,
                outcome=ReservationOutcome.IN_DOUBT,
                message="commit outcome unknown; query or recover before retry",
                attempt=row.attempts,
            )

        if _is_transient(exc):
            return build_receipt(
                reservation_id=row.reservation_id,
                outcome=ReservationOutcome.RETRYABLE,
                message="transient failure; nothing committed, safe to retry",
                attempt=row.attempts,
            )

        # A non-transient, non-conflict error is unexpected; surface it.
        raise RetryableReservationError(
            f"reservation failed: {exc}", cause=exc
        ) from exc

    @staticmethod
    def _happens_at_commit(exc: BaseException) -> bool:
        text = f"{type(exc).__name__} {exc}".lower()
        return "commit" in text or "in doubt" in text or "in-doubt" in text


# Structural typing for the optional receipt sink.
class ReceiptSink:
    async def save(self, receipt: Receipt) -> None:  # pragma: no cover
        raise NotImplementedError
