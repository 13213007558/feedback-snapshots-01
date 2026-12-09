"""Typed errors so callers can react differently to each reservation result."""

from __future__ import annotations

from typing import Any, Mapping, Optional


class ReservationError(Exception):
    """Base class for every reservation failure."""


class ConflictError(ReservationError):
    """The requested slot cannot be taken.

    ``owner_reservation`` identifies the reservation that already holds the
    slot. It is ``None`` only when that owner is genuinely unknown.
    """

    def __init__(self, message: str, *, owner_reservation: Optional[str] = None):
        super().__init__(message)
        self.owner_reservation = owner_reservation


class AlreadyOccupiedError(ConflictError):
    """A *different* confirmed reservation already occupies the slot.

    This is a hard business conflict: retrying the same request will not help.
    """


class DuplicateReservationError(ConflictError):
    """The caller retried a reservation number that is already confirmed.

    This is not an error condition for the business: the slot is occupied
    exactly once and the existing reservation is returned. It is modelled as an
    exception so that generic error handling can still see it, while the
    service maps it to the idempotent ``DUPLICATE`` receipt by default.
    """


class RetryableReservationError(ReservationError):
    """A transient failure occurred before any durable commit.

    The same reservation number may be resubmitted safely; idempotency keys
    guarantee it will never occupy a second slot.
    """

    def __init__(self, message: str, *, cause: Optional[BaseException] = None):
        super().__init__(message)
        self.__cause__ = cause


class InDoubtError(ReservationError):
    """The connection was lost around COMMIT and the result is unknown.

    The reservation row stays in ``PENDING`` until :class:`RecoveryCoordinator`
    resolves it. Retrying blindly is forbidden until the state is known.
    """

    def __init__(
        self,
        message: str,
        *,
        reservation_id: str,
        cause: Optional[BaseException] = None,
        details: Optional[Mapping[str, Any]] = None,
    ):
        super().__init__(message)
        self.reservation_id = reservation_id
        self.__cause__ = cause
        self.details = dict(details or {})


class UnknownReservationError(ReservationError):
    """No reservation exists for the supplied id."""

    def __init__(self, reservation_id: str):
        super().__init__(f"unknown reservation: {reservation_id}")
        self.reservation_id = reservation_id
