"""Distinct lifecycle states for a reservation.

The narrative calls for three visibly different kinds of feedback:

* a *real* conflict (the slot is taken by a *different* reservation) versus a
  duplicate retry of our own reservation;
* a transient, *retriable* failure where nothing was committed;
* an *in-doubt* submission whose commit outcome is not yet known.

Modelling these as separate states keeps client receipts from blurring
together and gives every reservation number one unambiguous terminal state.
"""

from __future__ import annotations

import enum


class ReservationState(str, enum.Enum):
    """Persistent state stored on the reservation row."""

    # The request was accepted but its COMMIT outcome is not yet known.
    PENDING = "pending"
    # The slot was reserved and the transaction committed.
    CONFIRMED = "confirmed"
    # The request definitely did not take the slot (rolled back / rejected).
    REJECTED = "rejected"
    # An earlier in-doubt request was proven committed during recovery.
    RECOVERED_CONFIRMED = "recovered_confirmed"
    # An earlier in-doubt request was proven rolled back during recovery.
    RECOVERED_ABORTED = "recovered_aborted"

    @property
    def is_terminal(self) -> bool:
        return self in _TERMINAL_STATES

    @property
    def is_confirmed(self) -> bool:
        return self in _CONFIRMED_STATES


_TERMINAL_STATES = frozenset(
    {
        ReservationState.CONFIRMED,
        ReservationState.REJECTED,
        ReservationState.RECOVERED_CONFIRMED,
        ReservationState.RECOVERED_ABORTED,
    }
)
_CONFIRMED_STATES = frozenset(
    {ReservationState.CONFIRMED, ReservationState.RECOVERED_CONFIRMED}
)


class ReservationOutcome(str, enum.Enum):
    """What a single ``reserve`` call should tell the caller.

    These are the *receipt* categories. They never collapse into one another,
    which is what prevents the two kinds of client feedback from mixing.
    """

    # A new slot was occupied by this call.
    CONFIRMED = "confirmed"
    # The same reservation number had already confirmed the slot; idempotent
    # replay returns the existing occupancy instead of taking a second slot.
    DUPLICATE = "duplicate"
    # The slot is held by a *different* reservation. Hard conflict, do not
    # blindly retry.
    CONFLICT = "conflict"
    # Nothing was committed and the attempt may safely be retried.
    RETRYABLE = "retryable"
    # The commit result is unknown; query/recover before doing anything else.
    IN_DOUBT = "in_doubt"
    # Recovery determined the earlier attempt had committed.
    RECOVERED_CONFIRMED = "recovered_confirmed"
    # Recovery determined the earlier attempt had rolled back.
    RECOVERED_ABORTED = "recovered_aborted"
