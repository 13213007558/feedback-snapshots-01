from __future__ import annotations

from collections.abc import Callable, Sequence
from dataclasses import dataclass
from enum import Enum
from typing import Protocol, runtime_checkable

from ..abc import AnyByteStream
from ._resources import aclose_forcefully
from ._tasks import create_task_group

__all__ = (
    "AllCandidatesFailedError",
    "ApprovalDeniedError",
    "ApprovalRegistry",
    "AttemptOutcome",
    "AttemptRecord",
    "RaceResult",
    "StreamDialer",
    "race_connect",
)


@runtime_checkable
class StreamDialer(Protocol):
    """Dials a single candidate address and returns a connected byte stream."""

    async def dial(self, address: str) -> AnyByteStream: ...


class AttemptOutcome(Enum):
    """What happened to a single candidate address during the race."""

    #: The attempt task was paused (cancelled) before it ever invoked the dialer, so
    #: no connection was started. Use ``dial_started`` to detect this reliably.
    not_attempted = "not_attempted"
    #: The approval registry refused this address before or during the attempt.
    denied = "denied"
    #: The dial itself raised an :class:`OSError`.
    failed = "failed"
    #: The dial had started but lost the race, so the attempt was paused/cancelled.
    cancelled = "cancelled"
    #: This address won the race and produced the selected stream.
    winner = "winner"


@dataclass
class AttemptRecord:
    """
    The fate of one candidate address.

    :param address: the candidate address
    :param outcome: how the candidate fared
    :param dial_started: ``True`` if the dialer was actually invoked for this
        address, ``False`` if it never got that far
    :param error: the error raised by the dialer, when :attr:`outcome` is
        :attr:`AttemptOutcome.failed`

    """

    address: str
    outcome: AttemptOutcome = AttemptOutcome.not_attempted
    dial_started: bool = False
    error: OSError | None = None


@dataclass
class RaceResult:
    """
    The outcome of a multi-address connection race.

    :param winner: the stream produced by the winning candidate
    :param winner_address: the address that produced :attr:`winner`
    :param attempts: one :class:`AttemptRecord` per candidate, in input order

    """

    winner: AnyByteStream
    winner_address: str
    attempts: list[AttemptRecord]


class ApprovalDeniedError(PermissionError):
    """Raised when an address is not (or is no longer) registered for deployment."""


class AllCandidatesFailedError(OSError):
    """
    Raised when none of the candidate addresses could be connected to.

    :param attempts: the per-address report, so callers can still tell which
        candidates were actually tried (``dial_started is True``) and which never
        started after the race fails

    """

    def __init__(self, attempts: Sequence[AttemptRecord]) -> None:
        super().__init__("none of the candidate addresses could be connected to")
        self.attempts = list(attempts)


class ApprovalRegistry:
    """
    Holds the set of addresses currently approved for deployment.

    The registry is mutable: an address that was approved when a race started can be
    revoked while attempts are still in flight, in which case any in-flight attempt for
    that address is rejected the next time the registry is consulted.

    """

    def __init__(self, registered: Sequence[str] = ()) -> None:
        self._registered: set[str] = set(registered)

    def register(self, address: str) -> None:
        """Add an address to the set of approved deployment targets."""

        self._registered.add(address)

    def revoke(self, address: str) -> None:
        """Tighten the rules by removing an address from the approved set."""

        self._registered.discard(address)

    def is_registered(self, address: str) -> bool:
        """Return ``True`` if the address may currently be used."""

        return address in self._registered

    def require_registered(self, address: str) -> None:
        """Raise :class:`ApprovalDeniedError` if the address is not approved."""

        if not self.is_registered(address):
            raise ApprovalDeniedError(f"address {address!r} is not approved")


async def race_connect(
    dialer: StreamDialer,
    addresses: Sequence[str],
    registry: ApprovalRegistry,
    *,
    on_attempt: Callable[[str], None] | None = None,
) -> RaceResult:
    """
    Race several candidate addresses in parallel and return the first usable stream.

    Every address is attempted concurrently using a task group. An address is only
    contacted if the :class:`ApprovalRegistry` still approves it, both immediately
    before dialing and again once a connection has been established (so a rule that
    tightens while the result is pending is honored). Each candidate gets an
    :class:`AttemptRecord`, making it possible to tell after an error which addresses
    were actually tried (``dial_started is True``) and which never started.

    The winning candidate cancels the task group scope, which pauses every other
    still-running attempt; any stream a loser already opened is closed before the race
    returns, so only the winner's stream remains open.

    :param dialer: object used to establish a stream for each address
    :param addresses: candidate addresses to try, in preference order
    :param registry: the currently approved deployment addresses
    :param on_attempt: optional callback invoked with an address once its dial is about
        to begin, useful for observing when an attempt actually starts
    :return: the winning stream together with a per-address attempt report
    :raises AllCandidatesFailedError: if no candidate produced a usable stream

    """
    if not addresses:
        raise ValueError("at least one address is required")

    from .. import get_cancelled_exc_class

    records: dict[str, AttemptRecord] = {
        address: AttemptRecord(address=address) for address in addresses
    }
    loser_streams: list[AnyByteStream] = []
    winner: dict[str, AnyByteStream] = {}
    cancelled_exc = get_cancelled_exc_class()

    async def attempt(address: str) -> None:
        record = records[address]
        stream: AnyByteStream | None = None
        try:
            # Rules may tighten before this task even gets scheduled.
            registry.require_registered(address)

            record.dial_started = True
            if on_attempt is not None:
                on_attempt(address)

            stream = await dialer.dial(address)

            # Re-check after the (potentially long) dial: approval can be revoked
            # while we were waiting for the result.
            registry.require_registered(address)
        except cancelled_exc:
            # Losing the race pauses this attempt. Close anything already opened so
            # only the winner keeps an open stream.
            if stream is not None:
                await aclose_forcefully(stream)
            if record.outcome is AttemptOutcome.not_attempted:
                # A task paused before its first checkpoint never actually dialed; one
                # that had started dialing is reported as cancelled.
                record.outcome = (
                    AttemptOutcome.cancelled
                    if record.dial_started
                    else AttemptOutcome.not_attempted
                )
            raise
        except ApprovalDeniedError:
            # Rules may tighten while a dial is in flight; close a stream that was
            # already opened before the post-dial recheck rejected the address.
            if stream is not None:
                await aclose_forcefully(stream)
            record.outcome = AttemptOutcome.denied
            return
        except OSError as exc:
            record.outcome = AttemptOutcome.failed
            record.error = exc
            return

        if winner:
            # Another candidate finished first while we were dialing.
            await stream.aclose()
            loser_streams.append(stream)
            record.outcome = AttemptOutcome.cancelled
            return

        winner[address] = stream
        record.outcome = AttemptOutcome.winner
        tg.cancel_scope.cancel()

    async with create_task_group() as tg:
        for address in addresses:
            tg.start_soon(attempt, address)

    ordered = [records[address] for address in addresses]
    if not winner:
        raise AllCandidatesFailedError(ordered)

    winner_address, winner_stream = next(iter(winner.items()))

    # Defensive: make sure no loser stream escaped open.
    for stream in loser_streams:
        await aclose_forcefully(stream)

    return RaceResult(
        winner=winner_stream,
        winner_address=winner_address,
        attempts=ordered,
    )
