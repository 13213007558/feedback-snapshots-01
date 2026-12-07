"""Contract tests for one-shot notification claiming on the local event broker.

The monitored component registers a *one-shot, type-filtered* subscription on
APScheduler's :class:`~apscheduler.eventbrokers.local.LocalEventBroker`. The
contract under test has four distinct stages that must not be conflated:

1. **Filtering** -- only notifications of the registered event type reach the
   monitor; unrelated notifications leave the subscription untouched.
2. **Claiming** -- the one-shot token is consumed while
   ``publish_local`` schedules delivery, i.e. before the handoff callback runs.
3. **Delivery** -- the synchronous handoff runs through the broker's shared
   single-slot thread limiter (and may therefore queue behind a blocking
   callback), while asynchronous handoffs/residents progress on the event loop.
4. **Failure retirement** -- a handoff exception is reported through the
   broker logger and never revives or retries the consumed claim.

The scenarios below exercise these stages with the real broker and real
threads/tasks, using gates and deadlines instead of fixed sleeps.
"""

from __future__ import annotations

import logging
import threading
from collections.abc import AsyncIterator, Callable
from contextlib import AsyncExitStack, asynccontextmanager
from logging import Logger

import attrs
import pytest
from _pytest.logging import LogCaptureFixture
from anyio import fail_after, sleep

from apscheduler._events import Event
from apscheduler.abc import Subscription
from apscheduler.eventbrokers.base import LocalSubscription
from apscheduler.eventbrokers.local import LocalEventBroker

pytestmark = pytest.mark.anyio


# ---------------------------------------------------------------------------
# Contract event codes.  For the local broker the event class name is the
# notification "code" (the same identifier external brokers put on the wire).
# ---------------------------------------------------------------------------


@attrs.define(kw_only=True, frozen=True)
class HandoffClaimNotice(Event):
    """The single notification type the monitored one-shot handoff claims."""

    sequence: int = 0


@attrs.define(kw_only=True, frozen=True)
class UnrelatedNoiseNotice(Event):
    """A notification of a different type that must not consume the claim."""

    sequence: int = 0


@attrs.define(kw_only=True, frozen=True)
class ThreadSlotOccupied(Event):
    """Trigger for the blocking synchronous callback that holds the thread slot."""


CLAIM_CODE = HandoffClaimNotice.__name__
UNRELATED_CODE = UnrelatedNoiseNotice.__name__
SLOT_CODE = ThreadSlotOccupied.__name__


# ---------------------------------------------------------------------------
# Test doubles for the monitor's handoff programs (sync and async versions).
# ---------------------------------------------------------------------------


class SyncHandoffSink:
    """Synchronous handoff: records the delivered codes and signals completion."""

    def __init__(self) -> None:
        self.codes: list[str] = []
        self.sequences: list[int] = []
        self.completed = threading.Event()

    def __call__(self, event: HandoffClaimNotice) -> None:
        self.codes.append(type(event).__name__)
        self.sequences.append(event.sequence)
        self.completed.set()


class AsyncHandoffSink:
    """Asynchronous handoff: records the delivered codes on the event loop."""

    def __init__(self) -> None:
        self.codes: list[str] = []
        self.sequences: list[int] = []

    async def __call__(self, event: HandoffClaimNotice) -> None:
        self.codes.append(type(event).__name__)
        self.sequences.append(event.sequence)


# ---------------------------------------------------------------------------
# Small synchronization / lifecycle helpers.
# ---------------------------------------------------------------------------


@asynccontextmanager
async def started_local_broker(logger: Logger) -> AsyncIterator[LocalEventBroker]:
    broker = LocalEventBroker()
    async with AsyncExitStack() as exit_stack:
        await broker.start(exit_stack, logger)
        yield broker


async def settle(delay: float = 0.05) -> None:
    """Yield to the event loop so already-scheduled delivery tasks can advance."""
    await sleep(delay)


async def wait_until(
    predicate: Callable[[], bool], *, description: str, timeout: float = 5.0
) -> None:
    """Poll ``predicate`` until it is true, failing with a deadline otherwise."""
    with fail_after(timeout):
        while not predicate():
            await sleep(0.01)


def claim_token(subscription: Subscription) -> object:
    # ``BaseEventBroker.subscribe`` returns a ``LocalSubscription`` carrying the
    # token the broker removes while claiming a one-shot notification.
    assert isinstance(subscription, LocalSubscription)
    return subscription.token


def delivery_error_records(
    caplog: LogCaptureFixture, event_code: str
) -> list[logging.LogRecord]:
    needle = f"Error delivering {event_code} event"
    return [
        record
        for record in caplog.records
        if record.levelno >= logging.ERROR and record.getMessage().startswith(needle)
    ]


# ---------------------------------------------------------------------------
# Filtering + basic one-shot claim criterion (asynchronous handoff).
# ---------------------------------------------------------------------------


async def test_unrelated_notifications_do_not_consume_the_one_shot_claim(
    caplog: LogCaptureFixture, logger: Logger
) -> None:
    received: list[tuple[str, int]] = []

    async def monitor_handoff(event: HandoffClaimNotice) -> None:
        received.append((type(event).__name__, event.sequence))

    async with started_local_broker(logger) as broker:
        subscription = broker.subscribe(
            monitor_handoff, [HandoffClaimNotice], one_shot=True
        )
        token = claim_token(subscription)
        assert token in broker._subscriptions

        # An unrelated notification is filtered out and leaves the subscription.
        await broker.publish(UnrelatedNoiseNotice(sequence=1))
        await settle()
        assert received == []
        assert token in broker._subscriptions

        # The first matching notification consumes the claim at dispatch time.
        await broker.publish(HandoffClaimNotice(sequence=1))
        assert token not in broker._subscriptions

        await wait_until(
            lambda: len(received) == 1, description="first matching handoff ran"
        )
        assert received == [(CLAIM_CODE, 1)]

        # A second matching notification finds no live one-shot subscription.
        await broker.publish(HandoffClaimNotice(sequence=2))
        await settle()
        assert received == [(CLAIM_CODE, 1)]

    assert delivery_error_records(caplog, CLAIM_CODE) == []
    assert delivery_error_records(caplog, UNRELATED_CODE) == []


# ---------------------------------------------------------------------------
# Flagship synchronous scenario from the contract brief:
#
#   block the broker's single sync thread slot with a sync callback,
#   publish two matching notices back-to-back, let the resident async
#   listener keep processing, release the blocking callback so it records
#   one ordinary error, then verify the codes received, the externally
#   logged error and the handoff that genuinely completes at normal exit.
# ---------------------------------------------------------------------------


async def test_sync_claim_is_consumed_while_handoff_queued_and_error_is_recorded(
    caplog: LogCaptureFixture, logger: Logger
) -> None:
    occupier_entered = threading.Event()
    release_occupier = threading.Event()

    async_resident_seen: list[tuple[str, int]] = []

    def slot_occupier(event: ThreadSlotOccupied) -> None:
        # Runs inside the broker's shared ``CapacityLimiter(1)`` thread quota.
        occupier_entered.set()
        if not release_occupier.wait(timeout=15):
            raise RuntimeError("slot occupier was never released")
        # Released now: report one ordinary (non-cancellation) error.
        raise RuntimeError("ordinary synchronous callback failure")

    async def resident_async_listener(event: HandoffClaimNotice) -> None:
        # The always-on asynchronous resident keeps processing notifications
        # while the synchronous thread quota is saturated.
        async_resident_seen.append((type(event).__name__, event.sequence))

    sync_handoff = SyncHandoffSink()

    async with started_local_broker(logger) as broker:
        # The local broker serializes every synchronous delivery behind one slot.
        assert broker._thread_limiter.total_tokens == 1

        broker.subscribe(slot_occupier, [ThreadSlotOccupied], is_async=False)
        broker.subscribe(resident_async_listener, [HandoffClaimNotice])
        monitor_subscription = broker.subscribe(
            sync_handoff,
            [HandoffClaimNotice],
            one_shot=True,
            is_async=False,
        )
        monitor_token = claim_token(monitor_subscription)

        # Step 1: occupy the broker's thread slot with the blocking sync callback.
        await broker.publish(ThreadSlotOccupied())
        await wait_until(
            occupier_entered.is_set, description="slot occupier entered worker thread"
        )
        assert broker._thread_limiter.borrowed_tokens == 1

        # Step 2: send two matching notifications consecutively, with no await
        # between the publishes that would let delivery tasks run first.
        await broker.publish(HandoffClaimNotice(sequence=1))
        # Claiming happens at scheduling time: the one-shot token is already gone
        # even though the sync handoff has not acquired the thread slot yet.
        assert monitor_token not in broker._subscriptions
        await broker.publish(HandoffClaimNotice(sequence=2))

        # Let the newly scheduled delivery tasks reach their queue positions.
        await settle(0.15)

        # Step 3: the monitor's sync handoff is still queued behind the occupier...
        assert sync_handoff.codes == []
        assert not sync_handoff.completed.is_set()
        assert broker._thread_limiter.borrowed_tokens == 1

        # ...while the resident asynchronous listener processed both notices.
        await wait_until(
            lambda: len(async_resident_seen) == 2,
            description="resident async listener processed both matching notices",
        )
        assert async_resident_seen == [(CLAIM_CODE, 1), (CLAIM_CODE, 2)]

        # The occupier has not failed yet, so no delivery error is externally
        # recorded at this point.
        assert delivery_error_records(caplog, SLOT_CODE) == []

        # Step 4: release the blocking sync callback; it raises once.
        release_occupier.set()

        # The queued one-shot sync handoff acquires the freed slot and completes
        # for real, carrying the code of the first claimed notification.
        await wait_until(
            sync_handoff.completed.is_set,
            timeout=10,
            description="queued synchronous handoff actually completed",
        )
        await wait_until(
            lambda: len(delivery_error_records(caplog, SLOT_CODE)) == 1,
            timeout=10,
            description="ordinary occupier error was logged externally",
        )

        error_records = delivery_error_records(caplog, SLOT_CODE)
        assert len(error_records) == 1
        error_record = error_records[0]
        assert error_record.levelno == logging.ERROR
        assert error_record.getMessage() == f"Error delivering {SLOT_CODE} event"
        assert error_record.exc_info is not None
        exc_type, exc_value, _traceback = error_record.exc_info
        assert exc_type is RuntimeError
        assert str(exc_value) == "ordinary synchronous callback failure"

        # Exactly the first matching event was handed to the one-shot sync monitor,
        # exactly once; the second matching notice was never claimed by it.
        assert sync_handoff.codes == [CLAIM_CODE]
        assert sync_handoff.sequences == [1]

        # The ordinary error was reported a single time and the successful handoff
        # produced no error record for the claimed event code.
        assert len(delivery_error_records(caplog, SLOT_CODE)) == 1
        assert delivery_error_records(caplog, CLAIM_CODE) == []

        # Wait for the shared thread quota to drain before shutting the broker down.
        await wait_until(
            lambda: broker._thread_limiter.borrowed_tokens == 0,
            timeout=10,
            description="synchronous thread quota drained",
        )
        await settle(0.05)

    # Step 5: after a normal exit (the AsyncExitStack closed the broker task group
    # and awaited every delivery), the handoff that truly completed is still the
    # first notification only -- claim timing and delivery result stay separate.
    assert sync_handoff.codes == [CLAIM_CODE]
    assert sync_handoff.sequences == [1]
    assert async_resident_seen == [(CLAIM_CODE, 1), (CLAIM_CODE, 2)]


# ---------------------------------------------------------------------------
# Asynchronous one-shot callback: same claim criterion, plus re-registration
# only receives events published after the new registration.
# ---------------------------------------------------------------------------


async def test_async_one_shot_claim_and_reregistration_only_sees_new_events(
    caplog: LogCaptureFixture, logger: Logger
) -> None:
    first_handoff = AsyncHandoffSink()
    second_handoff = AsyncHandoffSink()

    async with started_local_broker(logger) as broker:
        first_subscription = broker.subscribe(
            first_handoff, [HandoffClaimNotice], one_shot=True
        )
        first_token = claim_token(first_subscription)

        # Filtering: an unrelated event reaches neither the async handoff nor its claim.
        await broker.publish(UnrelatedNoiseNotice(sequence=0))
        await settle()
        assert first_handoff.sequences == []
        assert first_token in broker._subscriptions

        # Same claim criterion as the sync version: first match claims immediately.
        await broker.publish(HandoffClaimNotice(sequence=1))
        assert first_token not in broker._subscriptions
        await wait_until(
            lambda: first_handoff.sequences == [1],
            description="first async one-shot handoff ran",
        )
        assert first_handoff.codes == [CLAIM_CODE]

        # The next matching notice is not delivered to the consumed registration.
        await broker.publish(HandoffClaimNotice(sequence=2))
        await settle()
        assert first_handoff.sequences == [1]

        # Events published while no claim is registered are not buffered or replayed.
        await broker.publish(HandoffClaimNotice(sequence=3))
        await settle()

        # Re-register a fresh one-shot monitor for the same event code.
        second_subscription = broker.subscribe(
            second_handoff, [HandoffClaimNotice], one_shot=True
        )
        second_token = claim_token(second_subscription)
        assert second_token in broker._subscriptions
        assert second_handoff.sequences == []

        # A further unrelated notice still does not consume the new registration.
        await broker.publish(UnrelatedNoiseNotice(sequence=4))
        await settle()
        assert second_handoff.sequences == []
        assert second_token in broker._subscriptions

        # Only a matching event published AFTER re-registration is delivered.
        await broker.publish(HandoffClaimNotice(sequence=4))
        assert second_token not in broker._subscriptions
        await wait_until(
            lambda: second_handoff.sequences == [4],
            description="re-registered async handoff ran after registration",
        )
        assert second_handoff.codes == [CLAIM_CODE]

        # The re-registered claim is likewise one-shot.
        await broker.publish(HandoffClaimNotice(sequence=5))
        await settle()
        assert second_handoff.sequences == [4]

    # Neither generation of the async handoff failed, so no error was recorded.
    assert first_handoff.sequences == [1]
    assert second_handoff.sequences == [4]
    assert delivery_error_records(caplog, CLAIM_CODE) == []


# ---------------------------------------------------------------------------
# A handoff that raises after dispatch must not revive the consumed claim,
# for both the synchronous and the asynchronous handoff program.
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("callback_style", ["sync", "async"])
async def test_failing_one_shot_handoff_still_consumes_the_claim(
    caplog: LogCaptureFixture, logger: Logger, callback_style: str
) -> None:
    delivered_sequences: list[int] = []
    handoff_entered = threading.Event()

    def failing_sync_handoff(event: HandoffClaimNotice) -> None:
        delivered_sequences.append(event.sequence)
        handoff_entered.set()
        raise RuntimeError("ordinary one-shot handoff failure")

    async def failing_async_handoff(event: HandoffClaimNotice) -> None:
        delivered_sequences.append(event.sequence)
        handoff_entered.set()
        raise RuntimeError("ordinary one-shot handoff failure")

    async with started_local_broker(logger) as broker:
        callback = (
            failing_sync_handoff if callback_style == "sync" else failing_async_handoff
        )
        subscription = broker.subscribe(
            callback,
            [HandoffClaimNotice],
            one_shot=True,
            is_async=(callback_style == "async"),
        )
        token = claim_token(subscription)

        await broker.publish(UnrelatedNoiseNotice())
        await settle()
        assert delivered_sequences == []
        assert token in broker._subscriptions

        await broker.publish(HandoffClaimNotice(sequence=7))
        # The claim is already spent at dispatch, before the callback raises.
        assert token not in broker._subscriptions

        await wait_until(
            handoff_entered.is_set,
            description=f"{callback_style} one-shot handoff entered",
        )
        await wait_until(
            lambda: len(delivery_error_records(caplog, CLAIM_CODE)) == 1,
            description="handoff failure logged through broker logger",
        )

        error_records = delivery_error_records(caplog, CLAIM_CODE)
        assert len(error_records) == 1
        error_record = error_records[0]
        assert error_record.levelno == logging.ERROR
        assert error_record.getMessage() == f"Error delivering {CLAIM_CODE} event"
        assert error_record.exc_info is not None
        assert error_record.exc_info[0] is RuntimeError
        assert str(error_record.exc_info[1]) == "ordinary one-shot handoff failure"

        # The failure is retired via logging: no retry and no second delivery.
        await broker.publish(HandoffClaimNotice(sequence=8))
        await settle()
        assert delivered_sequences == [7]

    assert delivered_sequences == [7]
    assert len(delivery_error_records(caplog, CLAIM_CODE)) == 1
