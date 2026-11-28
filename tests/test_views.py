from __future__ import annotations

import asyncio
import threading
import typing as t

import blinker


class InternalSender:
    pass


class SupportSender:
    pass


def approval_event() -> dict[str, t.Any]:
    return {
        "id": "approval-1",
        "status": "pending",
        "risk": "high",
        "message": {"text": "needs review", "attachments": ["receipt"]},
    }


def test_receiver_views_limit_fields_for_each_subscriber() -> None:
    audit_events: list[dict[str, t.Any]] = []
    support_events: list[dict[str, t.Any]] = []
    signal = blinker.Signal()
    sender = InternalSender()

    signal.connect(
        lambda sender, **event: audit_events.append(event),
        sender=sender,
        weak=False,
        view={"id", "status", "risk"},
    )
    signal.connect(
        lambda sender, **event: support_events.append(event),
        sender=sender,
        weak=False,
        view={"id", "status", "message"},
    )

    signal.send(sender, **approval_event())

    assert audit_events == [{"id": "approval-1", "status": "pending", "risk": "high"}]
    assert support_events == [
        {
            "id": "approval-1",
            "status": "pending",
            "message": {"text": "needs review", "attachments": ["receipt"]},
        }
    ]


def test_specific_sender_view_takes_precedence_and_receiver_runs_once() -> None:
    seen: list[tuple[t.Any, dict[str, t.Any]]] = []
    signal = blinker.Signal()
    internal_sender = InternalSender()
    support_sender = SupportSender()

    def receiver(sender: t.Any, **event: t.Any) -> None:
        seen.append((sender, event))

    signal.connect(
        receiver,
        sender=internal_sender,
        weak=False,
        view={"id", "status"},
    )
    signal.connect(receiver, weak=False, view={"status"})

    signal.send(internal_sender, **approval_event())
    signal.send(support_sender, **approval_event())

    assert seen == [
        (internal_sender, {"id": "approval-1", "status": "pending"}),
        (support_sender, {"status": "pending"}),
    ]


def test_specific_sender_connection_without_view_overrides_any_view() -> None:
    seen: list[dict[str, t.Any]] = []
    signal = blinker.Signal()
    internal_sender = InternalSender()
    support_sender = SupportSender()

    def receiver(sender: t.Any, **event: t.Any) -> None:
        seen.append(event)

    signal.connect(receiver, sender=internal_sender, weak=False)
    signal.connect(receiver, weak=False, view={"status"})

    signal.send(internal_sender, **approval_event())
    signal.send(support_sender, **approval_event())

    assert seen == [approval_event(), {"status": "pending"}]


def test_sync_dispatch_waits_for_paused_receiver_and_uses_view() -> None:
    seen: list[dict[str, t.Any]] = []
    signal = blinker.Signal()
    sender = InternalSender()
    started = threading.Event()
    resume = threading.Event()

    def paused_receiver(sender: t.Any, **event: t.Any) -> None:
        started.set()
        resume.wait(timeout=5)
        seen.append(event)

    signal.connect(paused_receiver, sender=sender, weak=False, view={"id"})
    thread = threading.Thread(
        target=signal.send, args=(sender,), kwargs=approval_event()
    )
    thread.start()

    assert started.wait(timeout=5)
    assert thread.is_alive()

    resume.set()
    thread.join(timeout=5)

    assert not thread.is_alive()
    assert seen == [{"id": "approval-1"}]


async def test_async_dispatch_waits_for_paused_receiver_and_uses_view() -> None:
    seen: list[dict[str, t.Any]] = []
    signal = blinker.Signal()
    sender = SupportSender()
    started = asyncio.Event()
    resume = asyncio.Event()

    async def paused_receiver(sender: t.Any, **event: t.Any) -> None:
        started.set()
        await resume.wait()
        seen.append(event)

    signal.connect(paused_receiver, sender=sender, view={"status"})
    task = asyncio.create_task(signal.send_async(sender, **approval_event()))

    await asyncio.wait_for(started.wait(), timeout=5)
    assert not task.done()

    resume.set()
    await asyncio.wait_for(task, timeout=5)

    assert task.done()
    assert seen == [{"status": "pending"}]


def test_sync_send_uses_view_when_wrapping_async_receiver() -> None:
    seen: list[dict[str, t.Any]] = []
    signal = blinker.Signal()
    sender = InternalSender()

    async def receiver(sender: t.Any, **event: t.Any) -> None:
        seen.append(event)

    def wrapper(func: t.Any) -> t.Any:
        def inner(*args: t.Any, **kwargs: t.Any) -> t.Any:
            return asyncio.run(func(*args, **kwargs))

        return inner

    signal.connect(receiver, sender=sender, view={"id"})
    signal.send(
        sender,
        _async_wrapper=wrapper,
        **approval_event(),
    )

    assert seen == [{"id": "approval-1"}]


async def test_async_send_uses_view_when_wrapping_sync_receiver() -> None:
    seen: list[dict[str, t.Any]] = []
    signal = blinker.Signal()
    sender = SupportSender()

    def receiver(sender: t.Any, **event: t.Any) -> None:
        seen.append(event)

    def wrapper(func: t.Any) -> t.Any:
        async def inner(*args: t.Any, **kwargs: t.Any) -> None:
            func(*args, **kwargs)

        return inner

    signal.connect(receiver, sender=sender, view={"status"})
    await signal.send_async(
        sender,
        _sync_wrapper=wrapper,
        **approval_event(),
    )

    assert seen == [{"status": "pending"}]


def test_receiver_changes_do_not_mutate_event_or_later_dispatch() -> None:
    event: dict[str, t.Any] = {
        "id": "approval-1",
        "details": {"amount": 100, "tags": ["finance"]},
    }
    recorded_events: list[dict[str, t.Any]] = []
    signal = blinker.Signal()
    sender = InternalSender()

    def mutating_receiver(sender: t.Any, details: dict[str, t.Any]) -> None:
        details["amount"] = 999
        details["owner"] = "support"
        details["tags"].append("changed")

    def recording_receiver(sender: t.Any, details: dict[str, t.Any]) -> None:
        recorded_events.append(
            {"details": dict(details), "tags": list(details["tags"])}
        )

    signal.connect(mutating_receiver, sender=sender, weak=False, view={"details"})
    signal.connect(recording_receiver, sender=sender, weak=False, view={"details"})

    signal.send(sender, **event)
    signal.send(sender, **event)

    assert event == {
        "id": "approval-1",
        "details": {"amount": 100, "tags": ["finance"]},
    }
    assert recorded_events == [
        {"details": {"amount": 100, "tags": ["finance"]}, "tags": ["finance"]},
        {"details": {"amount": 100, "tags": ["finance"]}, "tags": ["finance"]},
    ]


def test_callable_view_can_project_nested_fields() -> None:
    seen: list[dict[str, t.Any]] = []
    signal = blinker.Signal()
    sender = SupportSender()

    def view(payload: dict[str, t.Any]) -> dict[str, t.Any]:
        return {"id": payload["id"], "text": payload["message"]["text"]}

    signal.connect(
        lambda sender, **event: seen.append(event),
        sender=sender,
        weak=False,
        view=view,
    )

    signal.send(sender, **approval_event())

    assert seen == [{"id": "approval-1", "text": "needs review"}]


def test_callable_view_receives_an_isolated_event_copy() -> None:
    event = approval_event()
    seen: list[dict[str, t.Any]] = []
    signal = blinker.Signal()
    sender = InternalSender()

    def mutating_view(payload: dict[str, t.Any]) -> dict[str, t.Any]:
        payload["message"]["text"] = "changed"
        payload["message"]["attachments"].append("private")
        return {"message": payload["message"]}

    signal.connect(
        lambda sender, **event: seen.append(event),
        sender=sender,
        weak=False,
        view=mutating_view,
    )

    signal.send(sender, **event)

    assert event == approval_event()
    assert seen == [
        {
            "message": {
                "text": "changed",
                "attachments": ["receipt", "private"],
            }
        }
    ]


def test_string_view_selects_one_field_not_each_character() -> None:
    seen: list[dict[str, t.Any]] = []
    signal = blinker.Signal()
    sender = InternalSender()

    signal.connect(
        lambda sender, **event: seen.append(event),
        sender=sender,
        weak=False,
        view="id",
    )
    signal.send(sender, **approval_event())

    assert seen == [{"id": "approval-1"}]


def test_reconnect_without_view_restores_full_event() -> None:
    seen: list[dict[str, t.Any]] = []
    signal = blinker.Signal()
    sender = InternalSender()

    def receiver(sender: t.Any, **event: t.Any) -> None:
        seen.append(event)

    signal.connect(receiver, sender=sender, weak=False, view={"id"})
    signal.connect(receiver, sender=sender, weak=False)
    signal.send(sender, **approval_event())

    assert seen == [approval_event()]


def test_temporary_connection_applies_view_and_cleans_up() -> None:
    seen: list[dict[str, t.Any]] = []
    signal = blinker.Signal()
    sender = SupportSender()

    def receiver(sender: t.Any, **event: t.Any) -> None:
        seen.append(event)

    with signal.connected_to(receiver, sender=sender, view={"status"}):
        signal.send(sender, **approval_event())

    assert seen == [{"status": "pending"}]
    assert not signal.receivers
    assert not signal._receiver_views
