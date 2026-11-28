from __future__ import annotations

import gc
import sys
import typing as t
import weakref

import blinker


class Sender:
    """A weakref-able object used as a specific sender."""

    def __init__(self, name: str = "sender") -> None:
        self.name = name


def collect() -> None:
    # CPython releases plain functions immediately; PyPy needs a nudge.
    if sys.implementation.name == "pypy":
        gc.collect()


def attach_log(sig: blinker.Signal) -> list[blinker.SubscriptionChange]:
    records: list[blinker.SubscriptionChange] = []

    def record(sender: t.Any, change: blinker.SubscriptionChange) -> None:
        records.append(change)

    sig.subscription_changed.connect(record, weak=False)
    return records


def test_explicit_disconnect_differs_from_collection() -> None:
    sig = blinker.Signal()
    sender = Sender()
    records = attach_log(sig)

    def explicit(sent: t.Any) -> None:
        pass

    def dropped(sent: t.Any) -> None:
        pass

    sig.connect(explicit, sender=sender, weak=False)
    sig.connect(dropped, sender=sender, weak=True)

    assert [r.action for r in records] == ["connected", "connected"]
    assert all(r.sender_id == id(sender) for r in records)
    assert records[0].weak is False
    assert records[1].weak is True

    explicit_id = id(explicit)
    dropped_id = id(dropped)

    sig.disconnect(explicit, sender=sender)

    assert records[-1].action == "disconnected"
    assert records[-1].reason is None
    assert records[-1].receiver_id == explicit_id

    del dropped
    collect()

    assert records[-1].action == "receiver_collected"
    assert records[-1].reason == "weak_receiver"
    assert records[-1].receiver_id == dropped_id
    # The label was saved at connect time and never pointed at the live object.
    assert records[-1].receiver_name.endswith(".dropped")

    report = sig.check_subscriptions()
    assert report.live == ()
    assert report.missing_evidence == ()
    assert report.unrecorded_live == ()
    assert report.unexpected_connections == ()


def test_records_do_not_retain_objects() -> None:
    sig = blinker.Signal()
    sender = Sender()
    records = attach_log(sig)

    def receiver(sent: t.Any) -> None:
        pass

    sender_ref = weakref.ref(sender)
    receiver_ref = weakref.ref(receiver)

    sig.connect(receiver, sender=sender, weak=True)
    del receiver, sender
    collect()

    assert sender_ref() is None
    assert receiver_ref() is None
    assert records
    assert not hasattr(records[0], "receiver")
    assert "0x" not in records[0].receiver_name


def test_weak_sender_collection_is_distinct() -> None:
    sig = blinker.Signal()
    records = attach_log(sig)
    sender = Sender()

    def receiver(sent: t.Any) -> None:
        pass

    sig.connect(receiver, sender=sender, weak=False)
    del sender
    collect()

    assert records[-1].action == "sender_collected"
    assert records[-1].reason == "weak_sender"
    assert records[-1].sender_name == "Sender"
    assert sig.check_subscriptions().live == ()


def test_audit_io_failure_marks_missing_evidence() -> None:
    sig = blinker.Signal()
    sender = Sender()

    class FlakyLog:
        def __init__(self) -> None:
            self.fail = False
            self.records: list[blinker.SubscriptionChange] = []

        def __call__(self, sent: t.Any, change: blinker.SubscriptionChange) -> None:
            if self.fail:
                raise OSError(5, "Input/output error")

            self.records.append(change)

    log = FlakyLog()
    sig.subscription_changed.connect(log, weak=False)

    def explicit(sent: t.Any) -> None:
        pass

    def dropped(sent: t.Any) -> None:
        pass

    sig.connect(explicit, sender=sender, weak=False)
    sig.connect(dropped, sender=sender, weak=True)

    log.fail = True
    sig.disconnect(explicit, sender=sender)
    assert [r.action for r in log.records] == ["connected", "connected"]

    del dropped
    collect()

    report = sig.check_subscriptions()

    # Only the explicit disconnect actually reached the external log.
    assert report.missing_evidence == (3, 4)
    assert report.live == ()
    assert report.unrecorded_live == ()
    assert report.unexpected_connections == ()

    assert len(report.records) == 4
    assert [r.action for r in report.records] == [
        "connected",
        "connected",
        "disconnected",
        "receiver_collected",
    ]

    assert [f.record.sequence for f in sig.subscription_failures] == [3, 4]
    assert sig.subscription_failures[0].exception_type == "builtins.OSError"

    # A failed audit receiver did not restore the explicitly disconnected
    # relation.
    assert (id(explicit), id(sender)) not in sig._live_subscriptions()


def test_failure_does_not_revive_disconnected_relation() -> None:
    sig = blinker.Signal()
    sender = Sender()

    def fail(sent: t.Any, change: blinker.SubscriptionChange) -> None:
        raise OSError("audit sink unavailable")

    sig.subscription_changed.connect(fail, weak=False)

    def receiver(sent: t.Any) -> None:
        pass

    sig.connect(receiver, sender=sender, weak=False)
    sig.disconnect(receiver, sender=sender)
    sig.send(sender)

    report = sig.check_subscriptions()
    assert report.live == ()
    assert report.unexpected_connections == ()
    assert (id(receiver), id(sender)) not in sig._live_subscriptions()


def test_audit_signal_can_have_its_own_receivers() -> None:
    sig = blinker.Signal()
    records = attach_log(sig)

    def watcher(sent: t.Any, change: blinker.SubscriptionChange) -> None:
        pass

    # Connect to the audit signal itself; this must not recurse or vanish.
    sig.subscription_changed.connect(watcher, weak=False)

    def receiver(sent: t.Any) -> None:
        pass

    sig.connect(receiver, weak=False)
    sig.disconnect(receiver)

    assert [r.action for r in records] == ["connected", "disconnected"]
    assert len(sig.subscription_changed.receivers) == 2
    assert sig.check_subscriptions().live == ()
    assert sig.check_subscriptions().unexpected_connections == ()


def test_no_op_disconnect_records_nothing() -> None:
    sig = blinker.Signal()
    records = attach_log(sig)

    def receiver(sent: t.Any) -> None:
        pass

    sig.connect(receiver, sender="known", weak=False)
    sig.disconnect(receiver, sender="unknown")

    assert [r.action for r in records] == ["connected"]
    assert sig.check_subscriptions().live == ((id(receiver), "known"),)


def test_any_disconnect_records_every_relation() -> None:
    sig = blinker.Signal()
    records = attach_log(sig)
    sender_a = Sender("a")
    sender_b = Sender("b")

    def receiver(sent: t.Any) -> None:
        pass

    sig.connect(receiver, sender=sender_a, weak=False)
    sig.connect(receiver, sender=sender_b, weak=False)
    sig.disconnect(receiver)

    assert [r.action for r in records] == [
        "connected",
        "connected",
        "disconnected",
        "disconnected",
    ]
    assert sig.check_subscriptions().live == ()


def test_labels_are_not_retained_after_removal() -> None:
    sig = blinker.Signal()
    sender = Sender()

    def receiver(sent: t.Any) -> None:
        pass

    sig.connect(receiver, sender=sender, weak=False)
    sig.disconnect(receiver)

    assert not sig._receiver_labels
    assert not sig._sender_labels
    assert not sig._weak_receivers


def test_dead_weakref_without_callback_is_reported() -> None:
    sig = blinker.Signal()

    class Obj:
        def run(self, sent: t.Any) -> None:
            pass

    obj = Obj()
    key = (id(Obj.run), id(obj))
    sig.connect(obj.run, weak=True, sender="x")

    # Simulate a weak reference whose cleanup callback never ran: the log
    # still says the relation is connected, but the object is gone.
    sig.receivers[key] = weakref.ref(obj)
    del obj

    report = sig.check_subscriptions()
    assert report.live == ()
    assert report.missing_evidence == (1,)
    assert report.unexpected_connections == (((key[0], key[1]), "x"),)
