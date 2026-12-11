"""Regression tests for pausing and resuming event subscriptions.

Covers the contract behind the device-event withdrawal incident:

* a subscription withdrawn while a delivered message is still being handled
  keeps the original AMQP session until that handler acks, so the message is
  not redelivered to a second pooled worker (no duplicate side effect);
* the same worker process/container withdraws and recovers a subscription in
  place (pause -> resume) without restarting;
* resuming one handler on a shared QueueConsumer adds a live consumer;
* an independent audit (fan-out) subscription keeps its own queue and
  connection and its record-only handling produces no business side effect.
"""
import time
import uuid
from collections import defaultdict

import eventlet
from eventlet.event import Event

from nameko.events import event_handler
from nameko.messaging import QueueConsumer
from nameko.standalone.events import event_dispatcher
from nameko.testing.utils import get_extension

TIMEOUT = 15


def wait_for(predicate, timeout=TIMEOUT, message="condition"):
    deadline = time.time() + timeout
    while time.time() < deadline:
        if predicate():
            return
        eventlet.sleep(0.05)
    raise AssertionError("timed out waiting for {}".format(message))


def consumer_ports(rabbit_manager, vhost, queue_name):
    queue = rabbit_manager.get_queue(vhost, queue_name)
    return [
        (detail.get("consumer_tag"),
         (detail.get("channel_details") or {}).get("peer_port"))
        for detail in queue.get("consumer_details", [])
    ]


def consumer_count(rabbit_manager, vhost, queue_name):
    return len(consumer_ports(rabbit_manager, vhost, queue_name))


def test_withdraw_during_inflight_message_has_no_duplicate(
        rabbit_manager, rabbit_config, container_factory):
    """Withdrawing the worker that owns a slow event must not double-handle it."""
    source = "device_src_{}".format(uuid.uuid4().hex[:8])
    event_type = "device_event"
    service_name = "device_business_pool"
    queue_name = "evt-{}-{}--{}.on_device_event".format(
        source, event_type, service_name)

    records = defaultdict(list)
    started = Event()
    victim_holder = {}
    slow_delay = 2.5

    def make_cls(tag):
        class BusinessPool(object):
            name = service_name
            worker_tag = tag

            @event_handler(source, event_type)
            def on_device_event(self, event):
                mid = event["mid"]
                records[mid].append(self.worker_tag)
                if event.get("slow"):
                    victim_holder["tag"] = self.worker_tag
                    started.send(self.worker_tag)
                    eventlet.sleep(slow_delay)
                return {"mid": mid}

        return BusinessPool

    first_cls = make_cls("W1")
    second_cls = make_cls("W2")
    first = container_factory(first_cls, rabbit_config)
    second = container_factory(second_cls, rabbit_config)
    first.start()
    second.start()

    wait_for(lambda: consumer_count(
        rabbit_manager, rabbit_config["vhost"], queue_name) == 2,
        message="two pooled consumers")

    dispatch = event_dispatcher(rabbit_config)
    race_mid = "race-{}".format(uuid.uuid4().hex[:8])
    dispatch(source, event_type, {"mid": race_mid, "slow": True})

    victim_tag = started.wait(timeout=TIMEOUT)
    victim = first if victim_tag == "W1" else second
    victim_ep = next(
        ep for ep in victim.entrypoints if ep.method_name == "on_device_event")

    # Withdraw the victim subscription while its slow handler is in flight.
    victim_ep.pause()

    wait_for(lambda: race_mid in records, message="slow event completes")
    # Allow time for the broken behaviour (connection close -> requeue ->
    # redelivery to the surviving pooled worker) to surface.
    eventlet.sleep(2.5)

    assert records[race_mid] == [victim_tag], records[race_mid]
    assert not first._died.ready() and not second._died.ready()


def test_pause_resume_same_worker_in_place(
        rabbit_manager, rabbit_config, container_factory):
    """Pause then resume the sole subscription on a live worker."""
    source = "device_src_{}".format(uuid.uuid4().hex[:8])
    event_type = "device_event"
    service_name = "device_single"
    queue_name = "evt-{}-{}--{}.on_device_event".format(
        source, event_type, service_name)

    records = []

    class Business(object):
        name = service_name

        @event_handler(source, event_type)
        def on_device_event(self, event):
            records.append(event["mid"])
            return {"mid": event["mid"]}

    container = container_factory(Business, rabbit_config)
    container.start()
    entrypoint = next(
        ep for ep in container.entrypoints if ep.method_name == "on_device_event")

    wait_for(lambda: consumer_count(
        rabbit_manager, rabbit_config["vhost"], queue_name) == 1,
        message="initial consumer")

    dispatch = event_dispatcher(rabbit_config)
    dispatch(source, event_type, {"mid": "before-pause"})
    wait_for(lambda: "before-pause" in records, message="pre-pause event")

    entrypoint.pause()
    wait_for(lambda: consumer_count(
        rabbit_manager, rabbit_config["vhost"], queue_name) == 0,
        timeout=8, message="consumer removed after pause")
    assert not container._died.ready()

    # The durable queue retains a message published while paused; the same
    # worker must receive it after an in-place resume.
    dispatch(source, event_type, {"mid": "while-paused"})
    eventlet.sleep(0.5)
    assert "while-paused" not in records

    entrypoint.resume()
    wait_for(lambda: consumer_count(
        rabbit_manager, rabbit_config["vhost"], queue_name) == 1,
        timeout=10, message="consumer restored after resume")
    dispatch(source, event_type, {"mid": "after-resume"})

    wait_for(
        lambda: "while-paused" in records and "after-resume" in records,
        message="post-resume events handled")
    assert records.count("while-paused") == 1
    assert records.count("after-resume") == 1
    assert not container._died.ready()
    qc = get_extension(container, QueueConsumer)
    assert qc._gt is not None and not qc._gt.dead


def test_resume_adds_consumer_to_live_shared_loop(
        rabbit_manager, rabbit_config, container_factory):
    """Resuming one handler on a shared QueueConsumer adds a live consumer."""

    class TwoHandlers(object):
        name = "device_two_handlers"
        seen_a = []
        seen_b = []

        @event_handler("device_shared_src", "evt_a")
        def handle_a(self, event):
            self.seen_a.append(event["mid"])

        @event_handler("device_shared_src", "evt_b")
        def handle_b(self, event):
            self.seen_b.append(event["mid"])

    queue_a = ("evt-device_shared_src-evt_a--"
               "device_two_handlers.handle_a")
    queue_b = ("evt-device_shared_src-evt_b--"
               "device_two_handlers.handle_b")

    container = container_factory(TwoHandlers, rabbit_config)
    container.start()
    ep_a = next(ep for ep in container.entrypoints if ep.method_name == "handle_a")

    wait_for(lambda: consumer_count(
        rabbit_manager, rabbit_config["vhost"], queue_a) == 1,
        message="consumer A")
    wait_for(lambda: consumer_count(
        rabbit_manager, rabbit_config["vhost"], queue_b) == 1,
        message="consumer B")

    ep_a.pause()
    wait_for(lambda: consumer_count(
        rabbit_manager, rabbit_config["vhost"], queue_a) == 0,
        message="A paused")
    qc = get_extension(container, QueueConsumer)
    assert not qc._gt.dead

    dispatch = event_dispatcher(rabbit_config)
    dispatch("device_shared_src", "evt_a", {"mid": "a-while-paused"})
    eventlet.sleep(0.5)
    # While paused the cancelled consumer must not receive the event.
    assert TwoHandlers.seen_a == []

    ep_a.resume()
    wait_for(lambda: consumer_count(
        rabbit_manager, rabbit_config["vhost"], queue_a) == 1,
        message="A resumed live")
    dispatch("device_shared_src", "evt_a", {"mid": "a-after-resume"})
    # Reliable (durable) event queues retain an event published during the
    # pause; the resumed consumer drains that backlog and handles the new one.
    wait_for(lambda: (
        "a-while-paused" in TwoHandlers.seen_a and
        "a-after-resume" in TwoHandlers.seen_a),
        message="resumed A drains retained and new events")
    assert sorted(TwoHandlers.seen_a) == [
        "a-after-resume", "a-while-paused"]

    dispatch("device_shared_src", "evt_b", {"mid": "b-1"})
    wait_for(lambda: "b-1" in TwoHandlers.seen_b, message="B still works")


def test_audit_fanout_uses_independent_queue_and_connection(
        rabbit_manager, rabbit_config, container_factory):
    """The audit subscription gets its own copy on its own connection."""
    source = "device_audit_src_{}".format(uuid.uuid4().hex[:8])
    event_type = "device_event"
    biz_service = "device_business_audit_topic"
    audit_service = "device_audit_audit_topic"
    biz_queue = "evt-{}-{}--{}.on_device_event".format(
        source, event_type, biz_service)
    audit_queue = "evt-{}-{}--{}.on_audit".format(
        source, event_type, audit_service)

    records = []
    audit_records = []

    class Business(object):
        name = biz_service

        @event_handler(source, event_type)
        def on_device_event(self, event):
            records.append(event["mid"])

    class Audit(object):
        name = audit_service

        @event_handler(source, event_type)
        def on_audit(self, event):
            audit_records.append(event["mid"])

    biz = container_factory(Business, rabbit_config)
    audit = container_factory(Audit, rabbit_config)
    biz.start()
    audit.start()

    wait_for(lambda: consumer_count(
        rabbit_manager, rabbit_config["vhost"], biz_queue) == 1,
        message="biz consumer")
    wait_for(lambda: consumer_count(
        rabbit_manager, rabbit_config["vhost"], audit_queue) == 1,
        message="audit consumer")

    biz_ports = dict(consumer_ports(rabbit_manager, rabbit_config["vhost"],
                                    biz_queue))
    audit_ports = dict(consumer_ports(rabbit_manager, rabbit_config["vhost"],
                                      audit_queue))
    assert set(biz_ports.values()).isdisjoint(set(audit_ports.values()))

    dispatch = event_dispatcher(rabbit_config)
    mids = ["evt-{}".format(i) for i in range(5)]
    for mid in mids:
        dispatch(source, event_type, {"mid": mid})

    wait_for(lambda: all(mid in records for mid in mids), message="business handled")
    wait_for(lambda: all(mid in audit_records for mid in mids), message="audit copied")
    assert sorted(audit_records) == sorted(mids)
    assert sorted(records) == sorted(mids)
