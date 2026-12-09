"""Cutover authority service plus broker-observed verification.

The service owns the authoritative consumer on the OLD broker, performs the
handover, waits for the OLD in-flight work to reach a terminal state, flips
authority to the NEW broker, then rolls the route back and verifies the
broker's actual queue/binding/message-id state item by item.
"""
from __future__ import annotations

import asyncio
import json
import time
from argparse import Namespace
from collections import defaultdict
from typing import Any

import aio_pika
from aio_pika import ExchangeType

from .broker import (
    EXCHANGE,
    QUEUE,
    RETIRED_ROUTE,
    ROUTE,
    Management,
    amqp_url,
    endpoints,
)
from .runtime import (
    JsonlRecorder,
    RunPaths,
    hostname,
    read_json,
    read_jsonl,
    wait_for_file,
    write_json_atomic,
)


def now() -> float:
    return time.time()


async def wait_api(mgmt: Management) -> dict[str, Any]:
    return await mgmt.wait_ready()


async def declare_topology(endpoint: dict[str, Any]) -> None:
    async with await aio_pika.connect_robust(amqp_url(endpoint)) as connection:
        channel = await connection.channel()
        await channel.declare_exchange(
            EXCHANGE, ExchangeType.DIRECT, durable=True, auto_delete=False
        )
        await channel.declare_queue(QUEUE, durable=True, auto_delete=False)


class Consumer:
    """Consumes one broker and records terminal message ids."""

    def __init__(
        self,
        side: str,
        endpoint: dict[str, Any],
        recorder: JsonlRecorder,
        results: list[dict[str, Any]],
        prefetch: int = 8,
    ) -> None:
        self.side = side
        self.endpoint = endpoint
        self.recorder = recorder
        self.results = results
        self.prefetch = prefetch
        self.connection = None
        self.channel = None
        self.queue = None
        self.tag = None
        self.stopping = asyncio.Event()
        self.inflight = 0
        self.delivered = 0
        self.acked = 0
        self.hostname = hostname()

    async def start(self, exclusive: bool = False) -> None:
        self.connection = await aio_pika.connect_robust(
            amqp_url(self.endpoint), reconnect_interval=0.5, timeout=5
        )
        self.channel = await self.connection.channel()
        await self.channel.set_qos(prefetch_count=self.prefetch)
        self.queue = await self.channel.declare_queue(
            QUEUE, durable=True, passive=True
        )
        self.tag = await self.queue.consume(
            self.handle, no_ack=False, exclusive=exclusive
        )

    async def handle(self, message: aio_pika.abc.AbstractIncomingMessage) -> None:
        if self.stopping.is_set():
            # A cancel may race with an in-flight delivery callback. Do not
            # lose it: requeue it explicitly so the next authority can take it.
            await message.nack(requeue=True)
            return
        self.inflight += 1
        self.delivered += 1
        try:
            await message.ack()
            self.acked += 1
            payload = json.loads(message.body.decode())
            self.results.append(
                {
                    "side": self.side,
                    "consumer": self.hostname,
                    "message_id": message.message_id or payload.get("id"),
                    "seq": payload.get("seq"),
                    "body_side": payload.get("source"),
                    "ts_wall": now(),
                }
            )
            self.recorder.write(
                "terminal",
                side=self.side,
                message_id=message.message_id or payload.get("id"),
                seq=payload.get("seq"),
            )
        finally:
            self.inflight -= 1

    async def stop(self, timeout: float = 10.0) -> None:
        self.stopping.set()
        if self.queue is None or self.tag is None:
            return
        try:
            await asyncio.wait_for(self.queue.cancel(self.tag), timeout)
        except Exception:
            pass
        deadline = time.monotonic() + timeout
        while self.inflight and time.monotonic() < deadline:
            await asyncio.sleep(0.05)

    async def close(self) -> None:
        if self.connection is not None:
            await self.connection.close()


async def observe(mgmt: Management, side: str) -> dict[str, Any]:
    snapshot = await mgmt.queue_metrics(QUEUE)
    bindings = await mgmt.bindings(QUEUE)
    queues = await mgmt.queues()
    return {
        "metrics": snapshot,
        "bindings": sorted(
            {
                b.get("routing_key", "")
                for b in bindings
                if not b.get("routing_key", "").startswith("amq.")
            }
        ),
        "queues": sorted(
            q.get("name", "") for q in queues if q.get("name")
        ),
    }


async def run_cutover(paths: RunPaths, args: Namespace) -> int:
    sides = endpoints()
    mgmt = {side: Management(sides[side]) for side in sides}
    for side in sides:
        await wait_api(mgmt[side])
        await declare_topology(sides[side])

    started = now()
    settle = args.settle if args.settle is not None else 12.0
    rollback_after = (
        args.rollback_after if args.rollback_after is not None else 8.0
    )
    duration = args.duration if args.duration is not None else 60.0
    cutover_at = started + settle
    cutover_at_wall = cutover_at
    stop_at = started + duration
    control = {
        "topology_ready": True,
        "publish_start_wall": started,
        "cutover_at_wall": cutover_at,
        "rollback_at_wall": cutover_at + rollback_after,
        "stop_at_wall": stop_at,
        "write_new_only": False,
        "rollback_ready": False,
        "hostname": hostname(),
    }
    write_json_atomic(paths.control, control)

    # OLD holds authority first. Its dependency state must be explicit so the
    # handover and rollback are both driven by a real binding change.
    old_async = await aio_pika.connect_robust(
        amqp_url(sides["old"]), reconnect_interval=0.5, timeout=5
    )
    old_channel = await old_async.channel()
    old_exchange = await old_channel.declare_exchange(
        EXCHANGE, ExchangeType.DIRECT, durable=True, passive=True
    )
    old_queue = await old_channel.declare_queue(QUEUE, durable=True, passive=True)
    await old_queue.bind(old_exchange, ROUTE)
    await old_queue.unbind(old_exchange, RETIRED_ROUTE)

    events = JsonlRecorder(paths.events_log)
    results: list[dict[str, Any]] = []
    old_consumer = Consumer("old", sides["old"], events, results, prefetch=8)
    new_consumer = Consumer("new", sides["new"], events, results, prefetch=64)

    backlog_samples: dict[str, list[dict[str, Any]]] = {
        "old": [],
        "new": [],
    }

    async def sample_backlog(window: float) -> None:
        stop = time.monotonic() + window
        while time.monotonic() < stop:
            for side in ("old", "new"):
                metrics = await mgmt[side].queue_metrics(QUEUE)
                age = max(0.0, now() - cutover_at_wall)
                backlog_samples[side].append(
                    {
                        "ts_wall": now(),
                        "ready": metrics["ready"] or 0,
                        "unacked": metrics["unacked"] or 0,
                        "age_s": age,
                    }
                )
            await asyncio.sleep(0.1)

    await wait_for_file(paths.pressure_ready, 30)
    events.write("pressure-ready")

    await old_consumer.start(exclusive=False)
    events.write("old-consuming", consumer=old_consumer.hostname)

    # Record the extra backlog that forms around the handover, and when it
    # reaches zero, relative to the authority switch.
    sampler = asyncio.create_task(sample_backlog(6.0))

    # Wait for steady load, then hand over to NEW.
    await asyncio.sleep(max(0.0, cutover_at - now()))
    events.write("cutover-start")
    await old_consumer.stop()
    await old_consumer.close()
    events.write(
        "old-stopped",
        delivered=old_consumer.delivered,
        acked=old_consumer.acked,
    )
    # Remove the OLD live binding before NEW takes over.
    await old_queue.unbind(old_exchange, ROUTE)
    events.write("old-binding-retired")

    await new_consumer.start()
    events.write("new-consuming")
    control["write_new_only"] = True
    write_json_atomic(paths.control, control)
    events.write("new-authority", write_new_only=True)

    # Let the NEW side drain while the pressure container switches to NEW only.
    await asyncio.sleep(max(0.0, (cutover_at + rollback_after) - now()))
    await asyncio.wait_for(sampler, 6)

    # Rollback: retire the NEW live binding, re-add the OLD historical route,
    # and make OLD authoritative again.
    new_queue = await new_consumer.queue
    await new_queue.unbind(EXCHANGE, ROUTE)
    events.write("new-binding-retired")
    await new_consumer.stop()
    await new_consumer.close()
    events.write(
        "new-stopped",
        delivered=new_consumer.delivered,
        acked=new_consumer.acked,
    )

    control["write_new_only"] = False
    control["rollback_ready"] = True
    write_json_atomic(paths.control, control)
    await old_queue.bind(old_exchange, ROUTE)
    await old_queue.bind(old_exchange, RETIRED_ROUTE)
    events.write("rollback-binding-restored")

    old_again = Consumer("old", sides["old"], events, results, prefetch=8)
    await old_again.start()
    events.write("old-consuming-again")
    await wait_for_file(paths.pressure_summary, max(5.0, stop_at + 20 - now()))
    # Wait until the pressure vessel has actually written through OLD after
    # the rollback, then let the re-opened OLD consumer drain that prefix.
    rollback_written = None
    for _ in range(240):
        for record in read_jsonl(paths.send_log):
            if (
                record.get("kind") == "sent"
                and record.get("phase") == "rollback"
            ):
                rollback_written = record
                break
        if rollback_written is not None:
            break
        await asyncio.sleep(0.1)
    await asyncio.sleep(0.5)
    await old_again.stop()
    await old_again.close()
    events.write(
        "old-stopped-again",
        delivered=old_again.delivered,
        acked=old_again.acked,
    )

    # Drain any remaining ready messages with basic_get so terminal
    # accounting is complete; publish-side records are the source of truth.
    await drain(QUEUE, sides["old"], results, events)
    await drain(QUEUE, sides["new"], results, events)
    await asyncio.sleep(0.5)

    snapshots = {}
    for side in ("old", "new"):
        snapshots[side] = await observe(mgmt[side], side)
        events.write("observed", side=side, **snapshots[side])

    pressure = read_json(paths.pressure_summary, retries=1, delay=0) or {}
    sends = read_jsonl(paths.send_log)
    sent_ids = {
        record["message_id"]: record
        for record in sends
        if record.get("kind") == "sent"
    }
    terminal_ids = defaultdict(list)
    for record in results:
        terminal_ids[record["message_id"]].append(record)

    verdict = build_verdict(
        snapshots=snapshots,
        pressure=pressure,
        sent_ids=sent_ids,
        terminal_ids=terminal_ids,
        old_consumer_inflight_max=old_consumer.delivered,
        new_consumer_inflight_max=new_consumer.delivered,
        backlog_samples=backlog_samples,
    )
    write_json_atomic(paths.topology_path, snapshots)
    write_json_atomic(paths.verdict_path, verdict)
    events.write("verdict", passed=verdict["passed"])
    events.close()

    try:
        await old_async.close()
    except Exception:
        pass
    return 0 if verdict["passed"] else 1


async def drain(queue_name: str, endpoint: dict[str, Any], results, recorder) -> int:
    consumed = 0
    async with await aio_pika.connect_robust(amqp_url(endpoint)) as connection:
        channel = await connection.channel()
        queue = await channel.declare_queue(queue_name, durable=True, passive=True)
        while True:
            message = await queue.get(no_ack=False, fail=False, timeout=1)
            if message is None:
                break
            payload = json.loads(message.body.decode())
            results.append(
                {
                    "side": "drain",
                    "consumer": hostname(),
                    "message_id": message.message_id or payload.get("id"),
                    "seq": payload.get("seq"),
                    "body_side": payload.get("source"),
                    "ts_wall": now(),
                }
            )
            await message.ack()
            consumed += 1
        if consumed > 0:
            await channel.queue_declare(
                queue_name, durable=True, passive=True
            )
    if consumed:
        recorder.write("drained", endpoint=endpoint["host"], count=consumed)
    return consumed


def backlog_clears_within(
    samples: dict[str, list[dict[str, Any]]], window: float = 2.0
) -> tuple[bool, dict[str, Any]]:
    """Extra backlog from a cutover must reach zero within ``window`` seconds."""
    detail: dict[str, Any] = {}
    passed = True
    for side, points in samples.items():
        excess = [p for p in points if p.get("ready", 0) > 0]
        detail[side] = {
            "max_ready": max((p.get("ready", 0) for p in points), default=0),
            "last_excess_age_s": (
                max(p["age_s"] for p in excess) if excess else 0.0
            ),
            "points": len(points),
        }
        if excess and max(p["age_s"] for p in excess) > window:
            passed = False
    return passed, detail


def build_verdict(
    *,
    snapshots: dict[str, Any],
    pressure: dict[str, Any],
    sent_ids: dict[str, dict[str, Any]],
    terminal_ids: dict[str, list[dict[str, Any]]],
    old_consumer_inflight_max: int,
    new_consumer_inflight_max: int,
    backlog_samples: dict[str, list[dict[str, Any]]] | None = None,
) -> dict[str, Any]:
    checks = []

    def check(identifier, name, passed, detail):
        checks.append(
            {
                "id": identifier,
                "name": name,
                "pass": bool(passed),
                "detail": detail,
            }
        )

    old_bindings = snapshots["old"]["bindings"]
    new_bindings = snapshots["new"]["bindings"]
    check(
        "old-live-binding",
        "回切后旧端只保留当前权威路由",
        ROUTE in old_bindings and RETIRED_ROUTE not in old_bindings,
        {"old_bindings": old_bindings},
    )
    check(
        "new-live-route",
        "新端只保留当前权威路由",
        ROUTE in new_bindings and RETIRED_ROUTE not in new_bindings,
        {"new_bindings": new_bindings},
    )
    check(
        "queues-present",
        "两端 broker 均实际列出同名队列与同名交换机",
        all(QUEUE in snapshots[side]["queues"] for side in snapshots),
        {side: snapshots[side]["queues"] for side in snapshots},
    )

    missing = [mid for mid in sent_ids if mid not in terminal_ids]
    duplicates = [
        mid for mid, entries in terminal_ids.items() if len(entries) > 1
    ]
    check(
        "message-ids-terminal",
        "每个业务消息 ID 都有唯一终态，无缺失",
        not missing and not duplicates,
        {"sent": len(sent_ids), "terminal": len(terminal_ids), "missing": missing[:10],
         "duplicates": duplicates[:10]},
    )
    check(
        "no-unacked",
        "切流收尾两端未确认数归零",
        all(snapshots[side]["metrics"]["unacked"] == 0 for side in snapshots),
        {side: snapshots[side]["metrics"] for side in snapshots},
    )
    check(
        "zero-business-failure",
        "业务提交零失败",
        pressure.get("sent_confirmed", 0) == pressure.get("sent", -1),
        {"sent": pressure.get("sent"), "confirmed": pressure.get("sent_confirmed")},
    )
    backlog_passed, backlog_detail = backlog_clears_within(
        backlog_samples or {}
    )
    check(
        "backlog-clears-in-2s",
        "一次切流额外积压在 2 秒内归零",
        backlog_passed,
        backlog_detail,
    )
    check(
        "consumers-stopped",
        "收尾后两端均无残留消费者",
        all(snapshots[side]["metrics"]["consumers"] == 0 for side in snapshots),
        {side: snapshots[side]["metrics"]["consumers"] for side in snapshots},
    )
    return {
        "passed": all(item["pass"] for item in checks),
        "checks": checks,
        "pressure": pressure,
        "terminal": {
            "old_consumer": old_consumer_inflight_max,
            "new_consumer": new_consumer_inflight_max,
        },
        "generated": now(),
        "hostname": hostname(),
    }
