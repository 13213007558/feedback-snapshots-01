"""Independent publisher container: continuous file tasks across the cutover."""
from __future__ import annotations

import asyncio
import json
import os
import time
from argparse import Namespace

import aio_pika
from aio_pika import ExchangeType, Message

from .broker import EXCHANGE, ROUTE, amqp_url, endpoints
from .runtime import RunPaths, JsonlRecorder, read_json, write_json_atomic


async def wait_for_service(paths: RunPaths, timeout: float) -> dict:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        payload = read_json(paths.control, retries=1, delay=0)
        if payload and payload.get("topology_ready"):
            return payload
        await asyncio.sleep(0.1)
    raise RuntimeError("cutover service did not publish topology")


async def connect_with_retry(url: str, timeout: float = 30.0):
    deadline = time.monotonic() + timeout
    while True:
        try:
            return await aio_pika.connect_robust(url, timeout=5)
        except Exception:
            if time.monotonic() >= deadline:
                raise
            await asyncio.sleep(0.2)


class Publisher:
    """Keeps the same EXCHANGE/ROUTE bound on one broker side."""

    def __init__(self, side, endpoint, recorder):
        self.side = side
        self.endpoint = endpoint
        self.recorder = recorder
        self.connection = None
        self.channel = None
        self.exchange = None
        self.url = amqp_url(endpoint)

    async def open(self):
        self.connection = await connect_with_retry(self.url)
        self.channel = await self.connection.channel()
        self.exchange = await self.channel.declare_exchange(
            EXCHANGE, ExchangeType.DIRECT, durable=True, auto_delete=False
        )

    async def publish(
        self, message_id: str, seq: int, routing_key: str = ROUTE
    ) -> bool:
        body = json.dumps(
            {"id": message_id, "seq": seq, "source": self.side},
            separators=(",", ":"),
        ).encode()
        try:
            await self.exchange.publish(
                Message(body, message_id=message_id, delivery_mode=2),
                routing_key,
                mandatory=False,
                timeout=5,
            )
            return True
        except Exception as exc:
            self.recorder.write(
                "publish-error",
                side=self.side,
                seq=seq,
                message_id=message_id,
                error=f"{type(exc).__name__}: {exc}"[:200],
            )
            return False

    async def close(self):
        if self.connection is not None:
            await self.connection.close()


async def run_pressure(paths: RunPaths, args: Namespace) -> int:
    control = await wait_for_service(paths, 90)
    rate = args.rate or 40.0
    duration = args.duration or 60.0
    recorder = JsonlRecorder(paths.send_log)
    endpoints_map = endpoints()
    old = Publisher("old", endpoints_map["old"], recorder)
    new = Publisher("new", endpoints_map["new"], recorder)
    await old.open()
    await new.open()
    write_json_atomic(paths.pressure_ready, {"ready": True, "ts": time.time()})

    stop_at = float(control["stop_at_wall"])

    start_at = float(control.get("publish_start_wall", time.time()))
    rollback_at = float(control["rollback_at_wall"])
    interval = 1.0 / rate
    next_at = start_at
    seq = 0
    sent_ok = 0
    gaps_ms = []
    last_wall = None
    phase = "dual"
    while (
        seq < (getattr(args, "max_messages", None) or 10**9)
        and time.time() < stop_at
    ):
        now = time.monotonic()
        if now < next_at:
            await asyncio.sleep(min(next_at - now, 0.02))
            continue
        wall = time.time()
        seq += 1
        message_id = f"file-{seq:06d}"
        control_now = read_json(paths.control, retries=1, delay=0) or {}
        # Rollback becomes the write phase only after OLD has the live route
        # back. Until then the pressure vessel keeps writing to NEW.
        if wall >= rollback_at and control_now.get("rollback_ready"):
            phase = "rollback"
        elif control_now.get("write_new_only"):
            phase = "new-only"
        else:
            phase = "dual"

        old_ok = True
        new_ok = True
        if phase == "dual":
            old_ok = await old.publish(message_id, seq, ROUTE)
            new_ok = await new.publish(message_id, seq, ROUTE)
        elif phase == "new-only":
            new_ok = await new.publish(message_id, seq, ROUTE)
        else:
            # The service publishes `rollback_ready` only after OLD has the
            # live route back, so rollback traffic resumes there.
            old_ok = await old.publish(message_id, seq, ROUTE)
        if old_ok and new_ok:
            sent_ok += 1
        if last_wall is not None:
            gaps_ms.append((wall - last_wall) * 1000.0)
        last_wall = wall
        recorder.write(
            "sent",
            seq=seq,
            message_id=message_id,
            phase=phase,
            old_ok=old_ok,
            new_ok=new_ok,
            ts_wall=wall,
        )
        next_at += interval

    recorder.flush()
    summary = {
        "sent": seq,
        "sent_confirmed": sent_ok,
        "rate": rate,
        "duration": duration,
        "gap_ms_max": max(gaps_ms) if gaps_ms else 0.0,
        "gaps_over_200ms": sum(1 for gap in gaps_ms if gap > 200.0),
        "peer_hostname": os.uname().nodename,
    }
    write_json_atomic(paths.pressure_summary, summary)
    recorder.close()
    await old.close()
    await new.close()
    print(json.dumps({"pressure": summary}, ensure_ascii=False), flush=True)
    return 0
