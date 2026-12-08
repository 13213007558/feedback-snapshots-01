"""Focused live-broker checks for the T27 pull boundary fix.

Runs inside the lab client against LAB_OLD_*/LAB_NEW_* brokers.  Validates:
  1. pull requests carrying max_bytes are accepted by nats-server 2.11
  2. idle_heartbeat values accepted by pull requests (document the 400 range)
  3. PullSubscription.drain() deterministically settles a late status and a
     data reply that arrives after the owning fetch generation gave up
Prints T27_CHECKS_JSON and exits non-zero on failure.
"""
from __future__ import annotations

import asyncio
import json
import os
import sys
import time

import nats
from nats.js import api as jsapi

TAG = os.environ.get("LAB_EXPERIMENT", "local")
results: list[dict] = []


def record(name: str, ok: bool, detail: str = "") -> None:
    results.append({"check": name, "ok": bool(ok), "detail": detail[:500]})
    print(f"[check] {'PASS' if ok else 'FAIL'} {name} {detail}", flush=True)


async def connect(side: str):
    host = os.environ[f"LAB_{side.upper()}_HOST"]
    port = os.environ.get(f"LAB_{side.upper()}_PORT", "4222")
    domain = os.environ.get(f"LAB_{side.upper()}_DOMAIN", side)
    nc = await nats.connect(f"nats://{host}:{port}", connect_timeout=10)
    return nc, nc.jetstream(domain=domain)


async def check_max_bytes(js, side: str) -> None:
    stream = f"T27_CHECK_MB_{side}_{TAG[:8]}"
    subject = f"t27.check.mb.{side}.{TAG[:8]}"
    durable = f"t27-check-mb-{side}-{TAG[:8]}"
    try:
        await js.add_stream(name=stream, subjects=[subject], storage=jsapi.StorageType.FILE)
        for i in range(8):
            await js.publish(subject, bytes([65 + (i % 26)]) * 100_000, timeout=10)
        sub = await js.pull_subscribe(subject, durable=durable, stream=stream)
        # Cap each request at 256 KiB while asking for a large batch.
        msgs = await sub.fetch(batch=100, timeout=5, max_bytes=256 * 1024)
        total = sum(len(m.data) for m in msgs)
        for m in msgs:
            await m.ack()
        record(
            f"max_bytes accepted on {side}",
            len(msgs) >= 1 and total <= 256 * 1024 * len(msgs) and all(len(m.data) <= 100_000 for m in msgs),
            f"got {len(msgs)} msgs total={total}",
        )
        await sub.unsubscribe()
    except Exception as exc:  # noqa: BLE001
        record(f"max_bytes accepted on {side}", False, f"{type(exc).__name__}: {exc}")


async def check_heartbeat(js, side: str) -> None:
    stream = f"T27_CHECK_HB_{side}_{TAG[:8]}"
    subject = f"t27.check.hb.{side}.{TAG[:8]}"
    durable = f"t27-check-hb-{side}-{TAG[:8]}"
    try:
        await js.add_stream(name=stream, subjects=[subject], storage=jsapi.StorageType.FILE)
        sub = await js.pull_subscribe(subject, durable=durable, stream=stream)
        for hb in (0.25, 1.0):
            t0 = time.monotonic()
            try:
                await sub.fetch(batch=1, timeout=0.6, heartbeat=hb)
                record(f"heartbeat {hb}s on {side}", False, "unexpected message")
            except nats.errors.TimeoutError:
                record(f"heartbeat {hb}s on {side}", True, f"timed out in {time.monotonic()-t0:.2f}s (accepted)")
            except Exception as exc:  # noqa: BLE001
                record(f"heartbeat {hb}s on {side}", False, f"{type(exc).__name__}: {exc}")
        await sub.unsubscribe()
    except Exception as exc:  # noqa: BLE001
        record(f"heartbeat setup on {side}", False, f"{type(exc).__name__}: {exc}")


async def check_drain_ownership(nc, js, side: str) -> None:
    stream = f"T27_CHECK_DR_{side}_{TAG[:8]}"
    subject = f"t27.check.dr.{side}.{TAG[:8]}"
    durable = f"t27-check-dr-{side}-{TAG[:8]}"
    try:
        await js.add_stream(name=stream, subjects=[subject], storage=jsapi.StorageType.FILE)
        sub = await js.pull_subscribe(subject, durable=durable, stream=stream)

        # 1) Empty fetch times out; the server's late 408 settles in the queue.
        try:
            await sub.fetch(batch=1, timeout=0.4)
            record(f"drain status sweep on {side}", False, "fetch did not time out")
        except nats.errors.TimeoutError:
            pass
        await asyncio.sleep(0.8)
        late = await sub.drain(timeout=2)
        ok_status = sub.late_status_discarded >= 1 and not late
        record(
            f"drain discards late status on {side}",
            ok_status,
            f"status_discarded={sub.late_status_discarded} data_reclaimed={sub.late_data_reclaimed}",
        )

        # 2) A pull reply (data) that no fetch call is waiting on is reclaimed
        #    by drain() with deterministic ownership and acked by the caller.
        await js.publish(subject, b"drain-owned-payload", timeout=10)
        req = json.dumps({"batch": 1, "expires": 5_000_000_000}).encode()
        await nc.publish(sub._nms, req, sub._deliver)
        await asyncio.sleep(0.6)
        reclaimed = await sub.drain(timeout=2)
        ok_data = len(reclaimed) == 1 and reclaimed[0].data == b"drain-owned-payload"
        if ok_data:
            await reclaimed[0].ack()
        reclaimed_repr = [repr(m.data) for m in reclaimed]
        record(
            f"drain reclaims late data on {side}",
            ok_data,
            f"reclaimed={reclaimed_repr} epoch={sub.epoch}",
        )
        await sub.unsubscribe()
    except Exception as exc:  # noqa: BLE001
        import traceback
        traceback.print_exc()
        record(f"drain ownership on {side}", False, f"{type(exc).__name__}: {exc}")


async def amain() -> int:
    print(f"[checks] tag={TAG} peer={os.environ.get('LAB_PEER')}", flush=True)
    for side in ("old", "new"):
        nc, js = await connect(side)
        try:
            await check_max_bytes(js, side)
            await check_heartbeat(js, side)
            await check_drain_ownership(nc, js, side)
        finally:
            with contextlib_suppress():
                await nc.close()
    passed = all(r["ok"] for r in results)
    print("T27_CHECKS_JSON=" + json.dumps({"passed": passed, "results": results}), flush=True)
    print("[checks] RESULT " + ("PASS" if passed else "FAIL"), flush=True)
    return 0 if passed else 3


class contextlib_suppress:
    def __enter__(self):
        return None

    def __exit__(self, *args):
        return True


if __name__ == "__main__":
    try:
        rc = asyncio.run(amain())
    except Exception:  # noqa: BLE001
        import traceback
        traceback.print_exc()
        rc = 1
    sys.exit(rc)
