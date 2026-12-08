"""Mock-level regression tests for T27 pull cutover boundaries.

These exercise PullSubscription generation ownership, byte accounting,
max_bytes wiring and the deterministic drain() settlement without requiring a
nats-server; live broker behaviour is covered by t27_lab/scenario.py.
"""

import time
import unittest
from unittest import mock

import nats
from nats.aio.msg import Msg
from nats.aio.subscription import Subscription
from nats.js.client import JetStreamContext


def _make_pull_sub(held_limit=24 * 1024 * 1024, request_max_bytes=8 * 1024 * 1024):
    nc = nats.NATS()
    js = nc.jetstream()
    sub = JetStreamContext.PullSubscription(
        js,
        Subscription(nc),
        "TEST",
        "consumer",
        b"_INBOX.test",
        held_bytes_limit=held_limit,
        request_max_bytes=request_max_bytes,
    )
    return nc, js, sub


class PullCutoverBoundaryTest(unittest.IsolatedAsyncioTestCase):
    async def test_fetch_one_wires_max_bytes_and_releases_accounting(self):
        nc, _js, sub = _make_pull_sub()
        data = b"x" * 100
        data_msg = Msg(nc, data=data)
        with (
            mock.patch.object(nc, "publish", new_callable=mock.AsyncMock) as publish,
            mock.patch.object(sub, "_next_msg", new_callable=mock.AsyncMock, return_value=data_msg),
        ):
            result = await sub.fetch(1, timeout=1)
        self.assertEqual([m.data for m in result], [data])
        self.assertEqual(sub.active_fetches, 0)
        self.assertEqual(sub.batch_held_bytes, 0)
        self.assertEqual(publish.await_count, 1)
        args, kwargs = publish.await_args
        self.assertEqual(args[0], "$JS.API.CONSUMER.MSG.NEXT.TEST.consumer")
        req = __import__("json").loads(args[1].decode())
        self.assertEqual(req["batch"], 1)
        self.assertEqual(req["max_bytes"], 8 * 1024 * 1024)
        self.assertEqual(args[2], "_INBOX.test")

    async def test_fetch_n_returns_drained_batch_without_extra_request(self):
        nc, _js, sub = _make_pull_sub()
        queue = sub._sub._pending_queue
        for i in range(3):
            queue.put_nowait(Msg(nc, data=f"m{i}".encode()))
        with mock.patch.object(nc, "publish", new_callable=mock.AsyncMock) as publish:
            result = await sub.fetch(3, timeout=1)
        self.assertEqual([m.data for m in result], [b"m0", b"m1", b"m2"])
        self.assertEqual(publish.await_count, 0)
        self.assertEqual(sub.batch_held_bytes, 0)
        self.assertEqual(sub.active_fetches, 0)

    async def test_drain_reclaims_late_data_and_discards_status(self):
        nc, _js, sub = _make_pull_sub()
        queue = sub._sub._pending_queue
        queue.put_nowait(Msg(nc, data=b"late-data"))
        queue.put_nowait(Msg(nc, headers={"Status": "408"}))
        late = await sub.drain(timeout=1)
        self.assertEqual([m.data for m in late], [b"late-data"])
        self.assertEqual(sub.late_data_reclaimed, 1)
        self.assertEqual(sub.late_status_discarded, 1)
        self.assertTrue(queue.empty())
        self.assertEqual(sub.epoch, 1)

    async def test_drain_waits_for_active_fetch_then_settles(self):
        nc, _js, sub = _make_pull_sub()
        sub._active_fetches = 1
        sub._fetches_idle.clear()

        async def settle_soon():
            import asyncio

            await asyncio.sleep(0.05)
            sub._active_fetches = 0
            sub._fetches_idle.set()
            sub._sub._pending_queue.put_nowait(Msg(nc, data=b"tail"))

        import asyncio

        asyncio.create_task(settle_soon())
        late = await sub.drain(timeout=2)
        self.assertEqual([m.data for m in late], [b"tail"])

    async def test_budget_gate_passes_when_under_limit(self):
        _nc, _js, sub = _make_pull_sub(held_limit=1000)
        sub._batch_held_bytes = 10
        t0 = time.monotonic()
        await sub._await_held_budget()
        self.assertLess(time.monotonic() - t0, 0.05)
        self.assertEqual(sub.budget_waits, 0)

    async def test_budget_gate_bounded_when_over_limit(self):
        _nc, _js, sub = _make_pull_sub(held_limit=100)
        sub._batch_held_bytes = 999
        with mock.patch("nats.js.client.PULL_HELD_BUDGET_WAIT_S", 0.02):
            t0 = time.monotonic()
            await sub._await_held_budget()
            elapsed = time.monotonic() - t0
        self.assertGreaterEqual(elapsed, 0.015)
        self.assertLess(elapsed, 0.2)
        self.assertEqual(sub.budget_waits, 1)

    async def test_explicit_max_bytes_zero_disables_wire_cap(self):
        nc, _js, sub = _make_pull_sub(request_max_bytes=None)
        data_msg = Msg(nc, data=b"z")
        with (
            mock.patch.object(nc, "publish", new_callable=mock.AsyncMock) as publish,
            mock.patch.object(sub, "_next_msg", new_callable=mock.AsyncMock, return_value=data_msg),
        ):
            await sub.fetch(1, timeout=1, max_bytes=0)
        import json

        req = json.loads(publish.await_args.args[1].decode())
        self.assertNotIn("max_bytes", req)


if __name__ == "__main__":
    unittest.main()
