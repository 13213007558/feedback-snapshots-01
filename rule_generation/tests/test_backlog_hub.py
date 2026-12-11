"""Tests for byte budgets, session sequencing, fan-out and isolation."""

from __future__ import annotations

import asyncio
from contextlib import suppress
import json
import unittest

from rule_generation.backlog import BufferBudget
from rule_generation.generations import RuleRegistry
from rule_generation.generations import STANDARD_RULE
from rule_generation.generations import TRIAL_RULE
from rule_generation.hub import Hub
from rule_generation.hub import Session
from rule_generation.trace import TraceRecorder


class FakeTransport:
    """In-memory WebSocket transport with optional send backpressure."""

    def __init__(self, *, block_send: bool = False) -> None:
        self.sent: list[str] = []
        self.accept_headers: list[tuple[str, str]] | None = None
        self.closed: list[tuple[int | None, str | None]] = []
        self._incoming: asyncio.Queue[str | Exception] = asyncio.Queue()
        self._gate: asyncio.Event | None = asyncio.Event() if block_send else None

    async def accept(self, subprotocol=None, headers=None):
        self.accept_headers = headers

    async def send_text(self, payload: str) -> None:
        if self._gate is not None and not self._gate.is_set():
            await self._gate.wait()
        self.sent.append(payload)

    async def receive_text(self) -> str:
        item = await self._incoming.get()
        if isinstance(item, Exception):
            raise item
        return item

    async def close(self, code=None, reason=None):
        self.closed.append((code, reason))

    def feed(self, text: str) -> None:
        self._incoming.put_nowait(text)

    def release_gate(self) -> None:
        if self._gate is not None:
            self._gate.set()

    def parsed(self) -> list[dict]:
        return [json.loads(message) for message in self.sent]


class BudgetTests(unittest.TestCase):
    def test_reserve_release_and_peak(self):
        budget = BufferBudget(limit_bytes=1000, session_quota_bytes=400)
        ok, _ = budget.reserve('s', 100)
        self.assertTrue(ok)
        self.assertEqual(budget.total, 100)
        self.assertEqual(budget.peak, 100)
        budget.release('s', 40)
        self.assertEqual(budget.total, 60)
        budget.release('s', 60)
        self.assertEqual(budget.total, 0)

    def test_session_quota_rejects_only_oversized_session(self):
        budget = BufferBudget(limit_bytes=10_000, session_quota_bytes=500)
        self.assertTrue(budget.reserve('healthy', 10)[0])
        self.assertTrue(budget.reserve('slow', 400)[0])
        ok, scope = budget.reserve('slow', 200)
        self.assertFalse(ok)
        self.assertEqual(scope, 'session_quota')
        # Healthy session can still reserve.
        self.assertTrue(budget.reserve('healthy', 10)[0])

    def test_global_cap_is_hard(self):
        budget = BufferBudget(limit_bytes=1000, session_quota_bytes=10_000)
        self.assertTrue(budget.reserve('a', 600)[0])
        ok, scope = budget.reserve('b', 500)
        self.assertFalse(ok)
        self.assertEqual(scope, 'global_limit')
        self.assertLessEqual(budget.total, budget.limit_bytes)


class SessionActorTests(unittest.IsolatedAsyncioTestCase):
    async def _start_session(
        self,
        transport,
        rule=STANDARD_RULE,
        budget=None,
        role='producer',
        endpoint='/ws/producer',
    ):
        trace = TraceRecorder()
        budget = budget or BufferBudget()
        session = Session(
            session_id='sess-1',
            role=role,
            endpoint=endpoint,
            rule=rule,
            transport=transport,
            trace=trace,
            budget=budget,
        )
        run_task = asyncio.create_task(session.run())
        await asyncio.sleep(0.05)
        return session, run_task, trace, budget

    async def test_handshake_headers_and_contiguous_send_sequence(self):
        transport = FakeTransport()
        session, run_task, trace, _ = await self._start_session(transport)
        self.assertEqual(transport.accept_headers[0], ('x-rule-generation', '2'))
        session.deliver_state(1, Hub.make_canonical(1))
        session.deliver_state(2, Hub.make_canonical(2))
        await asyncio.sleep(0.05)
        frames = transport.parsed()
        self.assertEqual([frame['seq'] for frame in frames], [1, 2, 3])
        self.assertEqual(frames[0]['type'], 'hello')
        self.assertEqual([frame['tick'] for frame in frames[1:]], [1, 2])
        session.request_close(1000, 'test_done')
        await asyncio.wait_for(run_task, timeout=3)
        self.assertEqual(transport.closed[-1][0], 1000)
        exits = [event for event in trace.events if event.event == 'exit']
        self.assertEqual(len(exits), 1)
        self.assertEqual(exits[0].fields['code'], 1000)

    async def test_ping_gets_pong_in_pinned_convention(self):
        transport = FakeTransport()
        session, run_task, _, _ = await self._start_session(
            transport, rule=TRIAL_RULE, role='console', endpoint='/ws/console'
        )
        transport.feed('{"type":"trial.ping","protocol":"trial-v1"}')
        await asyncio.sleep(0.05)
        frames = transport.parsed()
        self.assertEqual(frames[-1]['type'], 'trial.pong')
        self.assertEqual(frames[-1]['n'], len(frames))
        session.request_close(1000, 'done')
        await asyncio.wait_for(run_task, timeout=3)

    async def test_over_budget_session_is_closed_1013_and_budget_released(self):
        transport = FakeTransport(block_send=True)
        budget = BufferBudget(limit_bytes=100_000, session_quota_bytes=4_000)
        trace = TraceRecorder()
        session = Session(
            session_id='slow',
            role='producer',
            endpoint='/ws/producer',
            rule=STANDARD_RULE,
            transport=transport,
            trace=trace,
            budget=budget,
        )
        run_task = asyncio.create_task(session.run())
        await asyncio.sleep(0.05)
        # The sender is blocked on the hello frame; queue a frame larger than
        # the per-session quota to force the overflow policy.
        session._emit(lambda seq: {'type': 'state', 'seq': seq, 'pad': 'x' * 20_000})
        await asyncio.sleep(0.2)
        self.assertTrue(
            any(code == 1013 for code, _ in transport.closed), transport.closed
        )
        await asyncio.wait_for(run_task, timeout=3)
        self.assertEqual(budget.total, 0)
        exit_events = [e for e in trace.events if e.event == 'exit']
        self.assertEqual(exit_events[-1].fields['code'], 1013)
        notes = [e for e in trace.events if e.event == 'backlog_reject']
        self.assertTrue(notes)
        transport.release_gate()
        with suppress(Exception):
            await run_task


class HubIsolationTests(unittest.IsolatedAsyncioTestCase):
    async def test_slow_session_pressure_does_not_block_healthy_session(self):
        trace = TraceRecorder()
        hub = Hub(
            RuleRegistry(),
            trace,
            tick_interval=10,
            budget_limit_bytes=1_000_000,
            session_quota_bytes=4_000,
        )
        slow_transport = FakeTransport(block_send=True)
        healthy_transport = FakeTransport()
        slow = Session(
            session_id='slow',
            role='console',
            endpoint='/ws/console',
            rule=TRIAL_RULE,
            transport=slow_transport,
            trace=trace,
            budget=hub.budget,
        )
        healthy = Session(
            session_id='healthy',
            role='producer',
            endpoint='/ws/producer',
            rule=STANDARD_RULE,
            transport=healthy_transport,
            trace=trace,
            budget=hub.budget,
        )
        slow_task = asyncio.create_task(slow.run())
        healthy_task = asyncio.create_task(healthy.run())
        hub.add(slow)
        hub.add(healthy)
        await asyncio.sleep(0.05)

        # Realistic tick cadence: the healthy sender drains every frame while
        # the blocked slow transport accumulates its queue toward the quota.
        for tick in range(1, 41):
            await hub.publish_tick(tick)
            await asyncio.sleep(0.005)
        await asyncio.sleep(0.3)

        # The stalled session crossed its quota and was closed on its own.
        self.assertTrue(any(code == 1013 for code, _ in slow_transport.closed))
        await asyncio.wait_for(slow_task, timeout=3)

        # The healthy session never closed and kept receiving every tick.
        self.assertEqual(healthy_transport.closed, [])
        healthy_frames = healthy_transport.parsed()
        sequences = [frame['seq'] for frame in healthy_frames]
        self.assertEqual(sequences, list(range(1, len(sequences) + 1)))
        ticks = [frame['tick'] for frame in healthy_frames if frame['type'] == 'state']
        self.assertEqual(ticks, list(range(1, len(ticks) + 1)))

        for tick in range(100, 106):
            await hub.publish_tick(tick)
            await asyncio.sleep(0.005)
        await asyncio.sleep(0.05)
        after = healthy_transport.parsed()
        self.assertEqual([f['seq'] for f in after], list(range(1, len(after) + 1)))

        healthy.request_close(1000, 'done')
        await asyncio.wait_for(healthy_task, timeout=3)
        slow_transport.release_gate()

    async def test_retire_console_generation_uses_old_rule_terminal(self):
        trace = TraceRecorder()
        hub = Hub(RuleRegistry(), trace, tick_interval=10)
        transport = FakeTransport()
        session = Session(
            session_id='old-console',
            role='console',
            endpoint='/ws/console',
            rule=TRIAL_RULE,
            transport=transport,
            trace=trace,
            budget=hub.budget,
            on_finished=hub.discard,
        )
        task = asyncio.create_task(session.run())
        hub.add(session)
        await asyncio.sleep(0.05)
        session.deliver_state(1, Hub.make_canonical(1))
        await asyncio.sleep(0.05)
        targeted = hub.retire_console_generation(1)
        self.assertEqual(targeted, ['old-console'])
        await asyncio.wait_for(task, timeout=3)

        frames = transport.parsed()
        self.assertEqual(frames[-1]['type'], 'trial.retired')
        self.assertEqual(frames[-1]['protocol'], 'trial-v1')
        self.assertEqual(transport.closed[-1], (1000, 'trial_rule_withdrawn'))
        # No state frame may follow the terminal frame.
        self.assertEqual(frames[-1]['type'], 'trial.retired')
        self.assertNotIn('trial.state', [f['type'] for f in frames[-1:]])


if __name__ == '__main__':
    unittest.main()
