"""
Server-free deterministic acceptance for connection/subscription drain with
in-flight callbacks that publish work results.

The fixed schedule is shared by every scenario:

  1. subscription S1 callback enters and blocks on a synchronization gate;
  2. subscription S2 callback completes normally and publishes its result;
  3. the waiting drain deadline fires exactly once.

The three observable channels from the task are asserted:

  * messages actually delivered (queue entries / callbacks that started);
  * callbacks that have started (and their terminal phase);
  * result PUB frames actually handed to the scripted transport.

Diagnostics are asserted through the code-only :class:`DrainReceipt` / trace
(subscription codes ``S1``/``S2`` and ``DrainPhase`` codes) and through the
raw frames recorded by the fake transport. No real NATS server is required.
"""

from __future__ import annotations

import asyncio
import re
import unittest
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import ParseResult

from nats.aio.client import Client
from nats.aio.drain import DrainPhase, DrainReceipt
from nats.aio.transport import Transport

DRAIN_TIMEOUT = 0.2
SCHEDULE_TIMEOUT = 5.0


class ScriptedTransport(Transport):
    """In-memory NATS transport recording every outbound frame and scripting input."""

    def __init__(self, label: str, trace: List[Tuple[str, Any]]) -> None:
        self.label = label
        self.trace = trace
        self.line_q: asyncio.Queue[bytes] = asyncio.Queue()
        self.byte_q: asyncio.Queue[bytes] = asyncio.Queue()
        self.out = bytearray()
        self.write_count = 0
        self.drain_count = 0
        self.closed = False
        self._ping_writes = 0

    async def connect(self, uri: ParseResult, buffer_size: int, connect_timeout: int) -> None:
        self.trace.append(("T_CONNECT", self.label))
        info = (
            b'INFO {"server_id":"fake","version":"2.17.0","go":"python",'
            b'"host":"127.0.0.1","port":4222,"auth_required":false,'
            b'"tls_required":false,"max_payload":1048576,"proto":1}\r\n'
        )
        # Handshake reads INFO then the PONG that answers the handshake PING.
        self.line_q.put_nowait(info)
        self.line_q.put_nowait(b"PONG\r\n")

    async def connect_tls(self, uri, ssl_context, buffer_size, connect_timeout) -> None:
        raise RuntimeError("tls is not used by the scripted drain harness")

    def write(self, payload: bytes) -> None:
        data = bytes(payload)
        self.write_count += 1
        self.out.extend(data)
        self.trace.append(("T_WRITE", self.label, len(data)))
        if data == b"PING\r\n":
            self._ping_writes += 1
            if self._ping_writes > 1:
                # Runtime PING (flush barrier): the scripted server replies on
                # the byte stream consumed by the read loop/parser.
                self.byte_q.put_nowait(b"PONG\r\n")

    def writelines(self, payload: List[bytes]) -> None:
        for chunk in payload:
            self.write(chunk)

    async def read(self, buffer_size: int) -> bytes:
        chunk = await self.byte_q.get()
        self.trace.append(("T_READ", self.label, len(chunk)))
        return chunk

    async def readline(self) -> bytes:
        line = await self.line_q.get()
        self.trace.append(("T_READLINE", self.label, line.split(b"\r\n", 1)[0][:24]))
        return line

    async def drain(self) -> None:
        self.drain_count += 1
        self.trace.append(("T_DRAIN", self.label, self.drain_count))

    async def wait_closed(self) -> None:
        return None

    def close(self) -> None:
        self.closed = True
        self.trace.append(("T_CLOSE", self.label))

    def at_eof(self) -> bool:
        return False

    def __bool__(self) -> bool:
        return not self.closed

    def feed_msg(self, subject: str, sid: int, payload: bytes) -> None:
        frame = f"MSG {subject} {sid} {len(payload)}\r\n".encode() + payload + b"\r\n"
        self.byte_q.put_nowait(frame)

    def pub_frames(self) -> List[Tuple[str, bytes]]:
        """Parse ``PUB <subject> <payload-len>`` frames from recorded bytes."""
        blob = bytes(self.out)
        frames: List[Tuple[str, bytes]] = []
        for match in re.finditer(rb"PUB\s+(\S+)\s+(\d+)\r\n", blob):
            subject = match.group(1).decode()
            payload_len = int(match.group(2))
            start = match.end()
            payload = blob[start : start + payload_len]
            frames.append((subject, payload))
        return frames

    def control_frames(self) -> List[str]:
        blob = bytes(self.out)
        return [
            line.decode(errors="replace")
            for line in re.findall(rb"^(?:SUB|UNSUB|PING|PONG|CONNECT)\b[^\r\n]*", blob, re.M)
        ]


async def build_client(
    label: str,
    trace: List[Tuple[str, Any]],
    drain_timeout: float = DRAIN_TIMEOUT,
) -> Tuple[Client, ScriptedTransport, List[BaseException], asyncio.Event]:
    transport = ScriptedTransport(label, trace)
    errors: List[BaseException] = []
    closed = asyncio.Event()

    async def error_cb(error: BaseException) -> None:
        errors.append(error)
        trace.append(("ERROR_CB", type(error).__name__, str(error)))

    async def closed_cb() -> None:
        trace.append(("CLOSED_CB", label))
        closed.set()

    nc = Client()

    async def fake_connect(server) -> None:
        nc._transport = transport
        await transport.connect(server.uri, 65536, 5)

    nc._connect_to_server = fake_connect  # type: ignore[method-assign]
    await nc.connect(
        servers="nats://scripted.local:4222",
        error_cb=error_cb,
        closed_cb=closed_cb,
        allow_reconnect=False,
        drain_timeout=drain_timeout,
        ping_interval=3600.0,
        flush_timeout=5.0,
    )
    return nc, transport, errors, closed


async def wait_for_transport_pub(transport: ScriptedTransport, subject: str, timeout: float = SCHEDULE_TIMEOUT) -> None:
    deadline = asyncio.get_running_loop().time() + timeout
    while asyncio.get_running_loop().time() < deadline:
        if any(pub_subject == subject for pub_subject, _ in transport.pub_frames()):
            return
        await asyncio.sleep(0.01)
    raise AssertionError(f"timed out waiting for transport PUB {subject!r}")


async def wait_until(predicate, timeout: float = SCHEDULE_TIMEOUT) -> None:
    deadline = asyncio.get_running_loop().time() + timeout
    while asyncio.get_running_loop().time() < deadline:
        if predicate():
            return
        await asyncio.sleep(0.01)
    raise AssertionError("condition not reached before timeout")


async def run_connection_drain_path() -> Dict[str, Any]:
    """Whole-connection drain with the fixed two-subscription schedule."""
    trace: List[Tuple[str, Any]] = []
    nc, transport, errors, closed = await build_client("CONN", trace)

    a_entered = asyncio.Event()
    a_release = asyncio.Event()
    b_published = asyncio.Event()

    async def callback_s1(msg) -> None:
        trace.append(("CB_START", "S1", msg.subject))
        a_entered.set()
        try:
            await a_release.wait()
            trace.append(("CB_DONE", "S1"))
            await nc.publish("result.s1", b"result-s1")
            trace.append(("PUB_CALL_OK", "S1"))
        except asyncio.CancelledError:
            trace.append(("CB_CANCELLED", "S1"))
            raise

    async def callback_s2(msg) -> None:
        trace.append(("CB_START", "S2", msg.subject))
        # Fixed order: S1 is blocked before S2 proceeds.
        await a_entered.wait()
        await asyncio.sleep(0)
        trace.append(("CB_DONE", "S2"))
        await nc.publish("result.s2", b"result-s2")
        trace.append(("PUB_CALL_OK", "S2"))
        b_published.set()

    sub_s1 = await nc.subscribe("job.s1", cb=callback_s1)
    sub_s2 = await nc.subscribe("job.s2", cb=callback_s2)
    assert sub_s1.code == "S1" and sub_s2.code == "S2"

    # Deliver one job per subscription before draining.
    transport.feed_msg("job.s1", sub_s1._id, b"job-s1")
    transport.feed_msg("job.s2", sub_s2._id, b"job-s2")

    await asyncio.wait_for(a_entered.wait(), SCHEDULE_TIMEOUT)
    trace.append(("SCHEDULE", "S1_BLOCKED"))

    drain_task = asyncio.create_task(nc.drain())
    trace.append(("DRAIN_STARTED", "CONN"))

    # S2 completes and its result reaches the transport before the deadline.
    await asyncio.wait_for(b_published.wait(), SCHEDULE_TIMEOUT)
    await wait_for_transport_pub(transport, "result.s2")
    await wait_until(lambda: sub_s2._closed)
    trace.append(("SCHEDULE", "S2_DONE_PUB_AT_TRANSPORT"))

    # Deliver extra messages AFTER drain interest was withdrawn. S2's sid is
    # already removed; S1's callback is still occupied, so its second delivery
    # stays queued and never starts a second callback.
    transport.feed_msg("job.s1", sub_s1._id, b"job-s1-late")
    transport.feed_msg("job.s2", sub_s2._id, b"job-s2-late")
    await asyncio.sleep(0.05)
    trace.append(("SCHEDULE", "LATE_DELIVERIES_FED"))

    await asyncio.wait_for(drain_task, SCHEDULE_TIMEOUT)
    trace.append(("DRAIN_RETURNED", nc.drain_receipt is not None))

    try:
        await asyncio.wait_for(closed.wait(), SCHEDULE_TIMEOUT)
    except asyncio.TimeoutError:
        trace.append(("CLOSED_CB_TIMEOUT", "CONN"))

    timeout_errors = [e for e in errors if type(e).__name__ == "DrainTimeoutError"]
    timeout_receipt: Optional[DrainReceipt] = getattr(timeout_errors[0], "receipt", None) if timeout_errors else None
    final_receipt = nc.drain_receipt

    result = {
        "path": "connection",
        "trace": trace,
        "transport_pubs": transport.pub_frames(),
        "control_frames": transport.control_frames(),
        "errors": errors,
        "timeout_errors": timeout_errors,
        "timeout_receipt": timeout_receipt,
        "final_receipt": final_receipt,
        "nc": nc,
        "transport": transport,
        "sub_s1": sub_s1,
        "sub_s2": sub_s2,
        "closed_event": closed,
        "a_release": a_release,
    }
    return result


async def run_single_subscription_drain_path(drive: str = "native") -> Dict[str, Any]:
    """
    Drain the blocking subscription alone; the connection stays open.

    ``drive="native"`` uses the new bounded ``sub.drain(timeout=...)`` receipt
    API; ``drive="external"`` uses the historical test idiom
    ``asyncio.wait_for(sub.drain(), timeout)`` with no timeout argument.
    """
    trace: List[Tuple[str, Any]] = []
    nc, transport, errors, closed = await build_client("SUB", trace)

    a_entered = asyncio.Event()
    a_release = asyncio.Event()
    b_published = asyncio.Event()

    async def callback_s1(msg) -> None:
        trace.append(("CB_START", "S1", msg.subject))
        a_entered.set()
        try:
            await a_release.wait()
            trace.append(("CB_DONE", "S1"))
            await nc.publish("result.s1", b"result-s1-late")
            trace.append(("PUB_CALL_OK", "S1-LATE"))
        except asyncio.CancelledError:
            trace.append(("CB_CANCELLED", "S1"))
            raise

    async def callback_s2(msg) -> None:
        trace.append(("CB_START", "S2", msg.subject))
        await a_entered.wait()
        await asyncio.sleep(0)
        trace.append(("CB_DONE", "S2"))
        await nc.publish("result.s2", b"result-s2")
        trace.append(("PUB_CALL_OK", "S2"))
        b_published.set()

    sub_s1 = await nc.subscribe("job.s1", cb=callback_s1)
    sub_s2 = await nc.subscribe("job.s2", cb=callback_s2)
    transport.feed_msg("job.s1", sub_s1._id, b"job-s1")
    transport.feed_msg("job.s2", sub_s2._id, b"job-s2")
    await asyncio.wait_for(a_entered.wait(), SCHEDULE_TIMEOUT)

    # Drain only the blocking subscription, bounded by the same deadline.
    sub_receipt: Optional[DrainReceipt]
    if drive == "native":
        sub_receipt = await sub_s1.drain(timeout=DRAIN_TIMEOUT)
        trace.append(("SUB_DRAIN_RETURNED", sub_receipt.timed_out if sub_receipt else None))
    else:
        # Historical driving idiom: the caller bounds the unbounded drain.
        sub_drain_task = asyncio.create_task(sub_s1.drain())
        try:
            await asyncio.wait_for(asyncio.shield(sub_drain_task), DRAIN_TIMEOUT)
            sub_receipt = sub_drain_task.result()
            trace.append(("SUB_DRAIN_RETURNED", "completed"))
        except asyncio.TimeoutError:
            trace.append(("SUB_DRAIN_TIMEOUT", "EXTERNAL_WAIT_FOR"))
            sub_drain_task.cancel()
            try:
                await sub_drain_task
            except BaseException:
                pass
            nc._drain_tracer.mark_timeout(sub_s1.code)
            sub_receipt = nc._drain_tracer.build_receipt("subscription", True, DRAIN_TIMEOUT, codes=["S1"]).snapshot()

    await asyncio.wait_for(b_published.wait(), SCHEDULE_TIMEOUT)
    await wait_for_transport_pub(transport, "result.s2")
    trace.append(("SCHEDULE", "S2_DONE_PUB_AT_TRANSPORT"))

    connection_still_open = nc.is_connected and not nc.is_closed
    trace.append(("AFTER_SUB_TIMEOUT", "connected", connection_still_open, "s1_closed", sub_s1._closed))

    # The blocked callback finishes after the single-sub drain deadline; its
    # result publish must still be accepted and reach the transport because the
    # connection (and the subscription processor task) were never torn down.
    a_release.set()
    await wait_for_transport_pub(transport, "result.s1")
    await asyncio.sleep(0.05)
    trace.append(("SCHEDULE", "S1_LATE_PUB_AT_TRANSPORT"))

    await nc.close()
    try:
        await asyncio.wait_for(closed.wait(), SCHEDULE_TIMEOUT)
    except asyncio.TimeoutError:
        trace.append(("CLOSED_CB_TIMEOUT", "SUB"))

    return {
        "path": "subscription",
        "trace": trace,
        "transport_pubs": transport.pub_frames(),
        "control_frames": transport.control_frames(),
        "errors": errors,
        "sub_receipt": sub_receipt,
        "final_receipt": nc.drain_receipt,
        "nc": nc,
        "transport": transport,
        "sub_s1": sub_s1,
        "sub_s2": sub_s2,
        "connection_still_open_after_timeout": connection_still_open,
        "closed_event": closed,
    }


async def run_successful_connection_drain_path() -> Dict[str, Any]:
    """Both callbacks finish before the deadline: a complete, non-timeout drain."""
    trace: List[Tuple[str, Any]] = []
    nc, transport, errors, closed = await build_client("OK", trace, drain_timeout=2.0)

    async def callback_s1(msg) -> None:
        trace.append(("CB_START", "S1", msg.subject))
        await asyncio.sleep(0)
        trace.append(("CB_DONE", "S1"))
        await nc.publish("result.s1", b"result-s1")

    async def callback_s2(msg) -> None:
        trace.append(("CB_START", "S2", msg.subject))
        await asyncio.sleep(0)
        trace.append(("CB_DONE", "S2"))
        await nc.publish("result.s2", b"result-s2")

    sub_s1 = await nc.subscribe("job.s1", cb=callback_s1)
    sub_s2 = await nc.subscribe("job.s2", cb=callback_s2)
    transport.feed_msg("job.s1", sub_s1._id, b"job-s1")
    transport.feed_msg("job.s2", sub_s2._id, b"job-s2")

    receipt = await nc.drain()
    try:
        await asyncio.wait_for(closed.wait(), SCHEDULE_TIMEOUT)
    except asyncio.TimeoutError:
        trace.append(("CLOSED_CB_TIMEOUT", "OK"))

    return {
        "path": "success",
        "trace": trace,
        "transport_pubs": transport.pub_frames(),
        "errors": errors,
        "receipt": receipt,
        "nc": nc,
        "transport": transport,
        "closed_event": closed,
    }


class DrainCallbackReceiptTests(unittest.TestCase):
    def test_connection_drain_timeout_receipt_and_transport_facts(self) -> None:
        result = asyncio.run(run_connection_drain_path())
        self._assert_connection_path(result)

    def test_single_subscription_drain_keeps_connection_and_late_publish(self) -> None:
        result = asyncio.run(run_single_subscription_drain_path())
        self._assert_subscription_path(result)

    def test_single_subscription_drain_via_external_wait_for(self) -> None:
        result = asyncio.run(run_single_subscription_drain_path(drive="external"))
        self._assert_subscription_path(result)

    def test_successful_connection_drain_has_no_redelivery(self) -> None:
        result = asyncio.run(run_successful_connection_drain_path())
        self._assert_success_path(result)

    def _assert_connection_path(self, result: Dict[str, Any]) -> None:
        trace = result["trace"]

        # Both callbacks started (the acceptance channel "already started callbacks").
        cb_starts = [(kind, code) for kind, code, *_ in trace if kind == "CB_START"]
        self.assertIn(("CB_START", "S1"), cb_starts)
        self.assertIn(("CB_START", "S2"), cb_starts)

        # Fixed schedule order: S1 starts and blocks first; S2 then completes.
        s1_start_index = next(i for i, ev in enumerate(trace) if ev[0] == "CB_START" and ev[1] == "S1")
        s2_start_index = next(i for i, ev in enumerate(trace) if ev[0] == "CB_START" and ev[1] == "S2")
        s1_done_index = next((i for i, ev in enumerate(trace) if ev[0] == "CB_DONE" and ev[1] == "S1"), None)
        s2_done_index = next(i for i, ev in enumerate(trace) if ev[0] == "CB_DONE" and ev[1] == "S2")
        self.assertLess(s1_start_index, s2_start_index)
        self.assertLess(s2_start_index, s2_done_index)
        self.assertIsNone(s1_done_index, "blocked S1 must not complete before the timeout/close")
        self.assertIn(("SCHEDULE", "S2_DONE_PUB_AT_TRANSPORT"), trace)

        # Exactly one drain timeout was reported, carrying a code receipt.
        self.assertEqual(len(result["timeout_errors"]), 1)
        receipt = result["timeout_receipt"]
        self.assertIsNotNone(receipt)
        self.assertTrue(receipt.timed_out)
        self.assertEqual(receipt.mode, "connection")
        self.assertEqual(receipt.redelivery_codes(), ["S1"])

        reports = {report.code: report for report in receipt.subscriptions}
        self.assertEqual(reports["S1"].callbacks_started, 1)
        self.assertEqual(reports["S1"].callbacks_completed, 0)
        self.assertEqual(reports["S1"].callbacks_in_flight, 1)
        self.assertTrue(reports["S1"].drain_timed_out)
        self.assertEqual(reports["S2"].callbacks_completed, 1)
        self.assertTrue(reports["S2"].removed)
        s2_pubs = reports["S2"].publishes
        self.assertEqual(len(s2_pubs), 1)
        self.assertTrue(s2_pubs[0].flushed)
        self.assertEqual(s2_pubs[0].phase, DrainPhase.PUBLISH_FLUSHED)

        # Ground truth at the transport: only S2's result PUB was ever written.
        pubs = result["transport_pubs"]
        self.assertIn(("result.s2", b"result-s2"), pubs)
        self.assertNotIn(("result.s1", b"result-s1"), pubs)
        self.assertNotIn(("result.s1", b"result-s1-late"), pubs)

        # Late deliveries after UNSUB never start another callback for S1.
        final = result["final_receipt"]
        final_reports = {report.code: report for report in final.subscriptions}
        self.assertEqual(final_reports["S1"].callbacks_started, 1)
        self.assertGreaterEqual(final_reports["S1"].deliveries, 2)

        # Connection is closed after the timed-out connection drain.
        self.assertTrue(result["nc"].is_closed)
        self.assertTrue(result["transport"].closed)
        self.assertTrue(result["closed_event"].is_set())

        print("\n--- connection drain code receipt (timeout snapshot) ---")
        print(receipt.render())
        print("--- connection drain code trace ---")
        print("\n".join(receipt.code_trace()))
        print("--- raw transport PUB frames ---", pubs)

    def _assert_subscription_path(self, result: Dict[str, Any]) -> None:
        receipt = result["sub_receipt"]
        self.assertIsNotNone(receipt)
        self.assertTrue(receipt.timed_out)
        self.assertEqual(receipt.mode, "subscription")
        self.assertEqual(receipt.redelivery_codes(), ["S1"])

        reports = {report.code: report for report in receipt.subscriptions}
        self.assertEqual(reports["S1"].callbacks_started, 1)
        self.assertEqual(reports["S1"].callbacks_completed, 0)

        # The connection remains usable immediately after a single-subscription
        # timeout (the scenario closes it only after the late publish check).
        self.assertTrue(result["connection_still_open_after_timeout"])
        after_timeout = [event for event in result["trace"] if event[0] == "AFTER_SUB_TIMEOUT"][0]
        self.assertTrue(after_timeout[2])  # connected flag captured at timeout

        # S2's normal result and S1's late result both reach the transport.
        pubs = result["transport_pubs"]
        self.assertIn(("result.s2", b"result-s2"), pubs)
        self.assertIn(("result.s1", b"result-s1-late"), pubs)
        self.assertEqual(result["errors"], [])

        # The S1 publish is attributed and confirmed in the client ledger.
        tracer = result["nc"]._drain_tracer
        s1_pub_events = [
            event for event in tracer.events if event.phase == DrainPhase.PUBLISH_FLUSHED and event.sub == "S1"
        ]
        self.assertEqual(len(s1_pub_events), 1)

        self.assertTrue(result["closed_event"].is_set())
        print("\n--- single-subscription drain code receipt (timeout) ---")
        print(receipt.render())
        print("--- single-subscription code trace ---")
        print("\n".join(result["nc"].drain_trace))
        print("--- raw transport PUB frames ---", pubs)

    def _assert_success_path(self, result: Dict[str, Any]) -> None:
        receipt = result["receipt"]
        self.assertIsNotNone(receipt)
        self.assertFalse(receipt.timed_out)
        self.assertEqual(receipt.redelivery_codes(), [])
        reports = {report.code: report for report in receipt.subscriptions}
        self.assertEqual(reports["S1"].callbacks_completed, 1)
        self.assertEqual(reports["S2"].callbacks_completed, 1)
        self.assertTrue(all(publish.flushed for report in receipt.subscriptions for publish in report.publishes))
        self.assertIn(("result.s1", b"result-s1"), result["transport_pubs"])
        self.assertIn(("result.s2", b"result-s2"), result["transport_pubs"])
        self.assertEqual(result["errors"], [])
        self.assertTrue(result["nc"].is_closed)
        print("\n--- successful connection drain receipt ---")
        print(receipt.render())


if __name__ == "__main__":
    unittest.main(verbosity=2)
