"""
Server-free deterministic acceptance for connection-bound request outcomes.

Shared schedule:

  1. a first request frame is written to the transport and its flusher is held
     in ``drain`` (backpressure);
  2. a second request is issued while the flusher is held, so its PUB stays in
     the client's pending buffer and never reaches the transport;
  3. the connection is lost and a new one is established;
  4. a reply from the old connection generation, the new connection's normal
     reply and a cancellation are delivered.

Each step asserts what the calls actually returned, how many reply
subscriptions exist, and that internal pending entries are released. The
recovery path never republishes a business request on its own.
"""

from __future__ import annotations

import asyncio
import re
from typing import Dict, List, Optional, Tuple
from urllib.parse import ParseResult

import pytest

from nats import errors as nats_errors
from nats.aio.client import Client
from nats.aio.request import RequestResult, RequestState
from nats.aio.transport import Transport

PUB_RE = re.compile(rb"PUB\s+(\S+)\s+(\S+)\s+(\d+)\r\n")


class ScriptedTransport(Transport):
    """
    In-memory NATS transport with a hold-able drain.

    ``write`` appends to ``buffered``; ``drain`` moves the batch to ``sent``
    (the wire) and then, if that batch contains a PUB for a subject in
    ``hold_subjects``, waits on ``gate``. Releasing is explicit, so a request
    issued during the hold stays buffered in the client.
    """

    def __init__(self, label: str) -> None:
        self.label = label
        self.buffered: List[bytes] = []
        self.sent: List[bytes] = []
        self.line_q: asyncio.Queue[bytes] = asyncio.Queue()
        self.byte_q: asyncio.Queue[bytes] = asyncio.Queue()
        self.closed = False
        self.hold_subjects: set[str] = set()
        self.held_subject: Optional[str] = None
        self.gate: Optional[asyncio.Event] = None
        self.held = asyncio.Event()

    async def connect(self, uri: ParseResult, buffer_size: int, connect_timeout: int) -> None:
        info = (
            b'INFO {"server_id":"fake","version":"2.17.0","go":"python",'
            b'"host":"127.0.0.1","port":4222,"auth_required":false,'
            b'"tls_required":false,"max_payload":1048576,"proto":1}\r\n'
        )
        self.line_q.put_nowait(info)
        self.line_q.put_nowait(b"PONG\r\n")

    async def connect_tls(self, uri, ssl_context, buffer_size, connect_timeout) -> None:
        raise RuntimeError("tls is not used by the scripted harness")

    def write(self, payload: bytes) -> None:
        data = bytes(payload)
        self.buffered.append(data)
        if data == b"PING\r\n" and not self.hold_subjects:
            self.byte_q.put_nowait(b"PONG\r\n")

    def writelines(self, payload: List[bytes]) -> None:
        for chunk in payload:
            self.write(chunk)

    async def read(self, buffer_size: int) -> bytes:
        return await self.byte_q.get()

    async def readline(self) -> bytes:
        return await self.line_q.get()

    async def drain(self) -> None:
        released = self.buffered
        self.buffered = []
        hit: Optional[str] = None
        for blob in released:
            self.sent.append(blob)
            m = PUB_RE.match(blob)
            if m and m.group(1).decode() in self.hold_subjects:
                hit = m.group(1).decode()
        if hit is not None:
            self.held_subject = hit
            self.gate = asyncio.Event()
            self.held.set()
            await self.gate.wait()

    def release(self) -> None:
        if self.gate is not None and not self.gate.is_set():
            self.gate.set()

    async def wait_closed(self) -> None:
        return None

    def close(self) -> None:
        self.closed = True

    def at_eof(self) -> bool:
        return self.closed

    def __bool__(self) -> bool:
        return not self.closed

    def feed(self, frame: bytes) -> None:
        self.byte_q.put_nowait(frame)

    def feed_msg(self, subject: str, sid: int, payload: bytes = b"") -> None:
        self.feed(f"MSG {subject} {sid} {len(payload)}\r\n".encode() + payload + b"\r\n")

    def pub_frames(self) -> List[Tuple[str, str, bytes]]:
        frames: List[Tuple[str, str, bytes]] = []
        for blob in self.sent:
            m = PUB_RE.match(blob)
            if not m:
                continue
            subject, reply, length = m.group(1), m.group(2), int(m.group(3))
            payload = blob[m.end() : m.end() + length]
            frames.append((subject.decode(), reply.decode(), payload))
        return frames

    def pub_subjects(self) -> List[str]:
        return [subject for subject, _reply, _payload in self.pub_frames()]

    def sub_subjects(self) -> List[str]:
        subjects: List[str] = []
        for blob in self.sent:
            m = re.match(rb"SUB\s+(\S+)", blob)
            if m:
                subjects.append(m.group(1).decode())
        return subjects


class Harness:
    def __init__(self) -> None:
        self.connections: List[ScriptedTransport] = []
        self.nc = Client()

    async def new_transport(self, server) -> None:
        transport = ScriptedTransport(f"C{len(self.connections) + 1}")
        self.connections.append(transport)
        self.nc._transport = transport
        self.nc._transport_encrypted = False
        await transport.connect(server.uri, 65536, 5)

    @property
    def current(self) -> ScriptedTransport:
        return self.connections[-1]


async def build_client() -> Tuple[Client, Harness]:
    harness = Harness()
    nc = harness.nc
    nc._connect_to_server = harness.new_transport  # type: ignore[method-assign]
    await nc.connect(
        servers="nats://scripted.local:4222",
        allow_reconnect=True,
        reconnect_time_wait=0.01,
        max_reconnect_attempts=3,
        dont_randomize=True,
        ping_interval=3600.0,
        pending_size=0,
    )
    return nc, harness


def reply_subjects(nc: Client) -> List[str]:
    prefix = nc._resp_sub_prefix
    if prefix is None:
        return []
    text = prefix.decode()
    return [sub.subject for sub in nc._subs.values() if sub.subject.startswith(text)]


def pending_snapshot(nc: Client) -> Dict[str, int]:
    return {
        "new": len(nc._request_entries),
        "old": len(nc._old_style_requests),
        "buffered": len(nc._pending_requests),
    }


async def wait_until(predicate, timeout: float = 5.0) -> None:
    deadline = asyncio.get_running_loop().time() + timeout
    while asyncio.get_running_loop().time() < deadline:
        if predicate():
            return
        await asyncio.sleep(0.005)
    raise AssertionError("condition not reached before timeout")


async def reconnect(nc: Client, old: ScriptedTransport) -> None:
    """Drop the current transport while its flusher is still held."""
    old.closed = True
    await nc._process_op_err(ConnectionResetError("scripted connection loss"))
    await wait_until(lambda: nc._transport is not old and nc.is_connected)


async def issue_pair(nc: Client, first: ScriptedTransport):
    """Start A (written, flusher held) and B (buffered) and return both tasks."""
    first.hold_subjects = {"svc.a"}
    a_task = asyncio.ensure_future(nc.request_result("svc.a", b"a", timeout=5.0))
    await asyncio.wait_for(first.held.wait(), 5.0)
    assert "svc.a" in first.pub_subjects()

    b_task = asyncio.ensure_future(nc.request_result("svc.b", b"b", timeout=5.0))
    await wait_until(lambda: len(nc._request_entries) == 2)
    entries = {entry.subject: entry for entry in nc._request_entries.values()}
    assert entries["svc.a"].written is True
    assert entries["svc.b"].written is False
    assert "svc.b" not in first.pub_subjects()
    return a_task, b_task


@pytest.mark.asyncio
async def test_old_generation_reply_does_not_complete_new_request():
    nc, harness = await build_client()
    first = harness.current
    try:
        if nc._resp_sub_prefix is None:
            await nc._init_request_sub()
        old_prefix = nc._resp_sub_prefix.decode()
        old_generation = nc._reply_generation
        reply_sid = nc._resp_sub_sid
        assert reply_sid is not None
        assert len(reply_subjects(nc)) == 1

        a_task, b_task = await issue_pair(nc, first)
        assert pending_snapshot(nc) == {"new": 2, "old": 0, "buffered": 1}

        # --- connection loss and reconnect ----------------------------------
        await reconnect(nc, first)
        first.release()
        result_a = await asyncio.wait_for(a_task, 5.0)
        result_b = await asyncio.wait_for(b_task, 5.0)
        assert result_a.state is RequestState.UNCONFIRMED
        assert result_a.sent and result_a.delivery_unknown
        assert result_b.state is RequestState.NOT_SENT
        assert result_b.never_sent and result_b.safe_to_retry
        assert pending_snapshot(nc) == {"new": 0, "old": 0, "buffered": 0}
        assert len(reply_subjects(nc)) == 1

        # The recovery path did not republish either business request.
        second = harness.current
        assert second.pub_subjects() == []
        assert nc._reply_generation > old_generation

        # --- a late reply using the old generation is ignored ---------------
        new_prefix = nc._resp_sub_prefix.decode()
        c_task = asyncio.ensure_future(nc.request_result("svc.c", b"c", timeout=5.0))
        await wait_until(lambda: "svc.c" in second.pub_subjects())
        await wait_until(lambda: len(nc._request_entries) == 1)
        entry_c = next(iter(nc._request_entries.values()))
        token_c = entry_c.inbox[len(new_prefix) :]

        second.feed_msg(old_prefix + token_c, reply_sid, b"stale")
        await asyncio.sleep(0.05)
        assert len(nc._request_entries) == 1
        assert not c_task.done()

        # --- the new connection's normal reply completes it -----------------
        second.feed_msg(entry_c.inbox, reply_sid, b"C-ok")
        result_c = await asyncio.wait_for(c_task, 5.0)
        assert result_c.state is RequestState.COMPLETED
        assert result_c.message is not None and result_c.message.data == b"C-ok"
        assert pending_snapshot(nc) == {"new": 0, "old": 0, "buffered": 0}

        # --- a cancelled call releases its entry too -------------------------
        d_task = asyncio.ensure_future(nc.request_result("svc.d", b"d", timeout=5.0))
        await wait_until(lambda: "svc.d" in second.pub_subjects())
        await wait_until(lambda: len(nc._request_entries) == 1)
        d_task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await d_task
        await asyncio.sleep(0.05)
        assert pending_snapshot(nc) == {"new": 0, "old": 0, "buffered": 0}
        assert len(reply_subjects(nc)) == 1
    finally:
        first.release()
        await nc.close()


@pytest.mark.asyncio
async def test_classic_request_keeps_timeout_contract_on_connection_loss():
    nc, harness = await build_client()
    first = harness.current
    try:
        # A is written and held; B stays buffered behind it.
        first.hold_subjects = {"svc.a"}
        a_task = asyncio.ensure_future(nc.request("svc.a", b"a", timeout=5.0))
        await asyncio.wait_for(first.held.wait(), 5.0)
        b_task = asyncio.ensure_future(nc.request("svc.b", b"b", timeout=5.0))
        await wait_until(lambda: len(nc._request_entries) == 2)

        await reconnect(nc, first)
        first.release()
        # Classic callers keep their TimeoutError contract; request_result()
        # is what exposes NOT_SENT vs UNCONFIRMED.
        with pytest.raises(nats_errors.TimeoutError):
            await asyncio.wait_for(a_task, 5.0)
        with pytest.raises(nats_errors.TimeoutError):
            await asyncio.wait_for(b_task, 5.0)
        assert pending_snapshot(nc) == {"new": 0, "old": 0, "buffered": 0}
    finally:
        first.release()
        await nc.close()


@pytest.mark.asyncio
async def test_normal_request_still_completes():
    nc, harness = await build_client()
    transport = harness.current
    try:
        if nc._resp_sub_prefix is None:
            await nc._init_request_sub()
        reply_sid = nc._resp_sub_sid
        task = asyncio.ensure_future(nc.request("svc.ok", b"", timeout=5.0))
        await wait_until(lambda: "svc.ok" in transport.pub_subjects())
        await wait_until(lambda: len(nc._request_entries) == 1)
        entry = next(iter(nc._request_entries.values()))
        transport.feed_msg(entry.inbox, reply_sid, b"ok")
        msg = await asyncio.wait_for(task, 5.0)
        assert msg.data == b"ok"
    finally:
        await nc.close()


@pytest.mark.asyncio
async def test_cancel_releases_pending_entry_and_propagates():
    nc, harness = await build_client()
    transport = harness.current
    try:
        if nc._resp_sub_prefix is None:
            await nc._init_request_sub()
        task = asyncio.ensure_future(nc.request_result("svc.cancel", b"", timeout=5.0))
        await wait_until(lambda: "svc.cancel" in transport.pub_subjects())
        await wait_until(lambda: len(nc._request_entries) == 1)
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task
        await asyncio.sleep(0.02)
        # Both internal maps release the entry and the reply subscription is
        # untouched.
        assert pending_snapshot(nc) == {"new": 0, "old": 0, "buffered": 0}
        assert len(reply_subjects(nc)) == 1
    finally:
        await nc.close()


@pytest.mark.asyncio
async def test_old_style_request_reports_not_sent_and_removes_subscription():
    nc, harness = await build_client()
    first = harness.current
    try:
        # Hold the flusher on a normal new-style request, then issue the
        # old-style request so its frame stays buffered.
        first.hold_subjects = {"svc.block"}
        blocker = asyncio.ensure_future(nc.request_result("svc.block", b"", timeout=5.0))
        await asyncio.wait_for(first.held.wait(), 5.0)

        task = asyncio.ensure_future(
            nc.request("svc.old", b"", timeout=5.0, old_style=True, return_result=True)
        )
        await wait_until(lambda: len(nc._old_style_requests) == 1)
        assert "svc.old" not in first.pub_subjects()

        await reconnect(nc, first)
        first.release()
        result = await asyncio.wait_for(task, 5.0)
        assert result.state is RequestState.NOT_SENT
        assert pending_snapshot(nc) == {"new": 0, "old": 0, "buffered": 0}
        # The one-shot subscription was removed rather than replayed: it is
        # not among the replayed subscriptions on the new connection.
        replayed = [sub.subject for sub in nc._subs.values()]
        assert result.reply not in replayed
        # The held request was written, so it settles as UNCONFIRMED.
        blocker_result = await asyncio.wait_for(blocker, 5.0)
        assert blocker_result.state is RequestState.UNCONFIRMED
    finally:
        first.release()
        await nc.close()
