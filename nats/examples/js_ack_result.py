#!/usr/bin/env python3
# Copyright 2026 The NATS Authors
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
# http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.
"""
Acceptance scenario for delivery-bound JetStream ACK results.

This script needs no ``nats-server`` binary and no third-party packages beyond
the ``nats`` client itself: it starts an in-process fake NATS server that speaks
just enough of the NATS wire protocol, connects the *real* ``nats-py`` client
to it, and drives the real JetStream push-callback consumer and pull consumer
with the real ``nats.aio.msg.Msg`` objects.

The interleaved script exercises:

1. A push delivery of message ``A`` (attempt 1, ``delivered=1``); the business
   waits for the server ACK receipt through the new optional
   ``Msg.ack_result(wait=True)`` API.  The fake server delays that receipt.
2. A pull delivery of message ``B``; the business uses the unchanged ordinary
   ``Msg.ack()`` one-way interface (the comparison call).
3. A pull delivery of message ``C``; the wait-for-receipt call times out and
   reports ``AckState.UNKNOWN``.
4. A redelivery of ``A`` as attempt 2 on the push channel *before* the held
   old receipt is released.  The old attempt's result then settles as
   ``AckState.EXPIRED`` (with ``server_confirmed=True``), bound to the old
   ``$JS.ACK`` destination; the new attempt is not touched by that result.
5. The new ``A`` attempt is explicitly acknowledged with a waited result and
   gets ``CONFIRMED``.
6. A redelivery of ``C`` as attempt 2 on the pull channel; the script asserts
   the unknown outcome of attempt 1 did NOT mark attempt 2 as acknowledged.
   The business then acknowledges the new attempt explicitly.
7. A fresh push message ``D`` uses the new one-way ``ack_result()`` and gets
   ``AckState.SENT``.

Acceptance is checked against (a) the exact ACK destination subjects the fake
server observed on the wire (each must equal that delivery's own
``msg.reply``, including the delivered token), (b) the presence/absence of a
confirmation inbox on each ACK, and (c) the final disposition of every
delivery instance.

Run with the repository virtualenv::

    .venv/bin/python nats/examples/js_ack_result.py

or any Python 3.10+ interpreter with the ``nats`` package on ``sys.path``.
Exit code 0 means every acceptance check passed.
"""

from __future__ import annotations

import asyncio
import contextlib
import json
import os
import sys
import time
from dataclasses import dataclass
from typing import Any, Dict, List, Optional, Set, Tuple

# Allow running straight from a checkout without an installed package.
_SRC = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "src"))
if os.path.isdir(_SRC) and _SRC not in sys.path:
    sys.path.insert(0, _SRC)

import nats  # noqa: E402
from nats.aio.msg import Msg  # noqa: E402
from nats.js import AckState  # noqa: E402
from nats.js.api import ConsumerConfig  # noqa: E402

CRLF = b"\r\n"
JS_ACK_PREFIX = "$JS.ACK."
JS_API_PREFIX = "$JS.API."
PUSH_CONSUMER = "push-demo"
PULL_CONSUMER = "pull-demo"
STREAM = "ORDERS"


# ---------------------------------------------------------------------------
# Fake NATS server (raw wire protocol, asyncio)
# ---------------------------------------------------------------------------


@dataclass
class AckRecord:
    """One ACK frame observed by the fake server."""

    seq: int
    subject: str
    reply_to: str
    payload: bytes
    at: float


@dataclass
class DeliveryRecord:
    """One JetStream message the fake server pushed to a consumer."""

    mode: str  # "push" | "pull"
    channel_subject: str
    ack_subject: str
    payload: bytes
    delivered: int
    stream_seq: int
    at: float


class _PipeWriter:
    """Minimal StreamWriter stand-in that forwards bytes to a peer reader."""

    def __init__(self, peer_reader: "asyncio.StreamReader") -> None:
        self._peer = peer_reader
        self.closed = False

    def write(self, data: bytes) -> None:
        if not self.closed:
            self._peer.feed_data(data)

    def writelines(self, lines) -> None:
        for line in lines:
            self.write(line)

    async def drain(self) -> None:
        await asyncio.sleep(0)

    def close(self) -> None:
        if not self.closed:
            self.closed = True
            self._peer.feed_eof()

    async def wait_closed(self) -> None:
        await asyncio.sleep(0)


class FakeNatsServer:
    """A minimal scriptable NATS + JetStream endpoint for this scenario.

    Two frontends are supported:

    * ``tcp`` -- a real loopback TCP server (the literal "fake server").
    * ``pipe`` -- an in-memory NATS wire pair.  The real ``TcpTransport`` is
      patched at ``asyncio.open_connection`` so the full client stack
      (parser, subscriptions, request multiplexer, JetStream consumers) runs
      unchanged without binding an OS socket.  This is used automatically
      where loopback binding is sandbox-disabled.
    """

    def __init__(self) -> None:
        self.port: int = 0
        self.transport_mode: str = "tcp"
        self._server: Optional[asyncio.AbstractServer] = None
        self._writer: Optional[Any] = None
        self._handler_task: Optional[asyncio.Task] = None
        self._client_reader: Optional[asyncio.StreamReader] = None
        self._client_writer: Optional[_PipeWriter] = None
        self._real_open_connection: Optional[Any] = None
        self._write_lock = asyncio.Lock()

        # sid -> subscription subject (as registered by the real client)
        self.subs: Dict[int, str] = {}

        self.ack_records: List[AckRecord] = []
        self.api_records: List[Dict[str, Any]] = []
        self.deliveries: List[DeliveryRecord] = []
        self.timeline: List[Tuple[float, str]] = []

        self._ack_seq = 0
        self._ack_cond: Optional[asyncio.Condition] = None

        # ACK destinations whose receipt must be withheld / delayed.
        self._held: Set[str] = set()
        self._held_records: Dict[str, AckRecord] = {}
        self._silent: Set[str] = set()

        # Scripted pull deliveries waiting for NEXT requests.
        self._pull_queue: Optional[asyncio.Queue[Dict[str, Any]]] = None

        # Deliver subject the real client generated for the ephemeral push consumer.
        self.push_deliver_subject: Optional[str] = None

    # -- lifecycle ---------------------------------------------------------

    async def start(self, mode: str = "auto") -> "FakeNatsServer":
        self._ack_cond = asyncio.Condition()
        self._pull_queue = asyncio.Queue()
        if mode == "pipe":
            await self._start_pipe()
            return self
        try:
            await self._start_tcp()
            self.transport_mode = "tcp"
            self.mark(f"fake TCP server listening on 127.0.0.1:{self.port}")
            return self
        except OSError as exc:
            if mode == "tcp":
                raise
            # Sandboxes often deny loopback bind (EPERM/EACCES); fall back to
            # the in-memory wire pipe so the same real client code is exercised.
            self.mark(f"TCP bind unavailable ({exc}); using in-memory pipe transport")
            await self._start_pipe()
            return self

    async def _start_tcp(self) -> None:
        self._server = await asyncio.start_server(self._handle_client, "127.0.0.1", 0)
        sock = self._server.sockets[0]
        self.port = sock.getsockname()[1]

    async def _start_pipe(self) -> None:
        self.transport_mode = "pipe"
        server_reader = asyncio.StreamReader(limit=1 << 20)
        client_reader = asyncio.StreamReader(limit=1 << 20)
        server_writer = _PipeWriter(client_reader)
        client_writer = _PipeWriter(server_reader)
        self._client_reader = client_reader
        self._client_writer = client_writer
        self._handler_task = asyncio.create_task(self._handle_client(server_reader, server_writer))

        real_open_connection = asyncio.open_connection
        self._real_open_connection = real_open_connection

        async def _pipe_open_connection(host: Any = None, port: Any = None, **kwargs: Any):
            return client_reader, client_writer

        asyncio.open_connection = _pipe_open_connection  # type: ignore[assignment]
        self.mark("fake in-memory pipe NATS transport ready")

    def client_connect_url(self) -> str:
        if self.transport_mode == "tcp":
            return f"nats://127.0.0.1:{self.port}"
        # The patched open_connection ignores host/port; a syntactically valid URL is enough.
        return "nats://in-memory-pipe:4222"

    async def stop(self) -> None:
        if self._real_open_connection is not None:
            asyncio.open_connection = self._real_open_connection  # type: ignore[assignment]
            self._real_open_connection = None
        if self._server is not None:
            self._server.close()
            await self._server.wait_closed()
        if self._handler_task is not None:
            self._handler_task.cancel()
            with contextlib.suppress(asyncio.CancelledError, Exception):
                await self._handler_task
            self._handler_task = None
        if self._writer is not None:
            with contextlib.suppress(Exception):
                self._writer.close()
                if hasattr(self._writer, "wait_closed"):
                    await self._writer.wait_closed()
        self.mark("fake server stopped")

    def mark(self, event: str) -> None:
        self.timeline.append((time.monotonic(), event))

    async def wait_for_subscription(self, subject: str, timeout: float = 5.0) -> int:
        """Wait until the real client's SUB frame for ``subject`` is observed."""
        deadline = time.monotonic() + timeout
        while True:
            sid = self._sid_for_subject(subject)
            if sid is not None:
                return sid
            if time.monotonic() >= deadline:
                raise asyncio.TimeoutError(f"no SUB observed for {subject!r}; subs={self.subs}")
            await asyncio.sleep(0.01)

    # -- scripting hooks used by the scenario ------------------------------

    def hold_ack_receipt(self, ack_subject: str) -> None:
        """Withhold the server ACK receipt for requests targeting ``ack_subject``."""
        self._held.add(ack_subject)

    def silence_ack_receipt(self, ack_subject: str) -> None:
        """Never answer ACK requests targeting ``ack_subject`` (unknown outcome)."""
        self._silent.add(ack_subject)

    async def wait_for_ack(self, ack_subject: str, timeout: float = 5.0) -> AckRecord:
        """Wait until an ACK frame to ``ack_subject`` has been observed."""
        assert self._ack_cond is not None
        deadline = time.monotonic() + timeout
        async with self._ack_cond:
            while True:
                for record in self.ack_records:
                    if record.subject == ack_subject:
                        return record
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    raise asyncio.TimeoutError(f"no ACK observed for {ack_subject}")
                try:
                    await asyncio.wait_for(self._ack_cond.wait(), timeout=remaining)
                except asyncio.TimeoutError:
                    raise asyncio.TimeoutError(f"no ACK observed for {ack_subject}")

    async def release_held_receipt(self, ack_subject: str) -> AckRecord:
        """Send the delayed ACK confirmation for a previously held ACK."""
        record = self._held_records.get(ack_subject)
        if record is None:
            record = await self.wait_for_ack(ack_subject)
        if not record.reply_to:
            raise RuntimeError(f"held ACK for {ack_subject} has no confirmation inbox")
        await self._send_msg(record.reply_to, b"", reply=None)
        self._held_records.pop(ack_subject, None)
        self.mark(f"DELAYED ACK RECEIPT released for {ack_subject}")
        return record

    async def push_delivery(
        self,
        ack_subject: str,
        payload: bytes,
        *,
        delivered: int,
        stream_seq: int,
    ) -> DeliveryRecord:
        """Inject a JetStream message onto the real push deliver subject."""
        if not self.push_deliver_subject:
            raise RuntimeError("push consumer deliver subject not learned yet")
        record = DeliveryRecord(
            mode="push",
            channel_subject=self.push_deliver_subject,
            ack_subject=ack_subject,
            payload=payload,
            delivered=delivered,
            stream_seq=stream_seq,
            at=time.monotonic(),
        )
        self.deliveries.append(record)
        await self._send_msg(self.push_deliver_subject, payload, reply=ack_subject)
        self.mark(f"PUSH delivery sseq={stream_seq} delivered={delivered} ack={ack_subject}")
        return record

    async def queue_pull_delivery(
        self,
        ack_subject: str,
        payload: bytes,
        *,
        delivered: int,
        stream_seq: int,
    ) -> None:
        """Queue a message to be delivered in answer to the next pull NEXT request."""
        assert self._pull_queue is not None
        await self._pull_queue.put(
            {
                "ack_subject": ack_subject,
                "payload": payload,
                "delivered": delivered,
                "stream_seq": stream_seq,
            }
        )

    # -- wire helpers ------------------------------------------------------

    async def _write(self, data: bytes) -> None:
        if self._writer is None:
            raise RuntimeError("no client connection")
        async with self._write_lock:
            self._writer.write(data)
            await self._writer.drain()

    def _sid_for_subject(self, subject: str) -> Optional[int]:
        """Find the sid whose subscription matches a concrete subject."""
        for sid, pattern in self.subs.items():
            if pattern == subject:
                return sid
        for sid, pattern in self.subs.items():
            if _subject_matches(pattern, subject):
                return sid
        return None

    async def _send_msg(
        self,
        subject: str,
        payload: bytes,
        *,
        reply: Optional[str],
    ) -> None:
        sid = self._sid_for_subject(subject)
        if sid is None:
            raise RuntimeError(f"fake server has no subscription for {subject!r}; subs={self.subs}")
        if reply:
            header = f"MSG {subject} {sid} {reply} {len(payload)}".encode() + CRLF
        else:
            header = f"MSG {subject} {sid} {len(payload)}".encode() + CRLF
        await self._write(header + payload + CRLF)

    # -- connection loop ---------------------------------------------------

    async def _handle_client(
        self,
        reader: asyncio.StreamReader,
        writer: asyncio.StreamWriter,
    ) -> None:
        self._writer = writer
        info = json.dumps(
            {
                "server_id": "fake-jetstream-acceptance",
                "server_name": "fake-nats-acceptance",
                "version": "2.10.4",
                "go": "fake",
                "host": "127.0.0.1",
                "port": self.port,
                "auth_required": False,
                "tls_required": False,
                "max_payload": 1048576,
                "proto": 1,
                "client_id": 1,
                "jetstream": True,
            }
        ).encode()
        await self._write(b"INFO " + info + CRLF)
        self.mark("client connected; INFO sent")

        try:
            while True:
                line = await reader.readline()
                if not line:
                    break
                stripped = line.rstrip(b"\r\n")
                tokens = stripped.split()
                if not tokens:
                    continue
                op = tokens[0].upper()

                if op == b"PING":
                    await self._write(b"PONG" + CRLF)
                elif op == b"PONG":
                    pass
                elif op == b"CONNECT":
                    self.mark("client CONNECT")
                elif op == b"SUB":
                    # SUB <subject> [queue] <sid>; whitespace splitting drops
                    # the empty queue token, so the last token is always sid.
                    subject = tokens[1].decode()
                    sid = int(tokens[-1])
                    self.subs[sid] = subject
                    self.mark(f"SUB sid={sid} subject={subject}")
                elif op == b"UNSUB":
                    sid = int(tokens[1])
                    self.subs.pop(sid, None)
                elif op == b"PUB":
                    await self._handle_pub(reader, tokens)
                elif op == b"HPUB":
                    raise RuntimeError("headers (HPUB) are not used by this scenario")
                else:
                    self.mark(f"unhandled op {op!r}")
        except (asyncio.IncompleteReadError, ConnectionResetError, BrokenPipeError):
            pass
        finally:
            self.mark("client disconnected")
            try:
                writer.close()
            except Exception:
                pass

    async def _read_payload(self, reader: asyncio.StreamReader, size: int) -> bytes:
        payload = await reader.readexactly(size)
        await reader.readexactly(2)  # trailing CRLF
        return payload

    async def _handle_pub(
        self,
        reader: asyncio.StreamReader,
        tokens: List[bytes],
    ) -> None:
        # PUB <subject> <nbytes>                 -> len(tokens) == 3
        # PUB <subject> <reply-to> <nbytes>      -> len(tokens) == 4
        # The client always emits the reply field, but an empty reply renders
        # as a double space and disappears under whitespace splitting.
        size = int(tokens[-1])
        subject = tokens[1].decode()
        reply_to = tokens[2].decode() if len(tokens) == 4 else ""
        payload = await self._read_payload(reader, size)

        if subject.startswith(JS_ACK_PREFIX):
            await self._handle_ack_pub(subject, reply_to, payload)
        elif subject.startswith(JS_API_PREFIX):
            self.api_records.append({"subject": subject, "reply_to": reply_to, "payload": payload})
            await self._handle_api_pub(subject, reply_to, payload)
        else:
            self.mark(f"PUB {subject} ({len(payload)} bytes)")

    async def _handle_ack_pub(
        self,
        subject: str,
        reply_to: str,
        payload: bytes,
    ) -> None:
        self._ack_seq += 1
        record = AckRecord(
            seq=self._ack_seq,
            subject=subject,
            reply_to=reply_to,
            payload=payload,
            at=time.monotonic(),
        )
        self.ack_records.append(record)
        assert self._ack_cond is not None
        async with self._ack_cond:
            self._ack_cond.notify_all()

        kind = "one-way(no inbox)" if not reply_to else f"wait(inbox={reply_to[:28]}...)"
        self.mark(f"ACK #{record.seq} sent to {subject} [{kind}] payload={payload!r}")

        if not reply_to:
            # Ordinary fire-and-forget ack(): the server has nothing to reply to.
            return

        if subject in self._silent:
            self.mark(f"ACK receipt SILENCED for {subject} (result will be unknown)")
            return

        if subject in self._held:
            self._held_records[subject] = record
            self.mark(f"ACK receipt HELD (delayed) for {subject}")
            return

        # Default fake-server behaviour: a request-style ACK gets an empty
        # confirmation message back on the request inbox.
        await self._send_msg(reply_to, b"", reply=None)
        self.mark(f"ACK receipt sent immediately for {subject}")

    async def _handle_api_pub(
        self,
        subject: str,
        reply_to: str,
        payload: bytes,
    ) -> None:
        if subject.endswith(".CONSUMER.CREATE") or ".CONSUMER.CREATE." in subject:
            await self._answer_consumer_create(reply_to, payload)
        elif ".CONSUMER.INFO." in subject:
            await self._answer_consumer_info(subject, reply_to, payload)
        elif ".CONSUMER.MSG.NEXT." in subject:
            await self._answer_pull_next(reply_to)
        else:
            self.mark(f"unhandled JS API request {subject}")

    async def _answer_consumer_create(self, reply_to: str, payload: bytes) -> None:
        try:
            request = json.loads(payload.decode() or "{}")
        except json.JSONDecodeError:
            request = {}
        config = request.get("config") or {}
        name = config.get("name") or config.get("durable_name")
        if not name:
            name = PUSH_CONSUMER if config.get("deliver_subject") else f"ephemeral-{len(self.api_records)}"
        if config.get("deliver_subject"):
            self.push_deliver_subject = config["deliver_subject"]
        info = self._consumer_info_json(
            name=name,
            stream=request.get("stream_name", STREAM),
            config=config,
        )
        await self._send_msg(reply_to, json.dumps(info).encode(), reply=None)
        self.mark(f"JS API CREATE answered for consumer {name}")

    async def _answer_consumer_info(
        self,
        subject: str,
        reply_to: str,
        payload: bytes,
    ) -> None:
        consumer = subject.rsplit(".", 1)[-1]
        config: Dict[str, Any] = {"ack_policy": "explicit", "filter_subject": STREAM}
        if consumer == PUSH_CONSUMER:
            # A pre-existing durable push consumer has a server-assigned deliver subject.
            config["deliver_subject"] = f"js.push.{STREAM}.{PUSH_CONSUMER}"
            self.push_deliver_subject = config["deliver_subject"]
        info = self._consumer_info_json(name=consumer, stream=STREAM, config=config)
        await self._send_msg(reply_to, json.dumps(info).encode(), reply=None)
        self.mark(f"JS API INFO answered for consumer {consumer}")

    @staticmethod
    def _consumer_info_json(name: str, stream: str, config: Dict[str, Any]) -> Dict[str, Any]:
        return {
            "type": "io.nats.jetstream.api.v1.consumer_info_response",
            "stream_name": stream,
            "name": name,
            "created": "2026-12-01T00:00:00Z",
            "config": config,
            "delivered": {"consumer_seq": 0, "stream_seq": 0},
            "ack_floor": {"consumer_seq": 0, "stream_seq": 0},
            "num_pending": 6,
            "num_ack_pending": 0,
            "num_redelivered": 0,
            "num_waiting": 0,
            "push_bound": False,
        }

    async def _answer_pull_next(self, reply_to: str) -> None:
        assert self._pull_queue is not None
        try:
            item = await asyncio.wait_for(self._pull_queue.get(), timeout=5.0)
        except asyncio.TimeoutError:
            # No scripted message: answer with a JetStream 408 status so the
            # real fetch path keeps working instead of hanging.
            status = b"NATS/1.0 408 Request Timeout\r\n" b"Status: 408\r\n" b"\r\n"
            await self._send_msg(reply_to, status, reply=None)
            return

        record = DeliveryRecord(
            mode="pull",
            channel_subject=reply_to,
            ack_subject=item["ack_subject"],
            payload=item["payload"],
            delivered=item["delivered"],
            stream_seq=item["stream_seq"],
            at=time.monotonic(),
        )
        self.deliveries.append(record)
        await self._send_msg(reply_to, item["payload"], reply=item["ack_subject"])
        self.mark(
            f"PULL delivery sseq={item['stream_seq']} delivered={item['delivered']} " f"ack={item['ack_subject']}"
        )


def _subject_matches(pattern: str, subject: str) -> bool:
    """Match a NATS subscription pattern (``*`` one token, ``>`` remainder)."""
    pattern_tokens = pattern.split(".")
    subject_tokens = subject.split(".")
    index = 0
    for pattern_token in pattern_tokens:
        if pattern_token == ">":
            return True
        if index >= len(subject_tokens):
            return False
        if pattern_token != "*" and pattern_token != subject_tokens[index]:
            return False
        index += 1
    return index == len(subject_tokens)


def make_ack_reply(consumer: str, delivered: int, stream_seq: int, consumer_seq: int) -> str:
    """Build a realistic V1 (9-token) JetStream ACK reply subject."""
    timestamp_ns = time.time_ns()
    return f"{JS_ACK_PREFIX}{STREAM}.{consumer}.{delivered}.{stream_seq}.{consumer_seq}.{timestamp_ns}.0"


# ---------------------------------------------------------------------------
# Acceptance choreography
# ---------------------------------------------------------------------------


class Report:
    def __init__(self) -> None:
        self.checks: List[Dict[str, Any]] = []
        self.failures: List[str] = []

    def check(self, name: str, condition: bool, detail: str = "") -> bool:
        passed = bool(condition)
        self.checks.append({"name": name, "passed": passed, "detail": detail})
        if not passed:
            self.failures.append(f"{name} :: {detail}")
        print(f"  [{'PASS' if passed else 'FAIL'}] {name}" + (f" -- {detail}" if detail else ""))
        return passed


async def run_acceptance(transport: str = "auto") -> Dict[str, Any]:
    """Run the full interleaved scenario; returns a structured report."""
    report = Report()
    server = await FakeNatsServer().start(mode=transport)
    report.check(f"fake server transport: {server.transport_mode}", True, server.transport_mode)
    nc: Optional[nats.NATS] = None
    try:
        print(f"== 1. Connect the REAL nats-py client to the fake server ({server.transport_mode}) ==")
        nc = await nats.connect(
            server.client_connect_url(),
            connect_timeout=5,
            allow_reconnect=False,
            name="ack-result-acceptance",
        )
        js = nc.jetstream(timeout=5)
        tracker = js.ack_tracker
        report.check("real client connected over TCP", nc.is_connected)

        push_queue: "asyncio.Queue[Msg]" = asyncio.Queue()

        async def push_callback(msg: Msg) -> None:
            # The real consumer callback receives the real Msg object.
            push_queue.put_nowait(msg)

        print("== 2. Start real push-callback consumer (manual ack) ==")
        push_sub = await js.subscribe(
            STREAM,
            cb=push_callback,
            stream=STREAM,
            manual_ack=True,
            config=ConsumerConfig(ack_policy="explicit", ack_wait=30.0),
        )
        report.check("push subscription created", push_sub is not None)
        report.check(
            "fake learned the client-generated push deliver subject",
            bool(server.push_deliver_subject),
            server.push_deliver_subject or "",
        )
        push_sid = await server.wait_for_subscription(server.push_deliver_subject)
        report.check("fake observed the push deliver SUB frame", push_sid is not None, f"sid={push_sid}")

        print("== 3. Push A#1 (attempt 1); business waits for server ACK ==")
        a1_reply = make_ack_reply(PUSH_CONSUMER, delivered=1, stream_seq=1, consumer_seq=1)
        server.hold_ack_receipt(a1_reply)
        await server.push_delivery(
            a1_reply,
            json.dumps({"order": "A", "attempt": 1}).encode(),
            delivered=1,
            stream_seq=1,
        )
        a1 = await asyncio.wait_for(push_queue.get(), timeout=5)
        report.check("A#1 is the original consumer's real Msg object", isinstance(a1, Msg), type(a1).__name__)
        report.check(
            "A#1 metadata identifies attempt 1 of stream seq 1",
            a1.metadata.num_delivered == 1
            and a1.metadata.sequence.stream == 1
            and a1.metadata.consumer == PUSH_CONSUMER
            and a1.reply == a1_reply,
            f"delivered={a1.metadata.num_delivered} sseq={a1.metadata.sequence.stream}",
        )
        h_a1 = a1._ack_handle
        report.check(
            "A#1 bound to a delivery handle in the tracker", h_a1 is not None and h_a1.delivery.reply == a1_reply
        )

        # Business finishes local work only now.
        await asyncio.sleep(0.02)

        a1_task = asyncio.create_task(a1.ack_result(wait=True, timeout=5.0))
        a1_ack = await server.wait_for_ack(a1_reply, timeout=5)
        report.check(
            "A#1 waited ACK is actually sent to its own $JS.ACK destination",
            a1_ack.subject == a1_reply,
            f"wire destination={a1_ack.subject}",
        )
        report.check(
            "A#1 wait call asks for a server receipt (confirmation inbox present)",
            bool(a1_ack.reply_to),
            a1_ack.reply_to,
        )

        print("== 4. Interleave PULL B and compare with ordinary Msg.ack() ==")
        pull_sub = await js.pull_subscribe(STREAM, stream=STREAM)
        await server.wait_for_subscription(pull_sub._deliver)
        b_reply = make_ack_reply(PULL_CONSUMER, delivered=1, stream_seq=2, consumer_seq=1)
        await server.queue_pull_delivery(
            b_reply,
            json.dumps({"order": "B", "mode": "pull"}).encode(),
            delivered=1,
            stream_seq=2,
        )
        b = (await pull_sub.fetch(batch=1, timeout=5))[0]
        report.check("B is a real pulled Msg object", isinstance(b, Msg))
        report.check(
            "B metadata identifies pull stream seq 2 attempt 1",
            b.metadata.sequence.stream == 2 and b.metadata.num_delivered == 1 and b.reply == b_reply,
        )

        ordinary_return = await b.ack()
        b_ack = await server.wait_for_ack(b_reply, timeout=5)
        report.check("ordinary ack() still returns None (interface unchanged)", ordinary_return is None)
        report.check("ordinary ack() marks the message acked locally", b.is_acked is True)
        report.check(
            "ordinary one-way ACK goes to B's own destination",
            b_ack.subject == b_reply,
            f"wire destination={b_ack.subject}",
        )
        report.check(
            "ordinary ack() sends no confirmation inbox (fire-and-forget)",
            b_ack.reply_to == "" and b_ack.payload == b"",
            f"reply_to={b_ack.reply_to!r}",
        )

        print("== 5. Pull C#1; waited ACK gets no server answer -> UNKNOWN ==")
        c1_reply = make_ack_reply(PULL_CONSUMER, delivered=1, stream_seq=3, consumer_seq=2)
        server.silence_ack_receipt(c1_reply)
        await server.queue_pull_delivery(
            c1_reply,
            json.dumps({"order": "C", "attempt": 1}).encode(),
            delivered=1,
            stream_seq=3,
        )
        c1 = (await pull_sub.fetch(batch=1, timeout=5))[0]
        report.check("C#1 is a real pulled Msg object", isinstance(c1, Msg))
        report.check(
            "C#1 metadata is stream seq 3 attempt 1",
            c1.metadata.sequence.stream == 3 and c1.metadata.num_delivered == 1,
        )

        started = time.monotonic()
        c1_result = await c1.ack_result(wait=True, timeout=0.35)
        c1_elapsed = time.monotonic() - started
        c1_ack = await server.wait_for_ack(c1_reply, timeout=5)
        report.check(
            "C#1 result is UNKNOWN (server result missing)",
            c1_result.state is AckState.UNKNOWN,
            f"state={c1_result.state.value}; {c1_result.detail}",
        )
        report.check(
            "C#1 unknown is produced around the wait timeout",
            0.30 <= c1_elapsed < 1.5,
            f"elapsed={c1_elapsed:.2f}s",
        )
        report.check(
            "C#1 ACK frame was nonetheless sent to its own destination",
            c1_ack.subject == c1_reply and bool(c1_ack.reply_to),
        )

        print("== 6. Redeliver A as A#2 AFTER A#1 wait is still pending ==")
        a2_reply = make_ack_reply(PUSH_CONSUMER, delivered=2, stream_seq=1, consumer_seq=2)
        a2_sent_at = time.monotonic()
        await server.push_delivery(
            a2_reply,
            json.dumps({"order": "A", "attempt": 2}).encode(),
            delivered=2,
            stream_seq=1,
        )
        a2 = await asyncio.wait_for(push_queue.get(), timeout=5)
        a2_received_at = time.monotonic()
        report.check("A#2 is a distinct new real Msg object", a2 is not a1 and isinstance(a2, Msg))
        report.check(
            "A#2 is the same stored message (sseq=1) but a new attempt (delivered=2, new reply)",
            a2.metadata.sequence.stream == 1
            and a2.metadata.num_delivered == 2
            and a2.reply == a2_reply
            and a2.reply != a1_reply,
            f"reply={a2.reply}",
        )
        report.check(
            "old A#1 handle is expired and linked to A#2",
            h_a1.expired and h_a1.superseded_by is not None and h_a1.superseded_by.reply == a2_reply,
            f"handle state={h_a1.state.value}",
        )
        h_a2 = a2._ack_handle
        report.check("tracker now treats A#2 as the current attempt", tracker.is_current(h_a2))
        report.check(
            "A#2 is NOT confirmed by A#1's outcome: no ACK sent to A#2 destination yet",
            a2.is_acked is False
            and h_a2.state is AckState.PENDING
            and not any(record.subject == a2_reply for record in server.ack_records),
            f"a2.is_acked={a2.is_acked}; handle={h_a2.state.value}",
        )

        print("== 7. Release the delayed A#1 receipt; old result settles after A#2 started ==")
        await asyncio.sleep(0.05)
        await server.release_held_receipt(a1_reply)
        a1_result = await asyncio.wait_for(a1_task, timeout=5)
        a1_result_at = time.monotonic()
        report.check(
            "A#1 confirmation result is observed strictly after A#2 started",
            a1_result_at > a2_received_at > a2_sent_at,
            f"A#2 sent t={a2_sent_at:.3f}, received t={a2_received_at:.3f}, A#1 result t={a1_result_at:.3f}",
        )
        report.check(
            "A#1 verdict is EXPIRED (stale local handle), not CONFIRMED/SENT",
            a1_result.state is AckState.EXPIRED,
            f"state={a1_result.state.value}",
        )
        report.check(
            "the late receipt did confirm the OLD ACK identity (server_confirmed=True)",
            a1_result.server_confirmed is True and a1_result.confirmed is True,
            f"server_confirmed={a1_result.server_confirmed}",
        )
        report.check(
            "A#1 result stays bound to the old destination/attempt",
            a1_result.ack_subject == a1_reply
            and a1_result.delivery.num_delivered == 1
            and a1_result.superseded_by is not None
            and a1_result.superseded_by.reply == a2_reply,
        )

        print("== 8. Business explicitly settles the NEW A#2 attempt (waited) ==")
        a2_result = await a2.ack_result(wait=True, timeout=2.0)
        a2_ack = await server.wait_for_ack(a2_reply, timeout=5)
        report.check(
            "A#2 current attempt is CONFIRMED by the server",
            a2_result.state is AckState.CONFIRMED and a2_result.server_confirmed is True,
            f"state={a2_result.state.value}; {a2_result.detail}",
        )
        report.check(
            "A#2 ACK was sent to the redelivery-specific destination (delivered=2 token)",
            a2_ack.subject == a2_reply and bool(a2_ack.reply_to),
        )

        print("== 9. Redeliver C#2; UNKNOWN C#1 must not default the new attempt ==")
        c2_reply = make_ack_reply(PULL_CONSUMER, delivered=2, stream_seq=3, consumer_seq=3)
        await server.queue_pull_delivery(
            c2_reply,
            json.dumps({"order": "C", "attempt": 2}).encode(),
            delivered=2,
            stream_seq=3,
        )
        c2 = (await pull_sub.fetch(batch=1, timeout=5))[0]
        report.check(
            "C#2 is the same stored message (sseq=3) as a new pull attempt (delivered=2)",
            c2.metadata.sequence.stream == 3 and c2.metadata.num_delivered == 2 and c2.reply == c2_reply,
        )
        h_c1 = c1._ack_handle
        h_c2 = c2._ack_handle
        report.check(
            "C#1 handle is expired/superseded by C#2",
            h_c1.expired and h_c1.superseded_by is not None and h_c1.superseded_by.reply == c2_reply,
        )
        report.check(
            "UNKNOWN C#1 did not mark C#2 confirmed (no ACK to C#2, handle PENDING)",
            c2.is_acked is False
            and h_c2.state is AckState.PENDING
            and h_c2.ack_sent is False
            and not any(record.subject == c2_reply for record in server.ack_records),
            f"c2.is_acked={c2.is_acked}; handle={h_c2.state.value}",
        )
        c2_return = await c2.ack()
        c2_ack = await server.wait_for_ack(c2_reply, timeout=5)
        report.check(
            "business explicitly acknowledges C#2 via the ordinary interface",
            c2_return is None and c2.is_acked is True,
        )
        report.check(
            "C#2 ACK uses its own delivered=2 destination with no inbox",
            c2_ack.subject == c2_reply and c2_ack.reply_to == "",
        )

        print("== 10. Fresh push D uses the new one-way ack_result() -> SENT ==")
        d_reply = make_ack_reply(PUSH_CONSUMER, delivered=1, stream_seq=4, consumer_seq=3)
        await server.push_delivery(
            d_reply,
            json.dumps({"order": "D"}).encode(),
            delivered=1,
            stream_seq=4,
        )
        d = await asyncio.wait_for(push_queue.get(), timeout=5)
        d_result = await d.ack_result()
        d_ack = await server.wait_for_ack(d_reply, timeout=5)
        report.check(
            "D one-way ack_result reports SENT for the current attempt",
            d_result.state is AckState.SENT and d_result.server_confirmed is None,
            f"state={d_result.state.value}",
        )
        report.check(
            "D ACK destination is D's own reply and is one-way (no inbox)",
            d_ack.subject == d_reply and d_ack.reply_to == "",
        )

        print("== 11. Wire-level acceptance: every actual ACK destination ==")
        expected_order = [a1_reply, b_reply, c1_reply, a2_reply, c2_reply, d_reply]
        actual_order = [record.subject for record in server.ack_records]
        report.check(
            "ACK frames were sent in the scripted order to exactly the six delivery destinations",
            actual_order == expected_order,
            f"actual={len(actual_order)} frames",
        )
        by_subject = {record.subject: record for record in server.ack_records}
        token_expectations = {
            a1_reply: (PUSH_CONSUMER, 1, 1),
            b_reply: (PULL_CONSUMER, 1, 2),
            c1_reply: (PULL_CONSUMER, 1, 3),
            a2_reply: (PUSH_CONSUMER, 2, 1),
            c2_reply: (PULL_CONSUMER, 2, 3),
            d_reply: (PUSH_CONSUMER, 1, 4),
        }
        for subject, (consumer, delivered, sseq) in token_expectations.items():
            tokens = subject.split(".")
            report.check(
                f"ACK destination tokens for {consumer} sseq={sseq} delivered={delivered}",
                tokens[2] == STREAM
                and tokens[3] == consumer
                and int(tokens[4]) == delivered
                and int(tokens[5]) == sseq,
                subject,
            )
        report.check(
            "waited ACKs carry confirmation inboxes; ordinary/one-way ACKs do not",
            bool(by_subject[a1_reply].reply_to)
            and bool(by_subject[c1_reply].reply_to)
            and bool(by_subject[a2_reply].reply_to)
            and not by_subject[b_reply].reply_to
            and not by_subject[c2_reply].reply_to
            and not by_subject[d_reply].reply_to,
        )

        print("== 12. Tracker and per-delivery final disposition ==")
        report.check(
            "tracker registered all six delivery instances", len(tracker.handles) == 6, f"n={len(tracker.handles)}"
        )
        expired_replies = {handle.delivery.reply for handle in tracker.expired_handles()}
        report.check(
            "tracker marks exactly the two superseded old attempts expired",
            expired_replies == {a1_reply, c1_reply},
            "expired delivered tokens=" + ",".join(sorted(r.split(".")[4] for r in expired_replies)),
        )
        report.check(
            "current attempt for stream seq 1 is A#2 and for seq 3 is C#2",
            tracker.current_for(a2._ack_handle.delivery).delivery.reply == a2_reply
            and tracker.current_for(c2._ack_handle.delivery).delivery.reply == c2_reply,
        )

        dispositions = [
            {
                "delivery": "A#1 push attempt1 (sseq=1 delivered=1)",
                "object": f"Msg id={id(a1):#x}",
                "ack_destination": a1_reply,
                "call": "ack_result(wait=True, timeout=5)",
                "wire": "ACK + confirmation inbox; receipt delayed by fake server",
                "final_result": a1_result.state.value,
                "disposition": "old handle EXPIRED after A#2 started; late receipt matched old identity only",
            },
            {
                "delivery": "B#1 pull attempt1 (sseq=2 delivered=1)",
                "object": f"Msg id={id(b):#x}",
                "ack_destination": b_reply,
                "call": "Msg.ack() (unchanged ordinary interface)",
                "wire": "one-way ACK, no confirmation inbox",
                "final_result": "None (fire-and-forget); is_acked=True",
                "disposition": "explicitly acknowledged by the business call",
            },
            {
                "delivery": "C#1 pull attempt1 (sseq=3 delivered=1)",
                "object": f"Msg id={id(c1):#x}",
                "ack_destination": c1_reply,
                "call": "ack_result(wait=True, timeout=0.35)",
                "wire": "ACK + confirmation inbox; fake server never answered",
                "final_result": c1_result.state.value,
                "disposition": "server result UNKNOWN; no assumption made about server state",
            },
            {
                "delivery": "A#2 push attempt2 (sseq=1 delivered=2)",
                "object": f"Msg id={id(a2):#x}",
                "ack_destination": a2_reply,
                "call": "ack_result(wait=True, timeout=2)",
                "wire": "ACK + confirmation inbox; immediate receipt",
                "final_result": a2_result.state.value,
                "disposition": "new attempt explicitly acknowledged and CONFIRMED",
            },
            {
                "delivery": "C#2 pull attempt2 (sseq=3 delivered=2)",
                "object": f"Msg id={id(c2):#x}",
                "ack_destination": c2_reply,
                "call": "Msg.ack() (unchanged ordinary interface)",
                "wire": "one-way ACK to the delivered=2 destination",
                "final_result": "None (fire-and-forget); is_acked=True",
                "disposition": "redelivery handled independently after C#1 UNKNOWN",
            },
            {
                "delivery": "D#1 push attempt1 (sseq=4 delivered=1)",
                "object": f"Msg id={id(d):#x}",
                "ack_destination": d_reply,
                "call": "ack_result() (new optional one-way result)",
                "wire": "one-way ACK, no confirmation inbox",
                "final_result": d_result.state.value,
                "disposition": "this delivery's acknowledgment SENT",
            },
        ]
        report_data = {
            "passed": not report.failures,
            "transport": server.transport_mode,
            "checks": report.checks,
            "timeline": [{"t": round(t, 4), "event": event} for t, event in server.timeline],
            "ack_destinations": actual_order,
            "dispositions": dispositions,
            "check_count": len(report.checks),
            "failure_count": len(report.failures),
        }

        print()
        print("== Disposition table (acceptance evidence) ==")
        for row in dispositions:
            print(f"  - {row['delivery']}")
            print(f"      call        : {row['call']}")
            print(f"      ack dest    : {row['ack_destination']}")
            print(f"      wire        : {row['wire']}")
            print(f"      result      : {row['final_result']}")
            print(f"      disposition : {row['disposition']}")

        print()
        print("== Interleaving timeline (server-side) ==")
        base_t = server.timeline[0][0] if server.timeline else 0.0
        for t, event in server.timeline:
            print(f"  +{t - base_t:6.3f}s  {event}")

        print()
        if report.failures:
            print(f"ACCEPTANCE: FAILED ({len(report.failures)} check(s))")
            for failure in report.failures:
                print(f"  - {failure}")
        else:
            print(
                f"ACCEPTANCE: PASS ({len(report.checks)} checks, 6 delivery instances, "
                f"{len(server.ack_records)} ACK frames observed)"
            )
        return report_data
    finally:
        with contextlib.suppress(Exception):
            if nc is not None:
                await nc.close()
        await server.stop()


def main(argv: Optional[List[str]] = None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    transport = "auto"
    if "--transport" in argv:
        index = argv.index("--transport")
        transport = argv[index + 1] if index + 1 < len(argv) else "auto"
    if transport not in ("auto", "tcp", "pipe"):
        print(f"unknown --transport {transport!r}; expected auto|tcp|pipe", file=sys.stderr)
        return 2
    report = asyncio.run(run_acceptance(transport=transport))
    return 0 if report["passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
