"""Per-connection sessions and the production state fan-out hub.

Each :class:`Session` owns one WebSocket transport, one pinned
:class:`~rule_generation.generations.RuleGeneration`, a FIFO outbound queue
with byte-accurate accounting and two tasks (one sender, one receiver). The
hub broadcasts canonical ticks to every registered session; a slow or
over-budget session is closed on its own and can never block or replace the
frames of healthy sessions.
"""

from __future__ import annotations

import asyncio
from contextlib import suppress
import os
import time
from typing import Any, Callable, Protocol
import uuid

from .backlog import BufferBudget
from .backlog import DEFAULT_BACKLOG_LIMIT
from .backlog import DEFAULT_SESSION_QUOTA
from .generations import RuleGeneration
from .protocol import ROLE_CONSOLE
from .protocol import utf8_size
from .trace import TraceRecorder

WS_TRY_AGAIN_LATER = 1013
WS_NORMAL = 1000
WS_GOING_AWAY = 1001
WS_PROTOCOL_ERROR = 1008


class WebSocketTransport(Protocol):
    """Structural subset of ``falcon.asgi.WebSocket`` used by a session."""

    async def accept(
        self,
        subprotocol: str | None = ...,
        headers: list[tuple[str, str]] | None = ...,
    ) -> None: ...

    async def send_text(self, payload: str) -> None: ...

    async def receive_text(self) -> str: ...

    async def close(self, code: int | None = ..., reason: str | None = ...) -> None: ...


def new_session_id() -> str:
    """Return a short globally unique session identifier."""
    return uuid.uuid4().hex[:12]


class Session:
    """One WebSocket connection with its handshake-pinned rule generation."""

    def __init__(
        self,
        *,
        session_id: str,
        role: str,
        endpoint: str,
        rule: RuleGeneration,
        transport: WebSocketTransport,
        trace: TraceRecorder,
        budget: BufferBudget,
        accept_headers_supported: bool = True,
        pid: int | None = None,
        on_finished: Callable[[str], None] | None = None,
    ) -> None:
        self.session_id = session_id
        self.role = role
        self.endpoint = endpoint
        self.rule = rule
        self.transport = transport
        self.trace = trace
        self.budget = budget
        self.accept_headers_supported = accept_headers_supported
        self.pid = os.getpid() if pid is None else pid
        self.on_finished = on_finished

        self._outbox: asyncio.Queue[_OutboundItem | None] = asyncio.Queue()
        self._seq = 0
        self._reserved_bytes = 0
        self._sender_task: asyncio.Task[None] | None = None
        self._receiver_task: asyncio.Task[None] | None = None
        self._closed_event = asyncio.Event()
        self._close_code: int = WS_NORMAL
        self._close_reason = 'normal_closure'
        self._graceful = False

        self.state = 'handshake'
        self._hello_queued = False
        self.sent = 0
        self.received = 0
        self.last_tick: int | None = None
        self.ack_seq: int | None = None

    @property
    def accepting_ticks(self) -> bool:
        """True once the hello frame is queued and the session is active."""
        return self._hello_queued and self.state == 'active'

    @property
    def attribution(self) -> dict[str, Any]:
        """Return the immutable attribution tuple for this session."""
        return {
            'session': self.session_id,
            'role': self.role,
            'gen': self.rule.generation,
            'protocol': self.rule.protocol_for(self.role),
        }

    def handshake_headers(self) -> list[tuple[str, str]]:
        """Build handshake response headers carrying the attribution."""
        protocol = self.rule.protocol_for(self.role)
        return [
            ('x-rule-generation', str(self.rule.generation)),
            ('x-rule-id', self.rule.rule_id),
            ('x-wire-protocol', protocol),
            ('x-endpoint', self.endpoint),
            ('x-session-id', self.session_id),
        ]

    def request_close(self, code: int, reason: str, *, graceful: bool = False) -> None:
        """Ask the session actor to terminate with the given close event."""
        if self.state == 'closed':
            return
        self._close_code = code
        self._close_reason = reason
        self._graceful = self._graceful or graceful
        self._closed_event.set()

    def retire(self, reason: str = 'trial_rule_withdrawn') -> None:
        """End an old-generation console session under its original rule.

        The pinned (old) rule emits its terminal retirement frame ahead of the
        close; the shutdown path drains the FIFO queue before closing 1000.
        """
        if self.state != 'active':
            return
        self.state = 'retiring'
        terminal_seq = self._emit(
            lambda seq: self.rule.encode_retirement(
                session_id=self.session_id,
                seq=seq,
                last_tick=self.last_tick,
                reason=reason,
            )
        )
        if terminal_seq is not None:
            self.request_close(WS_NORMAL, reason, graceful=True)

    def deliver_state(self, tick: int, canonical: dict[str, Any]) -> None:
        """Encode and enqueue one state tick using the pinned convention."""
        if self.state != 'active':
            return
        self.last_tick = tick
        self._emit(
            lambda seq: self.rule.encode_state(
                role=self.role,
                session_id=self.session_id,
                seq=seq,
                tick=tick,
                canonical=canonical,
            )
        )

    def send_hello(self) -> None:
        """Enqueue the post-handshake hello frame."""
        self._emit(
            lambda seq: self.rule.encode_hello(
                role=self.role,
                session_id=self.session_id,
                seq=seq,
                pid=self.pid,
            )
        )

    def _emit(self, build: Callable[[int], dict[str, Any]]) -> int | None:
        """Assign the next contiguous send seq, account bytes and enqueue."""
        candidate = self._seq + 1
        frame = build(candidate)
        kind = str(frame.get('type', 'frame'))
        text = self.rule.serialize(frame)
        size = utf8_size(text)

        allowed, scope = self.budget.reserve(self.session_id, size)
        if not allowed:
            self.trace.note(
                'backlog_reject',
                session=self.session_id,
                role=self.role,
                gen=self.rule.generation,
                seq=candidate,
                kind=kind,
                bytes=size,
                scope=scope or 'unknown',
            )
            self.request_close(WS_TRY_AGAIN_LATER, 'backlog_buffer_limit')
            return None

        self._seq = candidate
        self._reserved_bytes += size
        self._outbox.put_nowait(_OutboundItem(candidate, text, size, kind))
        return candidate

    async def run(self) -> None:
        """Accept the handshake, run sender/receiver until termination."""
        headers = self.handshake_headers() if self.accept_headers_supported else None
        await self.transport.accept(headers=headers)

        protocol = self.rule.protocol_for(self.role)
        self.state = 'active'
        self.trace.handshake(
            session_id=self.session_id,
            role=self.role,
            endpoint=self.endpoint,
            generation=self.rule.generation,
            rule_id=self.rule.rule_id,
            protocol=protocol,
            headers=dict(headers) if headers else None,
        )

        self._sender_task = asyncio.create_task(
            self._send_loop(), name=f'rule-growth-send-{self.session_id}'
        )
        self._receiver_task = asyncio.create_task(
            self._receive_loop(), name=f'rule-growth-recv-{self.session_id}'
        )
        self.send_hello()
        self._hello_queued = True

        await self._closed_event.wait()
        await self._shutdown()

    async def _send_loop(self) -> None:
        while True:
            item = await self._outbox.get()
            try:
                if item is None:
                    return
                await self.transport.send_text(item.text)
                self.sent += 1
                self._reserved_bytes -= item.size
                self.budget.release(self.session_id, item.size)
                self.trace.send(
                    session_id=self.session_id,
                    role=self.role,
                    generation=self.rule.generation,
                    seq=item.seq,
                    kind=item.kind,
                    size=item.size,
                )
            except asyncio.CancelledError:
                if item is not None:
                    self._release_item(item)
                raise
            except Exception as ex:  # noqa: BLE001 - transport-specific errors
                if item is not None:
                    self._release_item(item)
                code = getattr(ex, 'code', None)
                self.trace.note(
                    'send_failed',
                    session=self.session_id,
                    role=self.role,
                    gen=self.rule.generation,
                    error=type(ex).__name__,
                    code=code if code is not None else 'none',
                )
                self.request_close(
                    int(code) if isinstance(code, int) else WS_GOING_AWAY,
                    'send_failed',
                )
                return
            finally:
                self._outbox.task_done()

    def _release_item(self, item: _OutboundItem) -> None:
        """Release accounting for an item that will not be sent."""
        self._reserved_bytes = max(0, self._reserved_bytes - item.size)
        self.budget.release(self.session_id, item.size)

    async def _receive_loop(self) -> None:
        while True:
            try:
                text = await self.transport.receive_text()
            except asyncio.CancelledError:
                raise
            except Exception as ex:  # noqa: BLE001 - peer disconnect variants
                code = getattr(ex, 'code', None)
                self.request_close(
                    int(code) if isinstance(code, int) else 1006,
                    'client_disconnected',
                )
                return

            self.received += 1
            try:
                event = self.rule.parse_client(text)
            except Exception as ex:  # noqa: BLE001 - malformed client frame
                self.trace.note(
                    'client_protocol_error',
                    session=self.session_id,
                    role=self.role,
                    gen=self.rule.generation,
                    error=type(ex).__name__,
                )
                continue

            frame_type = str(event.get('type', ''))
            if frame_type in ('ping', 'trial.ping'):
                self._emit(
                    lambda seq: self.rule.encode_pong(
                        role=self.role,
                        session_id=self.session_id,
                        seq=seq,
                    )
                )
            elif frame_type in ('ack', 'trial.ack'):
                ack = event.get('seq', event.get('n'))
                self.ack_seq = int(ack) if isinstance(ack, int) else None
                self.trace.note(
                    'client_ack',
                    session=self.session_id,
                    role=self.role,
                    gen=self.rule.generation,
                    ack=self.ack_seq if self.ack_seq is not None else 'unknown',
                )
            else:
                self.trace.note(
                    'client_frame',
                    session=self.session_id,
                    role=self.role,
                    gen=self.rule.generation,
                    frame_type=frame_type or 'unknown',
                )

            if event.get('_convention_mismatch'):
                self.trace.note(
                    'convention_mismatch',
                    session=self.session_id,
                    role=self.role,
                    gen=self.rule.generation,
                    frame_type=frame_type,
                )

    async def _shutdown(self) -> None:
        if self._receiver_task is not None:
            self._receiver_task.cancel()
            with suppress(asyncio.CancelledError, Exception):
                await self._receiver_task

        if self._graceful:
            try:
                await asyncio.wait_for(self._outbox.join(), timeout=5.0)
            except asyncio.TimeoutError:
                self.trace.note(
                    'drain_timeout',
                    session=self.session_id,
                    role=self.role,
                    gen=self.rule.generation,
                    queued=self._outbox.qsize(),
                )

        if self._sender_task is not None:
            self._sender_task.cancel()
            with suppress(asyncio.CancelledError, Exception):
                await self._sender_task

        while True:
            try:
                item = self._outbox.get_nowait()
            except asyncio.QueueEmpty:
                break
            if item is not None:
                self._release_item(item)
            self._outbox.task_done()

        try:
            await self.transport.close(self._close_code, self._close_reason)
        except Exception as ex:  # noqa: BLE001 - closing a dead transport is best effort
            self.trace.note(
                'close_failed',
                session=self.session_id,
                role=self.role,
                gen=self.rule.generation,
                error=type(ex).__name__,
            )

        self.state = 'closed'
        self.trace.exit(
            session_id=self.session_id,
            role=self.role,
            generation=self.rule.generation,
            code=self._close_code,
            reason=self._close_reason,
            sent=self.sent,
            received=self.received,
        )
        if self.on_finished is not None:
            with suppress(Exception):
                self.on_finished(self.session_id)

    def status_dict(self) -> dict[str, Any]:
        """Return the status-page representation of this session."""
        return {
            'session_id': self.session_id,
            'role': self.role,
            'endpoint': self.endpoint,
            'pinned_generation': self.rule.generation,
            'rule_id': self.rule.rule_id,
            'protocol': self.rule.protocol_for(self.role),
            'state': self.state,
            'sent': self.sent,
            'received': self.received,
            'queued_bytes': self.budget.session_bytes(self.session_id),
            'ack_seq': self.ack_seq,
        }


class _OutboundItem:
    """One serialized frame waiting in a session FIFO."""

    __slots__ = ('seq', 'text', 'size', 'kind')

    def __init__(self, seq: int, text: str, size: int, kind: str) -> None:
        self.seq = seq
        self.text = text
        self.size = size
        self.kind = kind


class Hub:
    """Fan-out registry and tick source for all active WebSocket sessions."""

    def __init__(
        self,
        registry: Any,
        trace: TraceRecorder,
        *,
        tick_interval: float = 0.02,
        budget_limit_bytes: int = DEFAULT_BACKLOG_LIMIT,
        session_quota_bytes: int = DEFAULT_SESSION_QUOTA,
    ) -> None:
        self.registry = registry
        self.trace = trace
        self.tick_interval = tick_interval
        self.budget = BufferBudget(budget_limit_bytes, session_quota_bytes)
        self._sessions: dict[str, Session] = {}
        self._feed_task: asyncio.Task[None] | None = None
        self.tick = 0
        self.started_at = time.monotonic()

    def add(self, session: Session) -> None:
        """Register a session so it receives future ticks."""
        self._sessions[session.session_id] = session

    def discard(self, session_id: str) -> None:
        """Remove a finished session."""
        self._sessions.pop(session_id, None)

    def get(self, session_id: str) -> Session | None:
        """Return a registered session by id."""
        return self._sessions.get(session_id)

    @property
    def sessions(self) -> tuple[Session, ...]:
        """Return all currently registered sessions."""
        return tuple(self._sessions.values())

    def start_feed(self) -> None:
        """Start the periodic canonical state tick producer (idempotent).

        Called lazily by the first WebSocket handshake so a bare
        ``create_app()`` served by any ASGI server already streams state;
        runners that manage the lifecycle may call it explicitly too.
        """
        if self._feed_task is None:
            self._feed_task = asyncio.create_task(
                self._feed_loop(), name='rule-growth-feed'
            )

    async def stop_feed(self) -> None:
        """Stop the tick producer."""
        if self._feed_task is not None:
            self._feed_task.cancel()
            with suppress(asyncio.CancelledError, Exception):
                await self._feed_task
            self._feed_task = None

    async def _feed_loop(self) -> None:
        while True:
            await asyncio.sleep(self.tick_interval)
            self.tick += 1
            await self.publish_tick(self.tick)

    @staticmethod
    def make_canonical(tick: int) -> dict[str, Any]:
        """Build the role-independent canonical state tick."""
        return {
            'tick': tick,
            'ts': time.time(),
            'device': f'prod-{(tick % 8) + 1:02d}',
            'value': (tick * 37 + 11) % 10000,
        }

    async def publish_tick(self, tick: int) -> None:
        """Fan one canonical tick out to every registered session."""
        canonical = self.make_canonical(tick)
        for session in tuple(self._sessions.values()):
            if not session.accepting_ticks:
                continue
            try:
                session.deliver_state(tick, canonical)
            except Exception as ex:  # noqa: BLE001 - one session must not stop fan-out
                self.trace.note(
                    'fanout_error',
                    session=session.session_id,
                    error=type(ex).__name__,
                )

    def retire_console_generation(
        self, generation: int, reason: str = 'trial_rule_withdrawn'
    ) -> list[str]:
        """Gracefully end every active console pinned to ``generation``."""
        targeted = [
            session.session_id
            for session in self._sessions.values()
            if session.role == ROLE_CONSOLE
            and session.rule.generation == generation
            and session.state == 'active'
        ]
        for session_id in targeted:
            session = self._sessions[session_id]
            session.retire(reason)
        return targeted

    def close_all(
        self, code: int = WS_GOING_AWAY, reason: str = 'server_shutdown'
    ) -> None:
        """Request closure of every session (used on process shutdown)."""
        for session in tuple(self._sessions.values()):
            session.request_close(code, reason)

    async def wait_sessions_empty(self, timeout: float = 5.0) -> None:
        """Wait until no sessions remain registered."""
        deadline = asyncio.get_running_loop().time() + timeout
        while self._sessions and asyncio.get_running_loop().time() < deadline:
            await asyncio.sleep(0.01)

    def snapshot(self) -> dict[str, Any]:
        """Return the status-page / control-API snapshot."""
        budget = self.budget.snapshot()
        return {
            'pid': os.getpid(),
            'uptime_seconds': round(time.monotonic() - self.started_at, 3),
            'tick': self.tick,
            'session_count': len(self._sessions),
            'backlog_bytes': budget.total,
            'peak_backlog_bytes': budget.peak,
            'budget_limit_bytes': budget.limit,
            'session_quota_bytes': budget.session_quota,
            'budget_rejections': budget.rejections,
            'sessions': [session.status_dict() for session in self._sessions.values()],
        }
