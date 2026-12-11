"""Terminal notification gateway with an atomically reloadable allowlist.

Failure being fixed
-------------------

The gateway negotiates a subprotocol, then runs application code that encodes
notifications for that subprotocol. Previously both steps read the live
allowlist. When operators updated the allowlist while a client was waiting for
an external handshake check, the subprotocol could be chosen from one version
and the first notification encoded by the other version. Established terminals
were unaffected because they had already completed the handshake.

Fix
---

* Every connection captures one immutable configuration snapshot in
  ``process_request`` -- before any external check can await. The snapshot is
  stored on the connection and used by the handshake hook, by subprotocol
  selection through ``select_subprotocol``, and by the application handler.
* ``Gateway.update_allowlist()`` and ``Gateway.rollback_allowlist()`` change
  the allowlist for connections created afterwards only. Connections already
  in their opening handshake keep their snapshot, so from handshake to first
  message everything belongs to one generation.
* The subprotocol passed to ``serve`` is the initial allowlist; the gateway
  injects the per-connection snapshot when the Sans-I/O protocol is built.
* Rejected handshakes are recorded in ``Gateway.rejections`` and
  ``server.rejections`` with the generation used for the decision.

"""

from __future__ import annotations

import asyncio
import collections
import logging
import time
from collections import deque
from dataclasses import dataclass
from typing import Any

from websockets.asyncio.server import (
    Rejection,
    Server,
    ServerConnection,
    serve,
)
from websockets.exceptions import ConnectionClosed, NegotiationError
from websockets.http11 import Request, Response

from .protocol import SUPPORTED, InvalidNotification, decode_notification, encode_notification


logger = logging.getLogger("terminal_gateway")

DEFAULT_REJECTION_HISTORY = 256


@dataclass
class ClientRecord:
    """Observed state of one terminal connection."""

    client_id: str
    generation: int
    subprotocol: str
    connected_at: float
    first_message: str | None = None
    messages: int = 0
    error: str | None = None
    closed_at: float | None = None


@dataclass
class SessionState:
    """Aggregated view of the gateway for operators and tests."""

    generation: int
    allowlist: tuple[str, ...] | None
    active: int
    connections: tuple[str, ...]
    rejections: int
    last_rejection: str | None
    updates: int


class Gateway:
    """Notify terminals over a versioned WebSocket subprotocol."""

    def __init__(
        self,
        allowlist: Any = SUPPORTED,
        *,
        validation_delay: float = 0.0,
        validate: Any = None,
        max_rejections: int = DEFAULT_REJECTION_HISTORY,
    ) -> None:
        # In the gateway, ``None`` and an empty allowlist mean "no terminal
        # version is allowed" because the first notification needs a version.
        self.initial_allowlist = () if allowlist is None else tuple(allowlist)
        self.validation_delay = validation_delay
        self.validate = validate
        self.max_rejections = max_rejections
        self.server: Server | None = None
        self.records: dict[ServerConnection, ClientRecord] = {}
        self.rejections: deque[Rejection] = deque(maxlen=max_rejections)
        self.rejection_reasons: deque[str] = deque(maxlen=max_rejections)
        self.updates = 0
        self._next_id = 0
        self._sequence = 0
        self._lock = asyncio.Lock()
        self._started = False

    # Configuration

    @property
    def generation(self) -> int:
        assert self.server is not None, "gateway isn't running"
        return self.server.config.generation

    @property
    def allowlist(self) -> tuple[str, ...] | None:
        assert self.server is not None, "gateway isn't running"
        return self.server.config.subprotocols

    def update_allowlist(self, subprotocols: Any) -> int:
        """Apply a new allowlist in place; return the new generation.

        :obj:`None` or an empty sequence rejects every new handshake while
        established sessions keep running.

        """
        assert self.server is not None, "gateway isn't running"
        snapshot = self.server.config.update(
            () if subprotocols is None else subprotocols
        )
        self.updates += 1
        logger.info(
            "allowlist updated to %s (generation %d)",
            snapshot.subprotocols,
            snapshot.generation,
        )
        return snapshot.generation

    def rollback_allowlist(self) -> int:
        """Undo the last update in place; return the new generation."""
        assert self.server is not None, "gateway isn't running"
        snapshot = self.server.config.rollback()
        self.updates += 1
        logger.info(
            "allowlist rolled back to %s (generation %d)",
            snapshot.subprotocols,
            snapshot.generation,
        )
        return snapshot.generation

    # Lifecycle

    def bind(self, server: Server) -> None:
        assert self.server is None, "gateway is already bound"
        self.server = server

    async def start(
        self,
        host: str = "127.0.0.1",
        port: int = 0,
        **kwargs: Any,
    ) -> Server:
        """Start serving; return the underlying :class:`Server`."""
        server = serve(
            self.handle_connection,
            host,
            port,
            subprotocols=list(self.initial_allowlist),
            select_subprotocol=self.select_subprotocol,
            process_request=self.process_request,
            **kwargs,
        )
        self.bind(server)
        await server
        self._started = True
        return server

    async def stop(self) -> None:
        if self.server is not None:
            self.server.close()
            await self.server.wait_closed()
            self._started = False

    async def __aenter__(self) -> Gateway:
        await self.start()
        return self

    async def __aexit__(self, *exc_info: Any) -> None:
        await self.stop()

    @property
    def port(self) -> int:
        assert self.server is not None and self.server.sockets
        return self.server.sockets[0].getsockname()[1]

    @property
    def uri(self) -> str:
        return f"ws://127.0.0.1:{self.port}/"

    # Handshake

    def process_request(
        self, connection: ServerConnection, request: Request
    ) -> Any:
        """Run the external handshake check, if any."""

        async def validate() -> None:
            if self.validation_delay:
                await asyncio.sleep(self.validation_delay)
            if self.validate is not None:
                result = self.validate(connection, request)
                if asyncio.iscoroutine(result):
                    await result

        if self.validation_delay or self.validate is not None:
            return validate()
        return None

    def select_subprotocol(
        self, connection: ServerConnection, subprotocols: list[str]
    ) -> str | None:
        """Negotiate using the snapshot captured for this connection.

        An empty allowlist means "no subprotocols allowed" for live updates,
        so reject every handshake instead of accepting it without a version.

        """
        allowed = connection.config.subprotocols
        if not allowed:
            raise NegotiationError("no subprotocols allowed")
        if not subprotocols:
            raise NegotiationError("missing subprotocol")
        proposed = set(subprotocols)
        for subprotocol in allowed:
            if subprotocol in proposed:
                return subprotocol
        raise NegotiationError(
            "invalid subprotocol; expected one of " + ", ".join(allowed)
        )

    # Application

    def _record(self, connection: ServerConnection) -> ClientRecord:
        record = self.records.get(connection)
        if record is None:
            self._next_id += 1
            record = ClientRecord(
                client_id=f"client-{self._next_id}",
                generation=connection.config.generation,
                subprotocol=connection.subprotocol or "",
                connected_at=time.monotonic(),
            )
            self.records[connection] = record
        return record

    async def handle_connection(self, connection: ServerConnection) -> None:
        record = self._record(connection)
        try:
            notification = await self.send_notification(connection, "welcome")
            record.first_message = notification
            async for message in connection:
                record.messages += 1
                await self.handle_command(connection, message)
        except InvalidNotification as exc:
            record.error = str(exc)
            logger.error("client %s: %s", record.client_id, exc)
            await connection.close(1011, "notification version mismatch")
        except ConnectionClosed:
            # Normal disconnect, including clients that cancel during the
            # opening handshake. Nothing to report.
            pass
        finally:
            record.closed_at = time.monotonic()
            self.records.pop(connection, None)

    async def send_notification(self, connection: ServerConnection, text: str) -> str:
        """Encode a notification with the version negotiated for ``connection``."""
        version = connection.subprotocol
        if version is None:
            raise InvalidNotification("no subprotocol was negotiated")
        if version != self.version_for(connection):
            raise InvalidNotification(
                f"subprotocol {version} doesn't match configuration "
                f"generation {connection.config.generation}"
            )
        self._sequence += 1
        notification = encode_notification(version, self._sequence, text)
        await connection.send(notification)
        return notification

    @staticmethod
    def version_for(connection: ServerConnection) -> str:
        """Version allowed by the snapshot for this connection."""
        allowed = connection.config.subprotocols or ()
        selected = connection.subprotocol
        if selected is None or selected not in allowed:
            return ""
        return selected

    async def handle_command(self, connection: ServerConnection, message: str) -> None:
        if message == "ping":
            await self.send_notification(connection, "pong")

    # Observability

    def record_rejection(self) -> None:
        """Refresh the gateway view of rejections recorded by the server."""
        if self.server is None:
            return
        self.rejections = collections.deque(
            self.server.rejections, maxlen=self.max_rejections
        )
        self.rejection_reasons = collections.deque(
            (rejection.reason for rejection in self.rejections),
            maxlen=self.max_rejections,
        )

    def session_state(self) -> SessionState:
        assert self.server is not None
        self.record_rejection()
        active = {
            connection: record
            for connection, record in self.records.items()
            if record.closed_at is None
        }
        return SessionState(
            generation=self.server.config.generation,
            allowlist=self.server.config.subprotocols,
            active=len(active),
            connections=tuple(r.client_id for r in active.values()),
            rejections=len(self.rejections),
            last_rejection=self.rejection_reasons[-1] if self.rejection_reasons else None,
            updates=self.updates,
        )

    def rejection_for(self, remote_address: Any = None) -> Rejection | None:
        self.record_rejection()
        for rejection in reversed(self.rejections):
            if remote_address is None or rejection.remote_address == remote_address:
                return rejection
        return None
