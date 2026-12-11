from __future__ import annotations

import dataclasses
import threading
import time
from collections.abc import Sequence
from typing import Any

from .headers import parse_subprotocol, validate_subprotocols
from .typing import Subprotocol


__all__ = ["Rejection", "SubprotocolConfig", "SubprotocolSnapshot"]


@dataclasses.dataclass(frozen=True)
class SubprotocolSnapshot:
    """
    Immutable view of the subprotocol allowlist used for one connection.

    A connection captures a snapshot when it is created. Every decision about
    this connection -- subprotocol negotiation and application code reading
    :attr:`~asyncio.server.ServerConnection.config` -- sees the same snapshot,
    even if the server configuration changes while the opening handshake is
    waiting on an external check.

    Attributes:
        generation: Monotonically increasing identifier of the configuration.
        subprotocols: Allowed subprotocols in order of decreasing preference,
            or :obj:`None` when the server doesn't restrict subprotocols.

    """

    generation: int
    subprotocols: tuple[Subprotocol, ...] | None


@dataclasses.dataclass(frozen=True)
class Rejection:
    """
    Record of a rejected opening handshake.

    Rejections are kept in :attr:`~asyncio.server.Server.rejections` so that
    operators can find out why a client was turned away.

    Attributes:
        timestamp: Wall-clock time when the rejection was recorded.
        remote_address: Address of the client, as reported by the transport.
        status_code: HTTP status code sent to the client.
        reason: Exception message or response body explaining the rejection.
        requested_subprotocols: Subprotocols offered by the client.
        allowed_subprotocols: Subprotocols allowed by the snapshot used for
            this connection.
        generation: Generation of that snapshot.

    """

    timestamp: float
    remote_address: Any
    status_code: int
    reason: str
    requested_subprotocols: tuple[Subprotocol, ...]
    allowed_subprotocols: tuple[Subprotocol, ...] | None
    generation: int


class SubprotocolConfig:
    """
    Mutable, thread-safe subprotocol allowlist for new connections.

    :meth:`update` and :meth:`rollback` change the configuration for
    connections created afterwards. Connections that already captured a
    snapshot keep using it. This is what prevents a half-open handshake from
    switching versions and keeps established sessions running unchanged.

    Updates and rollbacks are serialized with a lock, so concurrent
    reconnections never observe a partially applied configuration.

    """

    def __init__(self, subprotocols: Sequence[Subprotocol] | None = None) -> None:
        if subprotocols is not None:
            validate_subprotocols(subprotocols)
        self._lock = threading.Lock()
        self._generation = 1
        self._subprotocols = self._normalize(subprotocols)
        self._history: list[tuple[Subprotocol, ...] | None] = []

    @staticmethod
    def _normalize(
        subprotocols: Sequence[Subprotocol] | None,
    ) -> tuple[Subprotocol, ...] | None:
        if subprotocols is None:
            return None
        return tuple(subprotocols)

    def snapshot(self) -> SubprotocolSnapshot:
        """Return the current configuration as an immutable snapshot."""
        with self._lock:
            return SubprotocolSnapshot(self._generation, self._subprotocols)

    @property
    def current(self) -> SubprotocolSnapshot:
        """Current configuration used by connections created from now on."""
        return self.snapshot()

    @property
    def generation(self) -> int:
        """Generation of the current configuration."""
        return self.snapshot().generation

    @property
    def subprotocols(self) -> tuple[Subprotocol, ...] | None:
        """Subprotocols allowed by the current configuration."""
        return self.snapshot().subprotocols

    def update(
        self, subprotocols: Sequence[Subprotocol] | None
    ) -> SubprotocolSnapshot:
        """
        Replace the allowlist for new connections.

        Existing connections are not affected.

        """
        if subprotocols is not None:
            validate_subprotocols(subprotocols)
        with self._lock:
            self._history.append(self._subprotocols)
            self._generation += 1
            self._subprotocols = self._normalize(subprotocols)
            return SubprotocolSnapshot(self._generation, self._subprotocols)

    def rollback(self) -> SubprotocolSnapshot:
        """
        Restore the allowlist that was in effect before the last update.

        Existing connections are not affected.

        """
        with self._lock:
            if not self._history:
                raise ValueError("no subprotocol configuration to roll back")
            self._generation += 1
            self._subprotocols = self._history.pop()
            return SubprotocolSnapshot(self._generation, self._subprotocols)


def make_rejection(
    request: Any,
    response: Any,
    exception: BaseException | None,
    snapshot: SubprotocolSnapshot,
    remote_address: Any,
) -> Rejection:
    """Build a :class:`Rejection` record for a failed opening handshake."""
    requested: list[Subprotocol] = []
    if request is not None:
        requested = sum(
            [
                parse_subprotocol(header_value)
                for header_value in request.headers.get_all("Sec-WebSocket-Protocol")
            ],
            [],
        )
    if exception is not None:
        reason = str(exception)
    else:
        reason = response.body.decode(errors="replace").strip()
    return Rejection(
        timestamp=time.time(),
        remote_address=remote_address,
        status_code=response.status_code,
        reason=reason,
        requested_subprotocols=tuple(requested),
        allowed_subprotocols=snapshot.subprotocols,
        generation=snapshot.generation,
    )
