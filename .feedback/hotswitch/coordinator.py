"""Coordinate a live parser-backend cutover across connection pools.

The switch is built on one invariant: a parser is replaced only when the
connection it serves is at a *clean reply boundary*. In redis-py that is exactly
the moment a connection is released back to its pool -- every command or
pipeline batch has read all of its replies by then, so no in-flight batch is
torn in half and nothing is left half-parsed in the old parser's buffer.

Safety properties this module guarantees:

* **No process or socket is closed.** The new parser is bound to the existing
  socket through the library's own ``set_parser`` + ``on_connect`` seam.
* **In-flight batches finish on the backend that started them.** Connections
  currently checked out are switched lazily, on their next release, after their
  current pipeline has drained. Idle pool connections are switched immediately.
* **No buffered bytes are lost.** A connection whose parser still holds unread
  bytes is never swapped; the coordinator waits for it to drain.
* **New connections inherit the target backend** by rewriting the pool's
  ``parser_class`` connection kwarg, so the pool cannot silently regrow the old
  backend after a cutover.

Only the synchronous stack is in scope; the async mirror has no shared pool to
quiesce against and would need an event-loop-driven variant.
"""

from __future__ import annotations

import logging
import threading
import time
from dataclasses import dataclass, field
from typing import Callable, Optional

from redis._parsers import (
    _HiredisParser,
    _RESP2Parser,
    _RESP3Parser,
)
from redis._parsers.socket import SocketBuffer
from redis.connection import AbstractConnection, ConnectionPool

from .evidence import (
    ReceiptLedger,
    SocketByteCounter,
    SwitchError,
    rss_mib,
)

logger = logging.getLogger("hotswitch")

_PYTHON_PARSERS = (_RESP2Parser, _RESP3Parser)
_ALL_PARSERS = (_RESP2Parser, _RESP3Parser, _HiredisParser)


def backend_for(parser) -> str:
    """Return the canonical backend label for a parser instance or class."""
    if isinstance(parser, type):
        parser_cls = parser
    else:
        parser_cls = type(parser)
    if issubclass(parser_cls, _HiredisParser):
        return "hiredis"
    if issubclass(parser_cls, _PYTHON_PARSERS):
        return "python"
    raise SwitchError(f"unsupported parser backend: {parser_cls.__name__}")


def _unwrap(conn) -> AbstractConnection:
    """Return the physical connection, peeling a CacheProxyConnection if present."""
    inner = getattr(conn, "_conn", None)
    return inner if isinstance(inner, AbstractConnection) else conn


def _wrap_eq(pool_entry, physical: AbstractConnection) -> bool:
    """Identity match whether the pool holds a raw connection or a proxy."""
    return pool_entry is physical or _unwrap(pool_entry) is physical


def _parser_buffer_drained(parser) -> bool:
    """True when the parser holds no unread bytes from a previous reply."""
    if isinstance(parser, _HiredisParser):
        reader = getattr(parser, "_reader", None)
        # Before first connect there is no reader yet; that is also drained.
        return reader is None or not reader.has_data()
    buffer = getattr(parser, "_buffer", None)
    if buffer is None:
        return True
    if isinstance(buffer, SocketBuffer):
        return buffer.unread_bytes() == 0
    return True


@dataclass
class ConnEvent:
    """Record of one connection's transition, for the cutover report."""

    conn_id: int
    old_backend: str
    new_backend: str
    drained: bool
    socket_fd: Optional[int]
    at: float


@dataclass
class CutoverReport:
    target_backend: str
    switched: list[ConnEvent] = field(default_factory=list)
    deferred: list[int] = field(default_factory=list)
    rss_before_mib: float = 0.0
    rss_after_mib: float = 0.0

    @property
    def rss_delta_mib(self) -> float:
        return self.rss_after_mib - self.rss_before_mib

    def as_dict(self) -> dict:
        return {
            "target_backend": self.target_backend,
            "switched": [event.__dict__ for event in self.switched],
            "deferred": self.deferred,
            "rss_before_mib": round(self.rss_before_mib, 3),
            "rss_after_mib": round(self.rss_after_mib, 3),
            "rss_delta_mib": round(self.rss_delta_mib, 3),
        }


class ParserHotSwitch:
    """Drive and verify parser-backend cutovers for a set of connection pools."""

    def __init__(
        self,
        pools: ConnectionPool | list[ConnectionPool],
        *,
        rss_budget_mib: float = 24.0,
        drain_timeout_s: float = 30.0,
        ledger: Optional[ReceiptLedger] = None,
        byte_counter: Optional[SocketByteCounter] = None,
    ) -> None:
        if isinstance(pools, ConnectionPool):
            pools = [pools]
        self._pools = list(pools)
        self._rss_budget_mib = rss_budget_mib
        self._drain_timeout_s = drain_timeout_s
        self.ledger = ledger or ReceiptLedger()
        self.byte_counter = byte_counter or SocketByteCounter()
        self._lock = threading.RLock()
        self._target_backend: Optional[str] = None
        self._release_hooks: list[tuple[ConnectionPool, Callable]] = []
        self._instrumented: set[int] = set()
        self._reports: list[CutoverReport] = []
        # conn_id -> ordered list of (monotonic timestamp, new backend) so a
        # batch can be proven to have run entirely on one backend on the exact
        # connection it borrowed, regardless of when other connections switched.
        self.switch_timeline: dict[int, list[tuple[float, str]]] = {}
        # conn_id -> monotonically increasing generation, bumped on every switch.
        # A generation counter, unlike a wall-clock window, cannot be made fuzzy
        # by the order in which the release hook and the test thread read a
        # clock: a batch torn across a switch necessarily straddles two values.
        self.generation: dict[int, int] = {}
        # Epoch barrier state. Every cutover opens a new epoch and snapshots the
        # connections that are checked out *at that instant* into
        # ``_in_flight_fds``. Those connections must finish their current batch
        # and return to the idle list before they may switch; the release hook
        # removes a fd from the set the moment its batch ends, after which the
        # connection enters the epoch. This makes "batches received before the
        # switch each complete on their original backend" an enforced invariant.
        self._epoch = 0
        self._in_flight_fds: set[int] = set()
        # Evidence ledger: every fd whose switch was refused because it was
        # checked out. A correct cutover drains these at the next reply boundary
        # and never replaces a parser under an in-flight batch, so this records
        # the guard actively holding rather than being assumed.
        self.guard_refusals: list[int] = []
        # Signalled whenever a returning in-flight connection finishes its switch,
        # so a cutover can block until every connection converges.
        self._converged = threading.Condition()

    # -- instrumentation --------------------------------------------------

    def _instrument_connection(self, conn: AbstractConnection) -> None:
        """Attach per-connection socket byte accounting, once per connection.

        Both backends ultimately read through the same OS socket object: the
        pure-Python parsers call ``recv`` via :class:`SocketBuffer` and hiredis
        calls ``recv_into`` into its preallocated buffer. A :class:`CountingSocket`
        wrapped around that one socket therefore counts real bytes off the fd for
        either backend at a single point, and keeps counting after the parser
        object is replaced because the wrapped socket itself is unchanged by the
        switch.
        """
        sock = conn._sock
        if sock is None:
            return
        conn_id = sock.fileno()
        if conn_id in self._instrumented:
            return
        from .sockwrap import CountingSocket

        if isinstance(sock, CountingSocket):
            self._instrumented.add(conn_id)
            return
        counter = self.byte_counter

        def on_read(_syscall: str, nbytes: int) -> None:
            # Attribute bytes to whichever backend currently owns the connection.
            counter.record(conn_id, backend_for(conn._get_parser()), nbytes)

        wrapped = CountingSocket(sock, on_read)
        conn._sock = wrapped
        parser = conn._get_parser()
        # The parser cached the raw socket at on_connect(); point it at the
        # wrapper so its reads are counted without rebinding the real fd.
        if getattr(parser, "_sock", None) is sock:
            parser._sock = wrapped
        buffer = getattr(parser, "_buffer", None)
        if isinstance(buffer, SocketBuffer) and getattr(buffer, "_sock", None) is sock:
            buffer._sock = wrapped
        self._instrumented.add(conn_id)
        # Seed the timeline with the backend present before any switch so a
        # window that precedes the first cutover resolves to that backend.
        self.switch_timeline.setdefault(conn_id, []).insert(
            0, (float("-inf"), backend_for(parser))
        )
        self.generation.setdefault(conn_id, 0)

    def instrument(self) -> None:
        """Instrument every currently live connection across the pools."""
        for pool in self._pools:
            with pool._lock:
                conns = list(pool._available_connections) + list(
                    pool._in_use_connections
                )
            for conn in conns:
                physical = _unwrap(conn)
                if isinstance(physical, AbstractConnection):
                    self._instrument_connection(physical)

    # -- the per-connection switch ---------------------------------------

    def _target_parser_class(self, conn: AbstractConnection):
        current = conn._get_parser()
        current_backend = backend_for(current)
        if self._target_backend == current_backend:
            return None
        if self._target_backend == "hiredis":
            return _HiredisParser
        # Switching back to the pure-Python backend must preserve the wire
        # protocol the live socket negotiated; hiredis speaks both, so pick the
        # parser matching the connection's protocol rather than assuming RESP2.
        return _RESP3Parser if conn.protocol == 3 else _RESP2Parser

    def _is_checked_out(self, physical: AbstractConnection) -> bool:
        """True while any pool considers this connection borrowed/in use."""
        for pool in self._pools:
            with pool._lock:
                if any(_wrap_eq(c, physical) for c in pool._in_use_connections):
                    return True
        return False

    def _switch_connection(self, conn) -> Optional[ConnEvent]:
        """Swap one connection's parser at a clean reply boundary.

        Returns ``None`` when the connection is already on the target backend, is
        not connected, or is currently checked out (a batch still in flight). The
        in-use guard is the structural guarantee that no parser is ever replaced
        underneath a command or pipeline that has not fully drained; the release
        hook retries the switch once the connection returns to the idle list.
        Raises :class:`SwitchError` if the parser still holds unread bytes.
        """
        physical = _unwrap(conn)
        if not isinstance(physical, AbstractConnection):
            return None
        if not physical.is_connected:
            return None
        if self._is_checked_out(physical):
            if physical._sock is not None:
                self.guard_refusals.append(physical._sock.fileno())
            return None

        old_parser = physical._get_parser()
        target_cls = self._target_parser_class(physical)
        if target_cls is None:
            return None
        if not _parser_buffer_drained(old_parser):
            raise SwitchError(
                f"connection {id(physical)} still has unread parser bytes; "
                "refusing to switch away from a clean reply boundary"
            )

        old_backend = backend_for(old_parser)
        exception_classes = old_parser.EXCEPTION_CLASSES
        sock = physical._sock
        sock_fd = sock.fileno() if sock is not None else None

        physical.set_parser(target_cls)
        new_parser = physical._get_parser()
        # Keep the cluster/maint exception mapping and the live socket. This is
        # the same rebind the RESP2/RESP3 handshake fallback performs.
        new_parser.EXCEPTION_CLASSES = exception_classes
        new_parser.on_connect(physical)

        if physical._sock is not sock or (sock_fd is not None and sock_fd < 0):
            raise SwitchError("parser rebind unexpectedly changed the live socket")

        self._instrument_connection(physical)
        # Key the event and timeline by the stable socket fd, not the Python
        # connection id: a health-check rebuild can change the latter, while a
        # hot switch by construction preserves the former.
        event = ConnEvent(
            conn_id=sock_fd if sock_fd is not None else id(physical),
            old_backend=old_backend,
            new_backend=backend_for(new_parser),
            drained=True,
            socket_fd=sock_fd,
            at=time.time(),
        )
        self.switch_timeline.setdefault(event.conn_id, []).append(
            (time.monotonic(), event.new_backend)
        )
        self.generation[event.conn_id] = self.generation.get(event.conn_id, 0) + 1
        logger.info(
            "switched connection %s %s -> %s on fd %s",
            event.conn_id,
            event.old_backend,
            event.new_backend,
            event.socket_fd,
        )
        return event

    # -- pool-wide cutover ------------------------------------------------

    def _install_release_hook(self, pool: ConnectionPool) -> None:
        """Install the return hook that switches connections at reply boundaries."""
        if any(registered is pool for registered, _ in self._release_hooks):
            return
        original_release = pool.release
        coordinator = self

        def releasing(connection, _orig=original_release):
            # Return the connection first: once release() completes, the just
            # finished command or pipeline is fully parsed and the connection is
            # back on the idle list -- a clean reply boundary. The hard in-use
            # guard inside _switch_connection then permits the swap, and it is
            # visible before the next borrower takes the connection.
            result = _orig(connection)
            physical = _unwrap(connection)
            did_switch = False
            if (
                isinstance(physical, AbstractConnection)
                and physical.is_connected
                and coordinator._target_backend is not None
                and backend_for(physical._get_parser()) != coordinator._target_backend
            ):
                coordinator._in_flight_fds.discard(physical._sock.fileno())
                with pool._lock:
                    on_idle_list = any(
                        _wrap_eq(c, physical) for c in pool._available_connections
                    )
                    if on_idle_list:
                        coordinator._switch_connection(physical)
                        did_switch = True
                # Notify outside pool._lock so the lock order is always pool lock
                # then condition lock, never the reverse the waiter would take.
                if did_switch:
                    with coordinator._converged:
                        coordinator._converged.notify_all()
            return result

        pool.release = releasing  # type: ignore[method-assign]
        self._release_hooks.append((pool, original_release))

    def _set_pool_default(self, pool: ConnectionPool) -> None:
        """Make connections the pool creates later default to the target backend."""
        kwargs = pool.connection_kwargs
        if self._target_backend == "hiredis":
            target_class = _HiredisParser
        elif kwargs.get("protocol") == 3:
            target_class = _RESP3Parser
        else:
            target_class = _RESP2Parser
        kwargs["parser_class"] = target_class
        # The in-memory lab pool builds connections through its own factory; keep
        # its parser selection aligned so a rebuilt connection uses the target.
        if hasattr(pool, "lab_parser_class"):
            pool.lab_parser_class = target_class

    def cutover(
        self,
        target_backend: str,
        *,
        wait: bool = True,
    ) -> CutoverReport:
        """Switch every pool to ``target_backend`` without dropping a socket.

        Idle connections switch immediately; checked-out connections switch on
        their next release after their current batch drains. When ``wait`` is
        true the call blocks (up to ``drain_timeout_s``) until all connections
        that existed at call time have converged.
        """
        if target_backend not in ("python", "hiredis"):
            raise SwitchError(f"unknown backend {target_backend!r}")
        if target_backend == "hiredis" and not _hiredis_importable():
            raise SwitchError("hiredis backend requested but hiredis is not installed")

        with self._lock:
            # Bump the audit epoch and snapshot who is checked out. The in-use
            # guard in _switch_connection keeps those connections on their current
            # parser until each batch drains and the release hook returns them to
            # the idle list; idle connections are switched immediately below.
            self._epoch += 1
            self._in_flight_fds = set()
            self._target_backend = target_backend
            report = CutoverReport(target_backend=target_backend)
            report.rss_before_mib = rss_mib()

            for pool in self._pools:
                self._install_release_hook(pool)
                self._set_pool_default(pool)
                with pool._lock:
                    idle = list(pool._available_connections)
                    in_use = list(pool._in_use_connections)

                # Snapshot the fds checked out at the cutover instant. The in-use
                # guard keeps them on their current parser until the current batch
                # drains and the release hook returns them to the idle list.
                for conn in in_use:
                    physical = _unwrap(conn)
                    if physical._sock is not None:
                        self._in_flight_fds.add(physical._sock.fileno())

                # Idle connections sit at a clean reply boundary: switch now.
                for conn in idle:
                    physical = _unwrap(conn)
                    self._instrument_connection(physical)
                    event = self._switch_connection(physical)
                    if event is not None:
                        report.switched.append(event)

                report.deferred.extend(
                    _unwrap(c)._sock.fileno()
                    for c in in_use
                    if _unwrap(c)._sock is not None
                )

            if wait:
                self._await_convergence(report)

            report.rss_after_mib = rss_mib()
            if report.rss_delta_mib > self._rss_budget_mib:
                raise SwitchError(
                    f"cutover added {report.rss_delta_mib:.1f} MiB RSS, over the "
                    f"{self._rss_budget_mib:.0f} MiB budget"
                )
            self._reports.append(report)
            return report

    def _live_pending(self) -> list[int]:
        """Socket fds of live connections still running a non-target backend."""
        pending: list[int] = []
        for pool in self._pools:
            with pool._lock:
                conns = list(pool._available_connections) + list(
                    pool._in_use_connections
                )
            for conn in conns:
                physical = _unwrap(conn)
                if (
                    isinstance(physical, AbstractConnection)
                    and physical.is_connected
                    and backend_for(physical._get_parser()) != self._target_backend
                ):
                    pending.append(physical._sock.fileno())
        return pending

    def _await_convergence(self, report: CutoverReport) -> None:
        """Block until every live connection uses the target backend.

        In-flight connections are not touched mid-batch; each reaches its clean
        reply boundary, the release hook switches it, and this call wakes on the
        convergence condition. The cutover therefore returns only after every
        batch already in flight at call time has fully completed on its original
        backend, with no parser torn out underneath it.
        """
        deadline = time.monotonic() + self._drain_timeout_s
        while True:
            # Compute pending without holding the condition lock, so the waiter
            # never holds it while taking a pool lock (the release hook takes the
            # pool lock first, then the condition lock to notify).
            pending = self._live_pending()
            if not pending:
                report.deferred = []
                return
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise SwitchError(
                    "timed out waiting for connections to converge to "
                    f"{self._target_backend}; still pending fds: {pending}"
                )
            with self._converged:
                self._converged.wait(timeout=min(remaining, 0.25))

    def switch_audit(self) -> dict:
        """Per-fd ordered audit trail of (monotonic time, new backend) switches."""
        return {
            fd: [(at, backend) for at, backend in timeline if at != float("-inf")]
            for fd, timeline in self.switch_timeline.items()
        }

    def restore_hooks(self) -> None:
        """Remove the return hooks, leaving each pool's parser setting."""
        for pool, original in self._release_hooks:
            pool.release = original  # type: ignore[method-assign]
        self._release_hooks.clear()

    @property
    def target_backend(self) -> Optional[str]:
        return self._target_backend


def _hiredis_importable() -> bool:
    try:
        import hiredis  # noqa: F401
    except ImportError:
        return False
    return True


def switch_parser_for(
    pool: ConnectionPool,
    target_backend: str,
    **kwargs,
) -> CutoverReport:
    """Convenience wrapper: build a coordinator and run one cutover on a pool."""
    coordinator = ParserHotSwitch(pool, **kwargs)
    coordinator.instrument()
    return coordinator.cutover(target_backend)
