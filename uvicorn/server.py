from __future__ import annotations

import asyncio
import contextlib
import functools
import json
import logging
import os
import platform
import random
import signal
import socket
import sys
import threading
import time
from collections.abc import Generator, Sequence
from email.utils import formatdate
from pathlib import Path
from types import FrameType
from typing import TYPE_CHECKING, Any, TypeAlias

from uvicorn._ansi import style
from uvicorn._compat import asyncio_run
from uvicorn.config import STARTUP_FAILURE, Config

if TYPE_CHECKING:
    from uvicorn.protocols.http.auto_zttp_impl import AutoZttpProtocol
    from uvicorn.protocols.http.h11_impl import H11Protocol
    from uvicorn.protocols.http.httptools_impl import HttpToolsProtocol
    from uvicorn.protocols.http.zttp_h2_impl import ZttpH2Protocol
    from uvicorn.protocols.http.zttp_impl import ZttpProtocol
    from uvicorn.protocols.websockets.websockets_impl import WebSocketProtocol
    from uvicorn.protocols.websockets.websockets_sansio_impl import WebSocketsSansIOProtocol
    from uvicorn.protocols.websockets.wsproto_impl import WSProtocol

    Protocols: TypeAlias = (
        H11Protocol
        | HttpToolsProtocol
        | ZttpProtocol
        | ZttpH2Protocol
        | AutoZttpProtocol
        | WSProtocol
        | WebSocketProtocol
        | WebSocketsSansIOProtocol
    )

HANDLED_SIGNALS = (
    signal.SIGINT,  # Unix signal 2. Sent by Ctrl+C.
    signal.SIGTERM,  # Unix signal 15. Sent by `kill <pid>`.
)
if sys.platform == "win32":  # pragma: py-not-win32
    HANDLED_SIGNALS += (signal.SIGBREAK,)  # Windows signal 21. Sent by Ctrl+Break.

logger = logging.getLogger("uvicorn.error")

ADMISSION_LIMIT_DISABLED_TOKENS = frozenset({"off", "none", "disabled", "unlimited", "-"})


def parse_admission_limit(raw: str | bytes) -> int | None:
    """Parse a runtime admission-limit value read from a control file.

    A non-negative integer sets the maximum number of concurrently admitted
    HTTP request cycles. The tokens ``off``/``none``/``disabled``/
    ``unlimited``/``-`` remove the cap. Raises ``ValueError`` for anything
    else so callers can keep the previous value and log the bad input.
    """
    if isinstance(raw, bytes):
        raw = raw.decode("utf-8", errors="replace")
    text = raw.strip().lower()
    if text in ADMISSION_LIMIT_DISABLED_TOKENS:
        return None
    try:
        value = int(text, 10)
    except ValueError as exc:
        raise ValueError(f"invalid admission limit: {raw!r}") from exc
    if value < 0:
        raise ValueError(f"admission limit must be non-negative, got {value}")
    return value


class AdmissionGate:
    """Runtime-tunable gauge for HTTP request cycles admitted to the app.

    The gate counts only request/response cycles that have been admitted to
    the ASGI application. Idle keep-alive connections and upgraded WebSocket
    connections are deliberately not counted: they share the process but not
    the new-HTTP-request intake.

    The limit is read on every admission decision, so an operator can lower
    or raise it while the server keeps the same listening socket and PID.
    Cycles already admitted are never revoked; when the cap is lowered below
    the current gauge the gate simply stops admitting new cycles until the
    in-flight ones drain. All state lives on the event-loop thread, so no
    locking is required.
    """

    def __init__(self, limit: int | None = None) -> None:
        self._limit = self._coerce_limit(limit)
        self.active_requests = 0
        self.total_admitted = 0
        self.total_rejected = 0
        self.change_history: list[dict[str, Any]] = []
        self._rejections_in_window = 0
        self._last_rejection_log = 0.0

    @staticmethod
    def _coerce_limit(value: int | None) -> int | None:
        if value is None:
            return None
        if isinstance(value, bool) or not isinstance(value, int):
            raise TypeError("admission limit must be a non-negative integer or None")
        if value < 0:
            raise ValueError("admission limit must be non-negative")
        return value

    @property
    def limit(self) -> int | None:
        return self._limit

    def set_limit(self, limit: int | None, *, source: str = "api") -> dict[str, Any] | None:
        """Change the live cap. Returns the change event, or ``None`` if unchanged."""
        new_limit = self._coerce_limit(limit)
        if new_limit == self._limit:
            return None
        previous = self._limit
        event = {
            "seq": len(self.change_history) + 1,
            "time": time.time(),
            "monotonic": time.monotonic(),
            "source": source,
            "previous": previous,
            "limit": new_limit,
            "active": self.active_requests,
        }
        self._limit = new_limit
        self.change_history.append(event)
        logger.info(
            "HTTP admission limit changed via %s: %s -> %s (%d request cycle(s) already admitted)",
            source,
            "off" if previous is None else previous,
            "off" if new_limit is None else new_limit,
            self.active_requests,
        )
        return event

    def acquire(self) -> bool:
        """Try to admit one new HTTP request cycle.

        Returns ``True`` when a slot was taken (the caller must call
        :meth:`release` once the cycle finishes), ``False`` when the current
        cap is full and the request must be rejected immediately.
        """
        if self._limit is None:
            self.active_requests += 1
            self.total_admitted += 1
            return True
        if self.active_requests >= self._limit:
            self.total_rejected += 1
            self._rejections_in_window += 1
            return False
        self.active_requests += 1
        self.total_admitted += 1
        return True

    def release(self) -> None:
        """Return a slot after an admitted request cycle completed."""
        if self.active_requests > 0:
            self.active_requests -= 1

    def log_rejection_if_due(self, target_logger: logging.Logger) -> None:
        # Rejection storms must not flood the log or add latency to the hot
        # path; emit one summary per second with the windowed count.
        now = time.monotonic()
        if now - self._last_rejection_log < 1.0:
            return
        windowed = self._rejections_in_window
        self._rejections_in_window = 0
        self._last_rejection_log = now
        target_logger.warning(
            "HTTP admission cap reached: limit=%s active=%d; %d request(s) rejected in the last "
            "second (total rejected=%d)",
            "off" if self._limit is None else self._limit,
            self.active_requests,
            windowed,
            self.total_rejected,
        )

    def snapshot(self) -> dict[str, Any]:
        return {
            "wall_time": time.time(),
            "monotonic": time.monotonic(),
            "limit": self._limit,
            "active": self.active_requests,
            "admitted": self.total_admitted,
            "rejected": self.total_rejected,
            "changes": len(self.change_history),
        }


class ServerState:
    """
    Shared servers state that is available between all protocol instances.
    """

    def __init__(self, admission_limit: int | None = None) -> None:
        self.total_requests = 0
        self.connections: set[Protocols] = set()
        self.tasks: set[asyncio.Task[None]] = set()
        self.default_headers: list[tuple[bytes, bytes]] = []
        self.admission = AdmissionGate(admission_limit)


class Server:
    def __init__(self, config: Config) -> None:
        self.config = config
        self.server_state = ServerState(admission_limit=config.admission_limit)

        self.started = False
        self.should_exit = False
        self.force_exit = False
        self.last_notified = 0.0

        self._captured_signals: list[int] = []
        self._admission_control_task: asyncio.Task[None] | None = None

    @functools.cached_property
    def limit_max_requests(self) -> int | None:
        if self.config.limit_max_requests is None:
            return None
        return self.config.limit_max_requests + random.randint(0, self.config.limit_max_requests_jitter)

    def run(self, sockets: list[socket.socket] | None = None) -> None:
        return asyncio_run(self.serve(sockets=sockets), loop_factory=self.config.get_loop_factory())

    async def serve(self, sockets: list[socket.socket] | None = None) -> None:
        with self.capture_signals():
            await self._serve(sockets)

    async def _serve(self, sockets: list[socket.socket] | None = None) -> None:
        process_id = os.getpid()

        config = self.config
        if not config.loaded:
            config.load()

        self.lifespan = config.lifespan_class(config)

        message = "Started server process [%d]"
        color_message = "Started server process [" + style("%d", fg="cyan") + "]"
        logger.info(message, process_id, extra={"color_message": color_message})

        await self.startup(sockets=sockets)
        if not self.should_exit:
            await self.main_loop()
        if self.started:
            await self.shutdown(sockets=sockets)

            message = "Finished server process [%d]"
            color_message = "Finished server process [" + style("%d", fg="cyan") + "]"
            logger.info(message, process_id, extra={"color_message": color_message})

    async def startup(self, sockets: list[socket.socket] | None = None) -> None:
        await self.lifespan.startup()
        if self.lifespan.should_exit:
            sys.exit(STARTUP_FAILURE)

        config = self.config

        def create_protocol(
            _loop: asyncio.AbstractEventLoop | None = None,
        ) -> asyncio.Protocol:
            return config.http_protocol_class(  # type: ignore[call-arg]
                config=config,
                server_state=self.server_state,
                app_state=self.lifespan.state,
                _loop=_loop,
            )

        loop = asyncio.get_running_loop()

        listeners: Sequence[socket.SocketType]
        if sockets is not None:  # pragma: full coverage
            # Explicitly passed a list of open sockets.
            # We use this when the server is run from a Gunicorn worker.

            def _share_socket(
                sock: socket.SocketType,
            ) -> socket.SocketType:  # pragma py-not-win32
                # Windows requires the socket be explicitly shared across
                # multiple workers (processes).
                from socket import fromshare  # type: ignore[attr-defined]

                sock_data = sock.share(os.getpid())  # type: ignore[attr-defined]
                return fromshare(sock_data)

            self.servers: list[asyncio.base_events.Server] = []
            for sock in sockets:
                is_windows = platform.system() == "Windows"
                if config.workers > 1 and is_windows:  # pragma: py-not-win32
                    sock = _share_socket(sock)  # type: ignore[assignment]
                server = await loop.create_server(create_protocol, sock=sock, ssl=config.ssl, backlog=config.backlog)
                self.servers.append(server)
            listeners = sockets

        elif config.fd is not None:  # pragma: py-win32
            # Use an existing socket, from a file descriptor.
            sock = socket.fromfd(config.fd, socket.AF_UNIX, socket.SOCK_STREAM)
            server = await loop.create_server(create_protocol, sock=sock, ssl=config.ssl, backlog=config.backlog)
            assert server.sockets is not None  # mypy
            listeners = server.sockets
            self.servers = [server]

        elif config.uds is not None:  # pragma: py-win32
            # Create a socket using UNIX domain socket.
            uds_perms = 0o666
            if os.path.exists(config.uds):
                uds_perms = os.stat(config.uds).st_mode  # pragma: full coverage
            server = await loop.create_unix_server(
                create_protocol, path=config.uds, ssl=config.ssl, backlog=config.backlog
            )
            os.chmod(config.uds, uds_perms)
            assert server.sockets is not None  # mypy
            listeners = server.sockets
            self.servers = [server]

        else:
            # Standard case. Create a socket from a host/port pair.
            try:
                server = await loop.create_server(
                    create_protocol,
                    host=config.host,
                    port=config.port,
                    ssl=config.ssl,
                    backlog=config.backlog,
                )
            except OSError as exc:
                logger.error(exc)
                await self.lifespan.shutdown()
                sys.exit(STARTUP_FAILURE)

            assert server.sockets is not None
            listeners = server.sockets
            self.servers = [server]

        if sockets is None:
            self._log_started_message(listeners)
        else:
            # We're most likely running multiple workers, so a message has already been
            # logged by `config.bind_socket()`.
            pass  # pragma: full coverage

        self.started = True
        self._start_admission_controller()

    def _start_admission_controller(self) -> None:
        # The control file and the status timeline are the operational lever
        # and the observability surface for runtime admission changes. With
        # neither configured (and no status sampling) there is nothing to poll.
        config = self.config
        if config.admission_control_file is None and config.admission_status_file is None:
            return
        self._admission_control_task = asyncio.get_running_loop().create_task(
            self._admission_control_loop()
        )

    async def _admission_control_loop(self) -> None:
        """Poll the admission control file and append gauge samples.

        Runs on the event-loop thread, so the :class:`AdmissionGate` is mutated
        without synchronization. The control file is a tiny local file; a
        synchronous read every 0.2s keeps change propagation well below the
        scale of the overload response budget and leaves a clear
        openat/read trail in strace.
        """
        config = self.config
        gate = self.server_state.admission
        control_path = Path(config.admission_control_file) if config.admission_control_file else None
        status_path = Path(config.admission_status_file) if config.admission_status_file else None

        status_file = None
        if status_path is not None:
            status_path.parent.mkdir(parents=True, exist_ok=True)
            status_file = status_path.open("a", encoding="utf-8")

        last_sample_monotonic = 0.0
        last_invalid_raw: str | None = None
        try:
            while not self.should_exit:
                await asyncio.sleep(0.2)

                if control_path is not None:
                    try:
                        raw = control_path.read_text(encoding="utf-8")
                    except FileNotFoundError:
                        if last_invalid_raw is not None:
                            logger.warning(
                                "Admission control file %s is missing; keeping the current limit",
                                control_path,
                            )
                            last_invalid_raw = None
                    except OSError as exc:  # pragma: no cover - environment dependent
                        logger.warning("Cannot read admission control file %s: %s", control_path, exc)
                    else:
                        if raw != last_invalid_raw:
                            try:
                                value = parse_admission_limit(raw)
                            except ValueError as exc:
                                last_invalid_raw = raw
                                logger.warning(
                                    "Ignoring invalid admission limit in %s: %s", control_path, exc
                                )
                            else:
                                last_invalid_raw = None
                                gate.set_limit(value, source="control-file")

                if status_file is not None and time.monotonic() - last_sample_monotonic >= 0.5:
                    last_sample_monotonic = time.monotonic()
                    sample = gate.snapshot()
                    sample["pid"] = os.getpid()
                    sample["connections"] = len(self.server_state.connections)
                    sample["tasks"] = len(self.server_state.tasks)
                    status_file.write(json.dumps(sample, ensure_ascii=False) + "\n")
                    status_file.flush()
        except asyncio.CancelledError:
            raise
        finally:
            if status_file is not None:
                with contextlib.suppress(OSError):
                    status_file.close()

    def _log_started_message(self, listeners: Sequence[socket.SocketType]) -> None:
        config = self.config

        if config.fd is not None:  # pragma: py-win32
            sock = listeners[0]
            logger.info(
                "Uvicorn running on socket %s (Press CTRL+C to quit)",
                sock.getsockname(),
            )

        elif config.uds is not None:  # pragma: py-win32
            logger.info("Uvicorn running on unix socket %s (Press CTRL+C to quit)", config.uds)

        else:
            addr_format = "%s://%s:%d"
            host = "0.0.0.0" if config.host is None else config.host
            if ":" in host:
                # It's an IPv6 address.
                addr_format = "%s://[%s]:%d"

            port = config.port
            if port == 0:
                port = listeners[0].getsockname()[1]

            protocol_name = "https" if config.ssl else "http"
            message = f"Uvicorn running on {addr_format} (Press CTRL+C to quit)"
            color_message = "Uvicorn running on " + style(addr_format, bold=True) + " (Press CTRL+C to quit)"
            logger.info(
                message,
                protocol_name,
                host,
                port,
                extra={"color_message": color_message},
            )

    async def main_loop(self) -> None:
        counter = 0
        should_exit = await self.on_tick(counter)
        while not should_exit:
            counter += 1
            counter = counter % 864000
            await asyncio.sleep(0.1)
            should_exit = await self.on_tick(counter)

    async def on_tick(self, counter: int) -> bool:
        # Update the default headers, once per second.
        if counter % 10 == 0:
            current_time = time.time()
            current_date = formatdate(current_time, usegmt=True).encode()

            if self.config.date_header:
                date_header = [(b"date", current_date)]
            else:
                date_header = []

            self.server_state.default_headers = date_header + self.config.encoded_headers

            # Callback to `callback_notify` once every `timeout_notify` seconds.
            if self.config.callback_notify is not None:
                if current_time - self.last_notified > self.config.timeout_notify:  # pragma: full coverage
                    self.last_notified = current_time
                    await self.config.callback_notify()

        # Determine if we should exit.
        if self.should_exit:
            return True

        max_requests = self.limit_max_requests
        if max_requests is not None and self.server_state.total_requests >= max_requests:
            logger.info("Maximum request limit of %d exceeded. Terminating process.", max_requests)
            return True

        return False

    async def shutdown(self, sockets: list[socket.socket] | None = None) -> None:
        logger.info("Shutting down")

        if self._admission_control_task is not None:
            self._admission_control_task.cancel()
            with contextlib.suppress(asyncio.CancelledError, Exception):
                await self._admission_control_task
            self._admission_control_task = None

        # Stop accepting new connections.
        for server in self.servers:
            server.close()
        for sock in sockets or []:
            sock.close()  # pragma: full coverage

        # Request shutdown on all existing connections.
        for connection in list(self.server_state.connections):
            connection.shutdown()
        await asyncio.sleep(0.1)

        try:
            async with asyncio.timeout(self.config.timeout_graceful_shutdown):
                await self._wait_tasks_to_complete()
        except TimeoutError:
            logger.error(
                "Cancel %s running task(s), timeout graceful shutdown exceeded",
                len(self.server_state.tasks),
            )
            for t in self.server_state.tasks:
                t.cancel(msg="Task cancelled, timeout graceful shutdown exceeded")

        # Send the lifespan shutdown event, and wait for application shutdown.
        if not self.force_exit:
            await self.lifespan.shutdown()

    async def _wait_tasks_to_complete(self) -> None:
        # Wait for existing connections to finish sending responses.
        if self.server_state.connections and not self.force_exit:
            msg = "Waiting for connections to close. (CTRL+C to force quit)"
            logger.info(msg)
            while self.server_state.connections and not self.force_exit:
                await asyncio.sleep(0.1)

        # Wait for existing tasks to complete.
        if self.server_state.tasks and not self.force_exit:
            msg = "Waiting for background tasks to complete. (CTRL+C to force quit)"
            logger.info(msg)
            while self.server_state.tasks and not self.force_exit:
                await asyncio.sleep(0.1)

        for server in self.servers:
            await server.wait_closed()

    @contextlib.contextmanager
    def capture_signals(self) -> Generator[None, None, None]:
        # Signals can only be listened to from the main thread.
        if threading.current_thread() is not threading.main_thread():
            yield
            return
        # always use signal.signal, even if loop.add_signal_handler is available
        # this allows to restore previous signal handlers later on
        original_handlers = {sig: signal.signal(sig, self.handle_exit) for sig in HANDLED_SIGNALS}
        try:
            yield
        finally:
            for sig, handler in original_handlers.items():
                signal.signal(sig, handler)
        # If we did gracefully shut down due to a signal, try to
        # trigger the expected behaviour now; multiple signals would be
        # done LIFO, see https://stackoverflow.com/questions/48434964
        for captured_signal in reversed(self._captured_signals):
            signal.raise_signal(captured_signal)

    def handle_exit(self, sig: int, frame: FrameType | None) -> None:
        self._captured_signals.append(sig)
        if self.should_exit and sig == signal.SIGINT:
            self.force_exit = True  # pragma: full coverage
        else:
            self.should_exit = True
