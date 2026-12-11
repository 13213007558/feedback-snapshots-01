"""Runtime-managed Prometheus metrics listener generations.

The stock server starts a single metrics listener for the process lifetime.
This module adds a small registry that can bring up additional listener
generations (a new monitoring address while the previous one keeps serving)
and withdraw a non-current generation: its listening socket stops accepting
new connections immediately while scrape connections already accepted are
allowed to finish (bounded by the Rust generation drain and a per-connection
maximum age so a stuck receiver cannot pin a generation forever).

The manager is transport-agnostic: it drives the Rust ``MetricsExporter`` and is
used by both the multiprocess CLI server and the embedded server. An optional
JSON-lines Unix control socket lets a real CLI process be driven without an
in-process Python API.
"""

from __future__ import annotations

import contextlib
import json
import socket
import socketserver
import threading
import time
from collections import namedtuple
from pathlib import Path
from typing import Any

from .._granian import MetricsAggregator, MetricsExporter, WorkerSignal
from ..log import logger
from ..net import SocketSpec


try:  # Newer native extension exposes drainable per-generation stats.
    from .._granian import MetricsEndpointStats

    _HAS_DRAIN_STATS = True
except ImportError:  # pragma: no cover - initial-commit prebuilt extension
    MetricsEndpointStats = None  # type: ignore[assignment]
    _HAS_DRAIN_STATS = False


MetricsReceipt = namedtuple(
    'MetricsReceipt',
    [
        'generation',
        'address',
        'port',
        'state',
        'fd',
        'accepted',
        'active',
        'completed',
        'drainable',
    ],
)


class MetricsGeneration:
    """One metrics listen address with its own exporter thread and lifecycle."""

    def __init__(
        self,
        manager: MetricsManager,
        generation: int,
        address: str,
        port: int,
        drain_timeout: float,
        connection_max_age: float,
    ):
        self.manager = manager
        self.generation = generation
        self.address = address
        self.port = port
        self.drain_timeout = drain_timeout
        self.connection_max_age = connection_max_age
        self.signal = WorkerSignal()
        # Binding happens here, on the caller thread: an in-use address raises
        # before any generation is registered by the manager.
        self.holder = SocketSpec(address, port, 128).build()
        self.state = 'active'
        self.withdrawn_at: float | None = None
        self.drained_at: float | None = None
        self._stats: Any = None

        if _HAS_DRAIN_STATS:
            self._stats = MetricsEndpointStats()
            manager.exporter.serve_generation(
                self.holder,
                self.signal,
                self._stats,
                drain_timeout,
                connection_max_age,
            )
            self.drainable = True
        else:  # Compatibility path for the seed extension: no drain tracking.
            manager.exporter.run(self.holder, self.signal)
            self.drainable = False

    def receipt(self) -> MetricsReceipt:
        if self._stats is not None:
            return MetricsReceipt(
                self.generation,
                self.address,
                self.port,
                self.state,
                self._stats.listener_fd(),
                self._stats.accepted(),
                self._stats.active(),
                self._stats.completed(),
                self.drainable,
            )
        return MetricsReceipt(
            self.generation,
            self.address,
            self.port,
            self.state,
            None,
            None,
            None,
            None,
            self.drainable,
        )

    def withdraw(self) -> MetricsReceipt:
        """Signal the accept loop to stop; in-flight scrapes keep running."""
        if self.state in ('draining', 'drained', 'stopped'):
            return self.receipt()
        self.state = 'draining'
        self.withdrawn_at = time.monotonic()
        try:
            self.signal.set()
        except Exception:
            # A failed signal must not block the withdrawal receipt.
            logger.exception('Unable to signal metrics generation %s', self.generation)
        if not self.drainable:
            # The legacy exporter tears its runtime down with the accept loop.
            self.state = 'stopped'
        return self.receipt()

    def wait_drained(self, timeout: float = 5.0) -> bool:
        deadline = time.monotonic() + max(0.0, timeout)
        if self._stats is not None:
            while time.monotonic() < deadline:
                if self._stats.drained():
                    self.state = 'drained'
                    self.drained_at = time.monotonic()
                    return True
                time.sleep(0.01)
            return bool(self._stats.drained())
        time.sleep(min(0.2, max(0.0, timeout)))
        self.state = 'drained'
        self.drained_at = time.monotonic()
        return True

    def close(self) -> None:
        self.withdraw()
        self.wait_drained(self.drain_timeout + 1.0)


class MetricsManager:
    """Registry of concurrent metrics listener generations."""

    def __init__(
        self,
        aggregator: MetricsAggregator,
        *,
        drain_timeout: float = 3.0,
        connection_max_age: float = 30.0,
    ):
        self._aggregator = aggregator
        # One exporter object is safe to share: it only holds the aggregator and
        # every generation gets its own Rust thread/runtime/signal.
        self.exporter = MetricsExporter(aggregator)
        self._generations: dict[int, MetricsGeneration] = {}
        self._current: int | None = None
        self._next_generation = 0
        self._lock = threading.RLock()
        self.drain_timeout = drain_timeout
        self.connection_max_age = connection_max_age
        self._control_server: _ThreadingUnixControlServer | None = None
        self._control_thread: threading.Thread | None = None
        self._control_path: str | None = None

    def start(self, address: str, port: int) -> MetricsReceipt:
        with self._lock:
            self._next_generation += 1
            generation = MetricsGeneration(
                self,
                self._next_generation,
                address,
                int(port),
                self.drain_timeout,
                self.connection_max_age,
            )
            self._generations[generation.generation] = generation
            self._current = generation.generation
            logger.info(
                'Metrics listener generation %s on %s:%s (drainable=%s)',
                generation.generation,
                address,
                port,
                generation.drainable,
            )
            return generation.receipt()

    def switch(self, address: str | None = None, port: int | None = None) -> MetricsReceipt:
        """Bring up a new current address; previous generations keep serving."""
        with self._lock:
            current = self._generations.get(self._current) if self._current is not None else None
            bind_address = (
                str(address) if address is not None else (current.address if current is not None else '127.0.0.1')
            )
            bind_port = int(port) if port is not None else (current.port if current is not None else 9090)
            return self.start(bind_address, bind_port)

    def _select(
        self,
        generation: int | None = None,
        address: str | None = None,
        port: int | None = None,
    ) -> MetricsGeneration | None:
        if generation is not None:
            return self._generations.get(int(generation))
        matches = [
            item
            for item in self._generations.values()
            if (address is None or item.address == str(address)) and (port is None or item.port == int(port))
        ]
        return matches[-1] if matches else None

    def withdraw(
        self,
        generation: int | None = None,
        address: str | None = None,
        port: int | None = None,
    ) -> MetricsReceipt:
        """Withdraw a non-current (or any explicitly selected) address."""
        with self._lock:
            target = self._select(generation, address, port)
            if target is None:
                raise KeyError(
                    f'no metrics generation matches generation={generation} ' f'address={address} port={port}'
                )
            receipt = target.withdraw()
            if self._current == target.generation:
                self._current = None
            return receipt

    def status(self) -> dict[str, Any]:
        with self._lock:
            return {
                'current': self._current,
                'drainable': _HAS_DRAIN_STATS,
                'generations': [item.receipt()._asdict() for item in self._generations.values()],
            }

    def wait_drained(self, timeout: float = 5.0, generation: int | None = None) -> bool:
        with self._lock:
            if generation is not None:
                targets = [self._generations[int(generation)]] if int(generation) in self._generations else []
            else:
                targets = list(self._generations.values())
        deadline = time.monotonic() + max(0.0, timeout)
        all_drained = True
        for target in targets:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                all_drained = False
                continue
            if not target.wait_drained(remaining):
                all_drained = False
        return all_drained

    def start_control(self, path: str | Path) -> str:
        self.stop_control()
        control_path = str(path)
        with contextlib.suppress(FileNotFoundError):
            Path(control_path).unlink()
        server = _ThreadingUnixControlServer(control_path, self)
        thread = threading.Thread(
            target=server.serve_forever,
            name='granian-metrics-control',
            daemon=True,
        )
        thread.start()
        self._control_server = server
        self._control_thread = thread
        self._control_path = control_path
        logger.info('Metrics control socket listening at unix:%s', control_path)
        return control_path

    def stop_control(self) -> None:
        server = self._control_server
        if server is None:
            return
        try:
            server.shutdown()
            server.server_close()
        except Exception:
            logger.debug('Metrics control server close failed', exc_info=True)
        with contextlib.suppress(OSError):
            if self._control_path:
                Path(self._control_path).unlink()
        self._control_server = None
        self._control_thread = None
        self._control_path = None

    def shutdown(self) -> None:
        self.stop_control()
        with self._lock:
            generations = list(self._generations.values())
        for generation in generations:
            # Shutdown must complete even if one generation hangs.
            with contextlib.suppress(Exception):
                generation.close()
        with self._lock:
            self._current = None


class _ControlHandler(socketserver.StreamRequestHandler):
    def handle(self) -> None:
        manager: MetricsManager = self.server.manager  # type: ignore[attr-defined]
        for raw_line in self.rfile:
            line = raw_line.strip()
            if not line:
                continue
            try:
                request = json.loads(line.decode('utf-8'))
                operation = request.get('op')
                if operation == 'ping':
                    payload: dict[str, Any] = {'ok': True, 'pong': True}
                elif operation == 'status':
                    payload = {'ok': True, 'status': manager.status()}
                elif operation == 'switch':
                    receipt = manager.switch(request.get('address'), request.get('port'))
                    payload = {'ok': True, 'receipt': receipt._asdict()}
                elif operation == 'withdraw':
                    receipt = manager.withdraw(
                        generation=request.get('generation'),
                        address=request.get('address'),
                        port=request.get('port'),
                    )
                    payload = {'ok': True, 'receipt': receipt._asdict()}
                elif operation == 'drain':
                    payload = {
                        'ok': True,
                        'drained': manager.wait_drained(float(request.get('timeout', 5))),
                    }
                else:
                    payload = {'ok': False, 'error': f'unknown operation: {operation!r}'}
            except Exception as exc:
                # Report control errors over the socket instead of dropping the line.
                payload = {'ok': False, 'error': f'{type(exc).__name__}: {exc}'}
            try:
                self.wfile.write(json.dumps(payload).encode('utf-8') + b'\n')
                self.wfile.flush()
            except OSError:
                break


class _ThreadingUnixControlServer(socketserver.ThreadingMixIn, socketserver.UnixStreamServer):
    daemon_threads = True
    allow_reuse_address = True

    def __init__(self, path: str, manager: MetricsManager):
        self.manager = manager
        super().__init__(path, _ControlHandler)


def control_call(path: str | Path, request: dict[str, Any], timeout: float = 5.0) -> dict[str, Any]:
    """Send one JSON-lines control request to a MetricsManager control socket."""
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as sock:
        sock.settimeout(timeout)
        sock.connect(str(path))
        sock.sendall(json.dumps(request).encode('utf-8') + b'\n')
        buffer = b''
        while b'\n' not in buffer:
            chunk = sock.recv(65536)
            if not chunk:
                break
            buffer += chunk
    return json.loads(buffer.split(b'\n', 1)[0].decode('utf-8'))
