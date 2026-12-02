"""Recording in-memory two-layer proxy harness for chain diagnostics.

The regression in ``tests/test_chain_diagnostics_v2.py`` must not bind
TCP ports (and must stay deterministic), so every proxy connection here
is a pair of in-memory byte endpoints backed by :class:`RecordingHandle`
objects.  Both proxy layers speak enough of the SOCKS5 protocol to drive
the real ``python_socks`` v2 sync/asyncio connect paths:

* the first layer is the ``forward`` hop (``hop-1``); it performs the
  SOCKS5 method exchange and either rejects the CONNECT or splices the
  stream into the second layer;
* the second layer is the caller-facing ``Proxy`` hop (``hop-2``); its
  scripted reply is a normal rejection, a parked negotiation (for
  cancellation) or a successful echo tunnel (for the retry).

Every client-visible stream records ``close`` invocations and every
underlying handle counts its own closes, which lets the tests verify
ownership and the exact number of handle closures.
"""

from __future__ import annotations

import asyncio
import socket
import threading
from collections import deque
from dataclasses import dataclass, field
from typing import Any

from python_socks._errors import IncompleteReadError

MEM_HOP1_HOST = "mem-hop1.invalid"
MEM_HOP2_HOST = "mem-hop2.invalid"
MEM_TARGET_HOST = "target.example"
MEM_HOP2_PORT = 1002
MEM_TARGET_PORT = 443

SOCKS5_VERSION = 0x05
SOCKS5_OK = 0x00
SOCKS5_CONNECTION_REFUSED = 0x05

ATYP_IPV4 = 0x01
ATYP_DOMAIN = 0x03
ATYP_IPV6 = 0x04


@dataclass
class RecordingHandle:
    """An underlying handle (fake socket/transport endpoint)."""

    name: str
    close_count: int = 0

    def close(self) -> None:
        self.close_count += 1


def build_socks5_reply(reply_code: int) -> bytes:
    """A minimal 10-byte SOCKS5 connect reply (IPv4 bound address)."""
    return bytes(
        (
            SOCKS5_VERSION,
            reply_code,
            0x00,  # RSV
            ATYP_IPV4,
            0,
            0,
            0,
            0,  # BND.ADDR 0.0.0.0
            0,
            0,  # BND.PORT 0
        )
    )


def _recv_exactly_sync(endpoint: SyncMemoryEndpoint, size: int) -> bytes:
    data = bytearray()
    while len(data) < size:
        chunk = endpoint.recv(size - len(data))
        if not chunk:
            raise IncompleteReadError("memory pipe closed before exact read")
        data.extend(chunk)
    return bytes(data)


def serve_socks5_methods_sync(endpoint: SyncMemoryEndpoint) -> None:
    header = _recv_exactly_sync(endpoint, 2)
    version, method_count = header[0], header[1]
    if version != SOCKS5_VERSION:
        raise IncompleteReadError("bad SOCKS5 version")
    _recv_exactly_sync(endpoint, method_count)
    # Offer "no authentication" in reply to the anonymous client offer.
    endpoint.sendall(bytes((SOCKS5_VERSION, SOCKS5_OK)))


def read_socks5_connect_sync(endpoint: SyncMemoryEndpoint) -> tuple[int, str, int]:
    header = _recv_exactly_sync(endpoint, 4)
    version, command, _rsv, atyp = header
    if version != SOCKS5_VERSION:
        raise IncompleteReadError("bad SOCKS5 version in connect request")
    if atyp == ATYP_IPV4:
        address = _recv_exactly_sync(endpoint, 4)
        host = socket.inet_ntoa(address)
    elif atyp == ATYP_IPV6:
        address = _recv_exactly_sync(endpoint, 16)
        host = socket.inet_ntop(socket.AF_INET6, address)
    elif atyp == ATYP_DOMAIN:
        length = _recv_exactly_sync(endpoint, 1)[0]
        host = _recv_exactly_sync(endpoint, length).decode("ascii")
    else:  # pragma: no cover - harness only emits known address types
        raise IncompleteReadError(f"unsupported address type {atyp:#x}")
    port = int.from_bytes(_recv_exactly_sync(endpoint, 2), "big")
    return command, host, port


@dataclass
class SyncHop2Script:
    """Script for one second-layer (hop-2) SOCKS5 session."""

    name: str
    outcome: str = "echo"  # "echo" (success) | "reject"
    reject_code: int = SOCKS5_CONNECTION_REFUSED
    reached: threading.Event = field(default_factory=threading.Event)


class SyncMemoryEndpoint:
    """Blocking in-memory byte endpoint with condition-variable buffering."""

    def __init__(
        self,
        name: str,
        handle: RecordingHandle,
        wait_timeout: float = 10.0,
    ) -> None:
        self.name = name
        self.handle = handle
        self._wait_timeout = wait_timeout
        self._peer: SyncMemoryEndpoint | None = None
        self._buffer = bytearray()
        self._condition = threading.Condition()
        self._eof = False
        self._close_forwarded = False

    def bind_peer(self, peer: SyncMemoryEndpoint) -> None:
        self._peer = peer

    def sendall(self, data: bytes) -> None:
        assert self._peer is not None
        with self._peer._condition:
            if self._peer._eof:
                raise BrokenPipeError(f"{self.name}: peer endpoint is closed")
            self._peer._buffer.extend(data)
            self._peer._condition.notify_all()

    def recv(self, max_bytes: int) -> bytes:
        with self._condition:
            while not self._buffer and not self._eof:
                self._condition.wait(timeout=self._wait_timeout)
                if not self._buffer and not self._eof:
                    raise TimeoutError(f"{self.name}: timed out waiting for bytes")
            if self._buffer:
                chunk = bytes(self._buffer[:max_bytes])
                del self._buffer[:max_bytes]
                return chunk
            return b""

    def close(self) -> None:
        with self._condition:
            self._eof = True
            self._condition.notify_all()
        if self._peer is not None:
            with self._peer._condition:
                self._peer._eof = True
                self._peer._condition.notify_all()
        if not self._close_forwarded:
            self._close_forwarded = True
            self.handle.close()


class RecordingSyncStream:
    """Client-side stream double returned by the patched ``connect_tcp``."""

    def __init__(self, endpoint: SyncMemoryEndpoint) -> None:
        self._endpoint = endpoint
        self.handle = endpoint.handle
        self.close_calls = 0

    @property
    def endpoint(self) -> SyncMemoryEndpoint:
        return self._endpoint

    def write(self, data: bytes) -> None:
        self._endpoint.sendall(data)

    def read(self, max_bytes: int = 65536) -> bytes:
        return self._endpoint.recv(max_bytes)

    def read_exactly(self, n: int) -> bytes:
        data = bytearray()
        while len(data) < n:
            packet = self._endpoint.recv(n - len(data))
            if not packet:
                raise IncompleteReadError("Connection closed unexpectedly")
            data.extend(packet)
        return bytes(data)

    def close(self) -> None:
        self.close_calls += 1
        self._endpoint.close()


class SyncMemoryChain:
    """Two-layer in-memory SOCKS5 chain driven by worker threads."""

    def __init__(self) -> None:
        self.handles: list[RecordingHandle] = []
        self.client_streams: list[RecordingSyncStream] = []
        self.connect_attempts: list[tuple[str, int]] = []
        self.hop2_scripts: deque[SyncHop2Script] = deque()
        self.hop1_mode: str = "tunnel"  # "tunnel" | "reject"
        self.hop1_reject_code: int = SOCKS5_CONNECTION_REFUSED
        self.fail_next_connect = False
        self.worker_threads: list[threading.Thread] = []

    def add_hop2_script(self, script: SyncHop2Script) -> None:
        self.hop2_scripts.append(script)

    def install(self, monkeypatch: Any) -> None:
        import python_socks.sync.v2._proxy as proxy_module

        monkeypatch.setattr(proxy_module, "connect_tcp", self.connect_tcp)

    def connect_tcp(
        self,
        host: str,
        port: int,
        timeout: float | None = None,
        local_addr: tuple[str, int] | None = None,  # noqa: ARG002
    ) -> RecordingSyncStream:
        self.connect_attempts.append((host, port))
        if self.fail_next_connect:
            self.fail_next_connect = False
            failed_handle = RecordingHandle(f"tcp-fail:{host}:{port}")
            self.handles.append(failed_handle)
            # socket.create_connection closes the socket when connect fails.
            failed_handle.close()
            raise OSError(111, "Connection refused")

        client_handle = RecordingHandle(f"client:{host}:{port}")
        server_handle = RecordingHandle(f"hop1-server:{host}:{port}")
        self.handles.extend((client_handle, server_handle))
        # The real connect_tcp hands back a socket whose timeout applies to
        # later reads; apply the requested timeout to the client endpoint.
        client_endpoint = SyncMemoryEndpoint(
            f"client:{host}:{port}",
            client_handle,
            wait_timeout=timeout if timeout is not None else 10.0,
        )
        server_endpoint = SyncMemoryEndpoint(
            f"hop1-server:{host}:{port}",
            server_handle,
        )
        client_endpoint.bind_peer(server_endpoint)
        server_endpoint.bind_peer(client_endpoint)

        stream = RecordingSyncStream(client_endpoint)
        self.client_streams.append(stream)

        thread = threading.Thread(
            target=self._hop1_serve,
            args=(server_endpoint,),
            name=f"mem-hop1:{host}:{port}",
            daemon=True,
        )
        thread.start()
        self.worker_threads.append(thread)
        return stream

    def _pipe(
        self, name_a: str, name_b: str
    ) -> tuple[SyncMemoryEndpoint, SyncMemoryEndpoint]:
        handle_a = RecordingHandle(name_a)
        handle_b = RecordingHandle(name_b)
        self.handles.extend((handle_a, handle_b))
        endpoint_a = SyncMemoryEndpoint(name_a, handle_a)
        endpoint_b = SyncMemoryEndpoint(name_b, handle_b)
        endpoint_a.bind_peer(endpoint_b)
        endpoint_b.bind_peer(endpoint_a)
        return endpoint_a, endpoint_b

    def _hop1_serve(self, endpoint: SyncMemoryEndpoint) -> None:
        try:
            serve_socks5_methods_sync(endpoint)
            _command, target_host, target_port = read_socks5_connect_sync(endpoint)
            if self.hop1_mode == "reject":
                endpoint.sendall(build_socks5_reply(self.hop1_reject_code))
                return

            # The first hop accepts the CONNECT to the second proxy and
            # grants the tunnel before splicing the two byte streams.
            endpoint.sendall(build_socks5_reply(SOCKS5_OK))

            tunnel_a, tunnel_b = self._pipe("hop1-tunnel:a", "hop2-server:b")
            if self.hop2_scripts:
                script = self.hop2_scripts.popleft()
            else:
                script = SyncHop2Script(name="default-success", outcome="echo")

            hop2_thread = threading.Thread(
                target=self._hop2_serve,
                args=(tunnel_b, script),
                name=f"mem-hop2:{script.name}",
                daemon=True,
            )
            hop2_thread.start()
            self.worker_threads.append(hop2_thread)
            self._splice(endpoint, tunnel_a)
        except IncompleteReadError:
            pass
        except OSError:
            pass
        finally:
            endpoint.close()

    def _hop2_serve(
        self,
        endpoint: SyncMemoryEndpoint,
        script: SyncHop2Script,
    ) -> None:
        try:
            serve_socks5_methods_sync(endpoint)
            _command, _host, _port = read_socks5_connect_sync(endpoint)
            script.reached.set()

            if script.outcome == "park":
                # Never send a reply; the client times out waiting.
                threading.Event().wait()
                return

            if script.outcome == "reject":
                endpoint.sendall(build_socks5_reply(script.reject_code))
                return

            endpoint.sendall(build_socks5_reply(SOCKS5_OK))
            while True:
                chunk = endpoint.recv(65536)
                if not chunk:
                    break
                endpoint.sendall(chunk)
        except IncompleteReadError:
            pass
        except OSError:
            pass
        finally:
            endpoint.close()

    @staticmethod
    def _pump(src: SyncMemoryEndpoint, dst: SyncMemoryEndpoint) -> None:
        try:
            while True:
                chunk = src.recv(65536)
                if not chunk:
                    break
                dst.sendall(chunk)
        except (IncompleteReadError, OSError, TimeoutError):
            pass
        finally:
            dst.close()

    def _splice(
        self,
        first: SyncMemoryEndpoint,
        second: SyncMemoryEndpoint,
    ) -> None:
        pump_thread = threading.Thread(
            target=self._pump,
            args=(first, second),
            name="mem-splice:a->b",
            daemon=True,
        )
        pump_thread.start()
        self._pump(second, first)
        pump_thread.join(timeout=10)

    def join_workers(self, timeout: float = 5) -> None:
        for thread in self.worker_threads:
            thread.join(timeout=timeout)


@dataclass
class AsyncHop2Script:
    """Script for one asyncio second-layer (hop-2) SOCKS5 session."""

    name: str
    outcome: str = "echo"  # "echo" | "reject" | "gate_reject" | "park"
    reject_code: int = SOCKS5_CONNECTION_REFUSED
    reached: asyncio.Event = field(default_factory=asyncio.Event)
    gate: asyncio.Event | None = None


class AsyncMemoryEndpoint:
    """Async in-memory byte endpoint with condition-variable buffering."""

    def __init__(self, name: str, handle: RecordingHandle) -> None:
        self.name = name
        self.handle = handle
        self._peer: AsyncMemoryEndpoint | None = None
        self._buffer = bytearray()
        self._condition = asyncio.Condition()
        self._eof = False
        self._close_forwarded = False

    def bind_peer(self, peer: AsyncMemoryEndpoint) -> None:
        self._peer = peer

    async def sendall(self, data: bytes) -> None:
        assert self._peer is not None
        async with self._peer._condition:
            if self._peer._eof:
                raise BrokenPipeError(f"{self.name}: peer endpoint is closed")
            self._peer._buffer.extend(data)
            self._peer._condition.notify_all()

    async def recv_exactly(self, size: int) -> bytes:
        async with self._condition:
            while len(self._buffer) < size and not self._eof:
                await self._condition.wait()
            if len(self._buffer) < size:
                raise IncompleteReadError("memory pipe closed before exact read")
            data = bytes(self._buffer[:size])
            del self._buffer[:size]
            return data

    async def recv_some(self) -> bytes:
        async with self._condition:
            while not self._buffer and not self._eof:
                await self._condition.wait()
            if self._buffer:
                data = bytes(self._buffer)
                self._buffer.clear()
                return data
            return b""

    async def close(self) -> None:
        async with self._condition:
            self._eof = True
            self._condition.notify_all()
        if self._peer is not None:
            async with self._peer._condition:
                self._peer._eof = True
                self._peer._condition.notify_all()
        if not self._close_forwarded:
            self._close_forwarded = True
            self.handle.close()


class RecordingAsyncStream:
    """Client-side async stream double returned by patched connect_tcp."""

    def __init__(self, endpoint: AsyncMemoryEndpoint) -> None:
        self._endpoint = endpoint
        self.handle = endpoint.handle
        self.close_calls = 0

    @property
    def endpoint(self) -> AsyncMemoryEndpoint:
        return self._endpoint

    async def write(self, data: bytes) -> None:
        await self._endpoint.sendall(data)

    async def read(self, max_bytes: int = 65536) -> bytes:  # noqa: ARG002
        return await self._endpoint.recv_some()

    async def read_exactly(self, n: int) -> bytes:
        return await self._endpoint.recv_exactly(n)

    async def close(self) -> None:
        self.close_calls += 1
        await self._endpoint.close()


class AsyncMemoryChain:
    """Two-layer in-memory SOCKS5 chain driven by asyncio tasks."""

    def __init__(self) -> None:
        self.handles: list[RecordingHandle] = []
        self.client_streams: list[RecordingAsyncStream] = []
        self.connect_attempts: list[tuple[str, int]] = []
        self.scripts: asyncio.Queue[AsyncHop2Script] = asyncio.Queue()
        self.hop1_mode: str = "tunnel"  # "tunnel" | "reject"
        self.hop1_reject_code: int = SOCKS5_CONNECTION_REFUSED
        self.fail_next_connect = False
        self.endpoints: list[AsyncMemoryEndpoint] = []
        self._tasks: set = set()

    def add_script(self, script: AsyncHop2Script) -> None:
        self.scripts.put_nowait(script)

    def install(self, monkeypatch: Any) -> None:
        import python_socks.async_.asyncio.v2._proxy as proxy_module

        monkeypatch.setattr(proxy_module, "connect_tcp", self.connect_tcp)

    def _spawn(self, coroutine: Any) -> asyncio.Task[Any]:
        task = asyncio.create_task(coroutine)
        self._tasks.add(task)
        task.add_done_callback(self._tasks.discard)
        return task

    async def connect_tcp(
        self,
        host: str,
        port: int,
        loop: Any = None,  # noqa: ARG002
        local_addr: tuple[str, int] | None = None,  # noqa: ARG002
    ) -> RecordingAsyncStream:
        self.connect_attempts.append((host, port))
        if self.fail_next_connect:
            self.fail_next_connect = False
            failed_handle = RecordingHandle(f"tcp-fail:{host}:{port}")
            self.handles.append(failed_handle)
            failed_handle.close()
            raise OSError(111, "Connection refused")

        client_handle = RecordingHandle(f"client:{host}:{port}")
        server_handle = RecordingHandle(f"hop1-server:{host}:{port}")
        self.handles.extend((client_handle, server_handle))
        client_endpoint = AsyncMemoryEndpoint(f"client:{host}:{port}", client_handle)
        server_endpoint = AsyncMemoryEndpoint(
            f"hop1-server:{host}:{port}", server_handle
        )
        client_endpoint.bind_peer(server_endpoint)
        server_endpoint.bind_peer(client_endpoint)
        self.endpoints.extend((client_endpoint, server_endpoint))

        stream = RecordingAsyncStream(client_endpoint)
        self.client_streams.append(stream)
        self._spawn(self._hop1_serve(server_endpoint))
        return stream

    def _pipe(
        self,
        name_a: str,
        name_b: str,
    ) -> tuple[AsyncMemoryEndpoint, AsyncMemoryEndpoint]:
        handle_a = RecordingHandle(name_a)
        handle_b = RecordingHandle(name_b)
        self.handles.extend((handle_a, handle_b))
        endpoint_a = AsyncMemoryEndpoint(name_a, handle_a)
        endpoint_b = AsyncMemoryEndpoint(name_b, handle_b)
        endpoint_a.bind_peer(endpoint_b)
        endpoint_b.bind_peer(endpoint_a)
        self.endpoints.extend((endpoint_a, endpoint_b))
        return endpoint_a, endpoint_b

    async def _hop1_serve(self, endpoint: AsyncMemoryEndpoint) -> None:
        try:
            await self._serve_methods(endpoint)
            _command, target_host, target_port = await self._read_connect(endpoint)
            if self.hop1_mode == "reject":
                await endpoint.sendall(build_socks5_reply(self.hop1_reject_code))
                return

            # The first hop accepts the CONNECT to the second proxy and
            # grants the tunnel before splicing the two byte streams.
            await endpoint.sendall(build_socks5_reply(SOCKS5_OK))

            tunnel_a, tunnel_b = self._pipe("hop1-tunnel:a", "hop2-server:b")
            script = await self.scripts.get()
            self._spawn(self._hop2_serve(tunnel_b, script))
            await self._splice(endpoint, tunnel_a)
        except IncompleteReadError:
            pass
        except OSError:
            pass
        finally:
            await endpoint.close()

    async def _hop2_serve(
        self,
        endpoint: AsyncMemoryEndpoint,
        script: AsyncHop2Script,
    ) -> None:
        try:
            await self._serve_methods(endpoint)
            _command, _host, _port = await self._read_connect(endpoint)
            script.reached.set()

            if script.outcome == "reject":
                await endpoint.sendall(build_socks5_reply(script.reject_code))
                return
            if script.outcome == "gate_reject":
                assert script.gate is not None
                await script.gate.wait()
                await endpoint.sendall(build_socks5_reply(script.reject_code))
                return
            if script.outcome == "park":
                await asyncio.Event().wait()
                return

            await endpoint.sendall(build_socks5_reply(SOCKS5_OK))
            while True:
                chunk = await endpoint.recv_some()
                if not chunk:
                    break
                await endpoint.sendall(chunk)
        except IncompleteReadError:
            pass
        except OSError:
            pass
        finally:
            await endpoint.close()

    @staticmethod
    async def _serve_methods(endpoint: AsyncMemoryEndpoint) -> None:
        header = await endpoint.recv_exactly(2)
        version, method_count = header[0], header[1]
        if version != SOCKS5_VERSION:
            raise IncompleteReadError("bad SOCKS5 version")
        await endpoint.recv_exactly(method_count)
        await endpoint.sendall(bytes((SOCKS5_VERSION, SOCKS5_OK)))

    @staticmethod
    async def _read_connect(endpoint: AsyncMemoryEndpoint) -> tuple[int, str, int]:
        header = await endpoint.recv_exactly(4)
        version, command, _rsv, atyp = header
        if version != SOCKS5_VERSION:
            raise IncompleteReadError("bad SOCKS5 version in connect request")
        if atyp == ATYP_IPV4:
            address = await endpoint.recv_exactly(4)
            host = socket.inet_ntoa(address)
        elif atyp == ATYP_IPV6:
            address = await endpoint.recv_exactly(16)
            host = socket.inet_ntop(socket.AF_INET6, address)
        elif atyp == ATYP_DOMAIN:
            length = (await endpoint.recv_exactly(1))[0]
            host = (await endpoint.recv_exactly(length)).decode("ascii")
        else:  # pragma: no cover - harness only emits known address types
            raise IncompleteReadError(f"unsupported address type {atyp:#x}")
        port = int.from_bytes(await endpoint.recv_exactly(2), "big")
        return command, host, port

    @staticmethod
    async def _pump(src: AsyncMemoryEndpoint, dst: AsyncMemoryEndpoint) -> None:
        try:
            while True:
                chunk = await src.recv_some()
                if not chunk:
                    break
                await dst.sendall(chunk)
        except (IncompleteReadError, OSError):
            pass
        finally:
            await dst.close()

    async def _splice(
        self,
        first: AsyncMemoryEndpoint,
        second: AsyncMemoryEndpoint,
    ) -> None:
        pump_a = self._spawn(self._pump(first, second))
        pump_b = self._spawn(self._pump(second, first))
        await asyncio.gather(pump_a, pump_b, return_exceptions=True)

    async def aclose(self) -> None:
        for task in list(self._tasks):
            task.cancel()
        if self._tasks:
            await asyncio.gather(*self._tasks, return_exceptions=True)
        for endpoint in self.endpoints:
            await endpoint.close()
