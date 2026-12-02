"""Transport acceptance tests for the v2 proxy's two TLS stages.

The real ``SyncProxy`` / ``AsyncioProxy`` run against local transport
doubles.  Every protected stage performs a real ``ssl.SSLContext`` handshake
over an in-memory socketpair, so the client context identity, the certificate
common name and the SNI host name all come from the actual negotiation rather
than from the doubles' bookkeeping.  The SOCKS5 replies are byte-for-byte
identical in every case, so a swapped or ignored context can only be detected
by the handshake itself.
"""

from __future__ import annotations

import asyncio
import socket
import ssl
import threading
from dataclasses import dataclass, field
from typing import Any

import pytest
import trustme

from python_socks import ProxyType
from python_socks._errors import IncompleteReadError
from python_socks.async_.asyncio.v2 import Proxy as AsyncioProxy
from python_socks.async_.asyncio.v2 import _proxy as asyncio_proxy
from python_socks.async_.asyncio.v2._stream import AsyncioSocketStream
from python_socks.sync.v2 import Proxy as SyncProxy
from python_socks.sync.v2 import _proxy as sync_proxy
from python_socks.sync.v2._stream import SyncSocketStream

PROXY_HOST = "ip4.proxy.example.com"
TARGET_HOST = "ip4.target.example.com"
PROXY_PORT = 443
TARGET_PORT = 8080

AUTH_REQUEST = b"\x05\x01\x00"
AUTH_REPLY = b"\x05\x00"
SUCCESS_REPLY = b"\x05\x00\x00\x01\x7f\x00\x00\x01\x00\x50"
PAYLOAD = b"tunnel payload"
ATYP_IPV4 = 0x01
ATYP_IPV6 = 0x04
SOCKET_TIMEOUT = 15.0
CONNECT_REQUEST = b"\x05\x01\x00\x03\x16ip4.target.example.com\x1f\x90"
RESPONSE = b"HTTP/1.1 200 OK\r\n\r\n"


class Material:
    def __init__(self) -> None:
        self.proxy_ca = trustme.CA()
        self.target_ca = trustme.CA()
        self.rogue_ca = trustme.CA()
        self.proxy_cert = self.proxy_ca.issue_cert(PROXY_HOST)
        self.target_cert = self.target_ca.issue_cert(TARGET_HOST)
        self.rogue_cert = self.rogue_ca.issue_cert(TARGET_HOST)
        self.proxy_client = _client_context(self.proxy_ca)
        self.target_client = _client_context(self.target_ca)

    @staticmethod
    def server_context(cert: trustme.LeafCert) -> ssl.SSLContext:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        cert.configure_cert(ctx)
        return ctx


def _client_context(ca: trustme.CA) -> ssl.SSLContext:
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = True
    ctx.verify_mode = ssl.CERT_REQUIRED
    ca.configure_trust(ctx)
    return ctx


@pytest.fixture(scope="module")
def material() -> Material:
    return Material()


class _RawLayer:
    def __init__(self, sock: socket.socket) -> None:
        self.sock = sock

    def sendall(self, data: bytes) -> None:
        self.sock.sendall(data)

    def recv(self, n: int) -> bytes:
        return self.sock.recv(n)


class _TLSBIO:
    """One TLS layer on top of any byte transport."""

    def __init__(
        self,
        ctx: ssl.SSLContext,
        *,
        lower: Any,
        server_side: bool,
        server_hostname: str | None = None,
    ) -> None:
        self._incoming = ssl.MemoryBIO()
        self._outgoing = ssl.MemoryBIO()
        self._ssl = ctx.wrap_bio(
            self._incoming,
            self._outgoing,
            server_side=server_side,
            server_hostname=server_hostname,
        )
        self.lower = lower

    def _flush(self) -> None:
        data = self._outgoing.read()
        if data:
            self.lower.sendall(data)

    def _feed(self) -> None:
        data = self.lower.recv(16384)
        if data:
            self._incoming.write(data)
        else:
            self._incoming.write_eof()

    def do_handshake(self) -> None:
        while True:
            try:
                self._ssl.do_handshake()
            except ssl.SSLWantReadError:
                self._flush()
                self._feed()
                continue
            self._flush()
            return

    def sendall(self, data: bytes) -> None:
        while data:
            try:
                written = self._ssl.write(data)
            except ssl.SSLWantReadError:
                self._flush()
                self._feed()
                continue
            data = data[written:]
            self._flush()

    def recv(self, n: int) -> bytes:
        while True:
            try:
                data = self._ssl.read(n)
            except ssl.SSLWantReadError:
                self._flush()
                self._feed()
                continue
            self._flush()
            return data

    def peer_common_name(self) -> str:
        cert = self._ssl.getpeercert() or {}
        return str(cert["subject"][0][0][1])


def _recv_exact(layer: Any, n: int) -> bytes:
    data = bytearray()
    while len(data) < n:
        chunk = layer.recv(n - len(data))
        if not chunk:
            raise OSError("unexpected end of stream")
        data.extend(chunk)
    return bytes(data)


def _set_sni(ctx: ssl.SSLContext, seen: list[str | None]) -> None:
    def on_sni(
        sslobj: ssl.SSLSocket | ssl.SSLObject,  # noqa: ARG001
        server_name: str | None,
        sslctx: ssl.SSLSocket,  # noqa: ARG001
    ) -> None:
        seen.append(server_name)

    ctx.set_servername_callback(on_sni)


class _Server(threading.Thread):
    def __init__(  # noqa: PLR0913
        self,
        *,
        material: Material,
        sock: socket.socket,
        events: list[tuple[str, Any]],
        sni: list[str | None],
        proxy_tls: bool,
        target_tls: bool,
        reject_target: bool,
    ) -> None:
        super().__init__(daemon=True)
        self._material = material
        self._sock = sock
        self._events = events
        self._sni = sni
        self._proxy_tls = proxy_tls
        self._target_tls = target_tls
        self._reject_target = reject_target

    def _open_tls(self, cert: trustme.LeafCert, lower: Any) -> _TLSBIO:
        ctx = self._material.server_context(cert)
        _set_sni(ctx, self._sni)
        layer = _TLSBIO(ctx, lower=lower, server_side=True)
        layer.do_handshake()
        return layer

    def run(self) -> None:
        try:
            if self._proxy_tls:
                layer: Any = self._open_tls(
                    self._material.proxy_cert, _RawLayer(self._sock)
                )
                self._events.append(("server/proxy-sni", self._sni[-1]))
            else:
                layer = _RawLayer(self._sock)

            auth = self._read_auth(layer)
            self._events.append(("server/auth-methods", auth))
            layer.sendall(AUTH_REPLY)

            request = self._read_connect(layer)
            self._events.append(("server/connect-request", request))
            layer.sendall(SUCCESS_REPLY)

            if self._target_tls:
                cert = (
                    self._material.rogue_cert
                    if self._reject_target
                    else self._material.target_cert
                )
                layer = self._open_tls(cert, layer)
                self._events.append(("server/target-sni", self._sni[-1]))

            self._events.append(("server/payload", layer.recv(256)))
            layer.sendall(RESPONSE)
        except Exception as exc:
            self._events.append(("server/error", repr(exc)))

    @staticmethod
    def _read_auth(layer: Any) -> bytes:
        header = _recv_exact(layer, 2)
        return header + _recv_exact(layer, header[1])

    @staticmethod
    def _read_connect(layer: Any) -> bytes:
        header = _recv_exact(layer, 4)
        atyp = header[3]
        if atyp == ATYP_IPV4:
            rest = _recv_exact(layer, 6)
        elif atyp == ATYP_IPV6:
            rest = _recv_exact(layer, 18)
        else:
            length = _recv_exact(layer, 1)
            rest = length + _recv_exact(layer, length[0] + 2)
        return header + rest


class _SyncDouble(SyncSocketStream):
    def __init__(
        self,
        events: list[tuple[str, Any]],
        *,
        layer: Any,
        sock: socket.socket | None = None,
        parent: _SyncDouble | None = None,
    ) -> None:
        self.events = events
        self.layer = layer
        self.sock = sock
        self.closed = False
        self._parent = parent
        self.child: _SyncDouble | None = None

    def start_tls(self, hostname: str, ssl_context: ssl.SSLContext) -> Any:
        self.events.append(("client/start-tls", (hostname, ssl_context)))
        layer = _TLSBIO(
            ssl_context,
            lower=self.layer,
            server_side=False,
            server_hostname=hostname,
        )
        try:
            layer.do_handshake()
        except Exception as exc:
            self.events.append(
                ("client/handshake-error", (hostname, ssl_context, type(exc).__name__))
            )
            raise
        self.events.append(
            ("client/handshake", (hostname, ssl_context, layer.peer_common_name()))
        )
        self.child = _SyncDouble(self.events, layer=layer, parent=self)
        return self.child

    def write(self, data: bytes) -> None:
        self.events.append(("client/write", data))
        self.layer.sendall(data)

    def read(self, max_bytes: int = 0) -> bytes:
        return self.layer.recv(max_bytes)

    def read_exactly(self, n: int) -> bytes:
        self.events.append(("client/read-exactly", n))
        data = bytearray()
        while len(data) < n:
            chunk = self.layer.recv(n - len(data))
            if not chunk:
                raise IncompleteReadError("Connection closed unexpectedly")
            data.extend(chunk)
        return bytes(data)

    def close(self) -> None:
        if self.closed:
            return
        self.closed = True
        self.events.append(("client/close", self))
        if self._parent is not None:
            self._parent.close()
        elif self.sock is not None:
            self.sock.close()


class _AsyncDouble(AsyncioSocketStream):
    def __init__(
        self,
        events: list[tuple[str, Any]],
        *,
        layer: Any,
        sock: socket.socket | None = None,
        parent: _AsyncDouble | None = None,
    ) -> None:
        self.events = events
        self.layer = layer
        self.sock = sock
        self.closed = False
        self._parent = parent
        self.child: _AsyncDouble | None = None

    async def start_tls(
        self,
        hostname: str,
        ssl_context: ssl.SSLContext,
        ssl_handshake_timeout: float | None = None,
    ) -> Any:
        del ssl_handshake_timeout
        self.events.append(("client/start-tls", (hostname, ssl_context)))
        layer = _TLSBIO(
            ssl_context,
            lower=self.layer,
            server_side=False,
            server_hostname=hostname,
        )
        try:
            layer.do_handshake()
        except Exception as exc:
            self.events.append(
                ("client/handshake-error", (hostname, ssl_context, type(exc).__name__))
            )
            raise
        self.events.append(
            ("client/handshake", (hostname, ssl_context, layer.peer_common_name()))
        )
        self.child = _AsyncDouble(self.events, layer=layer, parent=self)
        return self.child

    async def write(self, data: bytes) -> None:
        self.events.append(("client/write", data))
        self.layer.sendall(data)

    async def read(self, max_bytes: int = 0) -> bytes:
        return self.layer.recv(max_bytes)

    async def read_exactly(self, n: int) -> bytes:
        self.events.append(("client/read-exactly", n))
        data = bytearray()
        while len(data) < n:
            chunk = self.layer.recv(n - len(data))
            if not chunk:
                raise IncompleteReadError("Connection closed unexpectedly")
            data.extend(chunk)
        return bytes(data)

    async def close(self) -> None:
        if self.closed:
            return
        self.closed = True
        self.events.append(("client/close", self))
        if self._parent is not None:
            await self._parent.close()
        elif self.sock is not None:
            self.sock.close()


@dataclass
class Record:
    events: list[tuple[str, Any]] = field(default_factory=list)
    sni: list[str | None] = field(default_factory=list)
    stream: Any = None
    error: BaseException | None = None
    root: Any = None

    def markers(self) -> list[str]:
        return [name for name, _ in self.events]

    def find(self, name: str) -> list[Any]:
        return [payload for entry, payload in self.events if entry == name]

    def exchanges(self) -> list[bytes]:
        return [payload for name, payload in self.events if name == "client/write"]


def _close_objects(record: Record) -> list[Any]:
    return record.find("client/close")


def _assert_single_close(record: Record, *streams: Any) -> None:
    closed = _close_objects(record)
    for stream in streams:
        assert closed.count(stream) == 1
    assert len(closed) == len(set(map(id, closed)))


def _assert_no_close_before_return(record: Record) -> None:
    markers = record.markers()
    assert "client/returned" in markers
    assert "client/close" not in markers[: markers.index("client/returned")]


def _run_sync(
    material: Material,
    monkeypatch: pytest.MonkeyPatch,
    *,
    proxy_ssl: ssl.SSLContext | None,
    dest_ssl: ssl.SSLContext | None,
    reject_target: bool = False,
) -> Record:
    record = Record()
    client_sock, server_sock = socket.socketpair()
    client_sock.settimeout(SOCKET_TIMEOUT)
    server_sock.settimeout(SOCKET_TIMEOUT)
    proxy = SyncProxy(ProxyType.SOCKS5, PROXY_HOST, PROXY_PORT, proxy_ssl=proxy_ssl)

    def connect_tcp(**kwargs: Any) -> _SyncDouble:
        record.events.append(("client/connect", (kwargs["host"], kwargs["port"])))
        record.root = _SyncDouble(
            record.events,
            layer=_RawLayer(client_sock),
            sock=client_sock,
        )
        return record.root

    monkeypatch.setattr(sync_proxy, "connect_tcp", connect_tcp)
    server = _Server(
        material=material,
        sock=server_sock,
        events=record.events,
        sni=record.sni,
        proxy_tls=proxy_ssl is not None,
        target_tls=dest_ssl is not None,
        reject_target=reject_target,
    )
    server.start()

    try:
        record.stream = proxy.connect(TARGET_HOST, TARGET_PORT, dest_ssl=dest_ssl)
        record.events.append(("client/returned", record.stream))
        record.stream.write(PAYLOAD)
        record.stream.read(1024)
        record.stream.close()
    except BaseException as exc:
        record.error = exc
    finally:
        client_sock.close()
        server.join(2)
        server_sock.close()
    return record


async def _run_async(
    material: Material,
    monkeypatch: pytest.MonkeyPatch,
    *,
    proxy_ssl: ssl.SSLContext | None,
    dest_ssl: ssl.SSLContext | None,
    reject_target: bool = False,
) -> Record:
    record = Record()
    client_sock, server_sock = socket.socketpair()
    client_sock.settimeout(SOCKET_TIMEOUT)
    server_sock.settimeout(SOCKET_TIMEOUT)
    proxy = AsyncioProxy(ProxyType.SOCKS5, PROXY_HOST, PROXY_PORT, proxy_ssl=proxy_ssl)

    async def connect_tcp(**kwargs: Any) -> _AsyncDouble:
        record.events.append(("client/connect", (kwargs["host"], kwargs["port"])))
        record.root = _AsyncDouble(
            record.events,
            layer=_RawLayer(client_sock),
            sock=client_sock,
        )
        return record.root

    monkeypatch.setattr(asyncio_proxy, "connect_tcp", connect_tcp)
    server = _Server(
        material=material,
        sock=server_sock,
        events=record.events,
        sni=record.sni,
        proxy_tls=proxy_ssl is not None,
        target_tls=dest_ssl is not None,
        reject_target=reject_target,
    )
    server.start()

    try:
        record.stream = await proxy.connect(TARGET_HOST, TARGET_PORT, dest_ssl=dest_ssl)
        record.events.append(("client/returned", record.stream))
        await record.stream.write(PAYLOAD)
        await record.stream.read(1024)
        await record.stream.close()
    except BaseException as exc:
        record.error = exc
    finally:
        client_sock.close()
        server.join(2)
        server_sock.close()
    return record


def _run(
    backend: str,
    material: Material,
    monkeypatch: pytest.MonkeyPatch,
    **kwargs: Any,
) -> Record:
    if backend == "sync":
        return _run_sync(material, monkeypatch, **kwargs)
    return asyncio.run(_run_async(material, monkeypatch, **kwargs))


BACKENDS = ("sync", "asyncio")


@pytest.mark.parametrize("backend", BACKENDS)
def test_normal_identity_uses_configured_contexts(
    backend: str,
    material: Material,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    record = _run(
        backend,
        material,
        monkeypatch,
        proxy_ssl=material.proxy_client,
        dest_ssl=material.target_client,
    )
    assert record.error is None
    assert record.events[0] == ("client/connect", (PROXY_HOST, PROXY_PORT))

    assert record.find("client/start-tls") == [
        (PROXY_HOST, material.proxy_client),
        (TARGET_HOST, material.target_client),
    ]
    assert record.find("client/handshake") == [
        (PROXY_HOST, material.proxy_client, PROXY_HOST),
        (TARGET_HOST, material.target_client, TARGET_HOST),
    ]
    assert record.sni == [PROXY_HOST, TARGET_HOST]
    assert record.find("server/target-sni") == [TARGET_HOST]
    assert record.find("server/payload") == [PAYLOAD]

    markers = record.markers()
    first = markers.index("client/start-tls")
    assert markers[first + 1] == "client/handshake"
    assert markers[first + 2] == "client/write"
    assert ("server/auth-methods", AUTH_REQUEST) in record.events
    assert ("server/connect-request", CONNECT_REQUEST) in record.events
    second = markers.index("client/start-tls", first + 1)
    assert second > markers.index("client/read-exactly", first)
    assert record.exchanges()[:2] == [AUTH_REQUEST, CONNECT_REQUEST]
    _assert_no_close_before_return(record)
    _assert_single_close(record, record.root, record.stream)


@pytest.mark.parametrize("backend", BACKENDS)
@pytest.mark.parametrize("single_stage", ("proxy", "target"))
def test_single_stage_still_honours_order(
    backend: str,
    single_stage: str,
    material: Material,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    proxy_ssl = material.proxy_client if single_stage == "proxy" else None
    dest_ssl = material.target_client if single_stage == "target" else None
    record = _run(
        backend,
        material,
        monkeypatch,
        proxy_ssl=proxy_ssl,
        dest_ssl=dest_ssl,
    )
    assert record.error is None

    expected = []
    if proxy_ssl is not None:
        expected.append((PROXY_HOST, proxy_ssl))
    if dest_ssl is not None:
        expected.append((TARGET_HOST, dest_ssl))
    assert record.find("client/start-tls") == expected
    assert record.sni == [hostname for hostname, _ in expected]
    _assert_single_close(record, record.root, record.stream)


@pytest.mark.parametrize("backend", BACKENDS)
@pytest.mark.parametrize("proxy_protected", (True, False))
def test_target_rejection_closes_bottom_stream(
    backend: str,
    proxy_protected: bool,
    material: Material,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    proxy_ssl = material.proxy_client if proxy_protected else None
    record = _run(
        backend,
        material,
        monkeypatch,
        proxy_ssl=proxy_ssl,
        dest_ssl=material.target_client,
        reject_target=True,
    )
    assert isinstance(record.error, ssl.SSLCertVerificationError)
    assert record.stream is None
    assert record.find("client/handshake-error") == [
        (TARGET_HOST, material.target_client, "SSLCertVerificationError")
    ]
    assert record.root is not None
    # With a protected proxy stage the target TLS layers on top of the proxy
    # stream; without one it replaces the root.  In both cases the stream that
    # owned the failed handshake must be closed exactly once.
    owner = record.root.child if record.root.child is not None else record.root
    _assert_single_close(record, owner)


@pytest.mark.parametrize("backend", BACKENDS)
def test_swapped_contexts_are_detected(
    backend: str,
    material: Material,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    record = _run(
        backend,
        material,
        monkeypatch,
        proxy_ssl=material.target_client,
        dest_ssl=material.proxy_client,
    )
    assert isinstance(record.error, ssl.SSLCertVerificationError)
    assert record.find("client/handshake") == []
    assert record.sni == [PROXY_HOST]


@pytest.mark.parametrize("backend", BACKENDS)
def test_rejected_target_then_fresh_single_stage_connection(
    backend: str,
    material: Material,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    first = _run(
        backend,
        material,
        monkeypatch,
        proxy_ssl=material.proxy_client,
        dest_ssl=material.target_client,
        reject_target=True,
    )
    assert isinstance(first.error, ssl.SSLCertVerificationError)

    second = _run(
        backend,
        material,
        monkeypatch,
        proxy_ssl=None,
        dest_ssl=material.target_client,
    )
    assert second.error is None
    assert second.find("client/start-tls") == [(TARGET_HOST, material.target_client)]
    assert second.find("server/proxy-sni") == []
    assert second.find("server/target-sni") == [TARGET_HOST]
    _assert_single_close(second, second.root, second.stream)
