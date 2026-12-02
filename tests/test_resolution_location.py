from __future__ import annotations

import socket
import threading
from collections.abc import Callable, Iterator
from dataclasses import dataclass, field

import pytest

from python_socks._abc import AsyncResolver, SyncResolver
from python_socks._connectors.factory_sync import create_connector
from python_socks._resolution import (
    ResolutionLocation,
    ResolutionPlan,
    plan_resolution,
)
from python_socks._types import ProxyType
from python_socks.async_.anyio import Proxy as AnyioProxy
from python_socks.sync import Proxy as SyncProxy

NAME_A = "alpha.internal.example"
NAME_B = "beta.internal.example"
NAME_C = "gamma.internal.example"
DIRECT_IP = "203.0.113.10"

LOCAL_ADDR_A = "10.10.0.1"
LOCAL_ADDR_B = "10.10.0.2"
PROXY_IP_A = "198.18.0.1"
PROXY_IP_B = "198.18.0.2"


@dataclass
class ResolverLog:
    calls: list[tuple[str, int, int]] = field(default_factory=list)


class RecordingSyncResolver(SyncResolver):
    def __init__(self, log: ResolverLog, table: dict[str, str]) -> None:
        self._log = log
        self._table = table

    def resolve(
        self,
        host: str,
        port: int = 0,
        family: socket.AddressFamily = socket.AF_UNSPEC,
    ) -> tuple[socket.AddressFamily, str]:
        self._log.calls.append((host, port, int(family)))
        address = self._table[host]
        return socket.AF_INET, address


class RecordingAsyncResolver(AsyncResolver):
    def __init__(self, log: ResolverLog, table: dict[str, str]) -> None:
        self._log = log
        self._table = table

    async def resolve(
        self,
        host: str,
        port: int = 0,
        family: socket.AddressFamily = socket.AF_UNSPEC,
    ) -> tuple[socket.AddressFamily, str]:
        self._log.calls.append((host, port, int(family)))
        address = self._table[host]
        return socket.AF_INET, address


class FakeSocksStream:
    """In-memory stream that answers the SOCKS server side of a request."""

    def __init__(self, replies: list[bytes]) -> None:
        self.written: list[bytes] = []
        self._replies = replies

    def write(self, data: bytes) -> None:
        self.written.append(data)

    def read_exactly(self, n: int) -> bytes:
        while self._replies:
            data = self._replies[0][:n]
            self._replies[0] = self._replies[0][n:]
            if data:
                return data
            self._replies.pop(0)
        return b""

    def read(self, max_bytes: int = 65536) -> bytes:  # noqa: ARG002
        if not self._replies:
            return b""
        data, self._replies = self._replies[0], []
        return data

    def close(self) -> None:
        pass


def _delivered_target(socks5_request: bytes) -> tuple[bool, str]:
    atyp = socks5_request[3]
    if atyp == 1:
        return False, socket.inet_ntop(socket.AF_INET, socks5_request[4:8])
    if atyp == 4:
        return False, socket.inet_ntop(socket.AF_INET6, socks5_request[4:20])
    if atyp == 3:
        length = socks5_request[4]
        return True, socks5_request[5 : 5 + length].decode("idna")
    raise AssertionError(f"unexpected address type: {atyp}")


@dataclass
class DeliveredRequest:
    proxy_label: str
    target: str
    port: int
    is_domain: bool


@dataclass
class MemoryProxyLog:
    delivered: list[DeliveredRequest] = field(default_factory=list)
    connections: list[str] = field(default_factory=list)


class MemorySocks5Proxy:
    """Tiny SOCKS5 CONNECT server that only records what the client delivers."""

    def __init__(self, label: str, log: MemoryProxyLog) -> None:
        self.label = label
        self._log = log
        self._sock = self._open_listener()
        self.port: int = self._sock.getsockname()[1]
        self._stop = threading.Event()
        self._fail_before_command = False
        self._fail_before_reply = False
        self._thread = threading.Thread(target=self._serve, daemon=True)

    def _open_listener(self) -> socket.socket:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        try:
            sock.bind(("127.0.0.1", 0))
            sock.listen(10)
        except OSError:  # pragma: no cover - sandbox without local binding
            sock.close()
            raise
        return sock

    def start(self) -> None:
        self._thread.start()

    def fail_before_command(self) -> None:
        """Accept the TCP connection, then close before any proxy command."""
        self._fail_before_command = True

    def fail_before_reply(self) -> None:
        """Switch to closing after the handshake, before receiving CONNECT."""
        self._fail_before_reply = True

    def stop(self) -> None:
        self._stop.set()
        try:
            self._sock.close()
        except OSError:
            pass
        self._thread.join(timeout=2)

    def _serve(self) -> None:
        while not self._stop.is_set():
            try:
                conn, _addr = self._sock.accept()
            except OSError:
                return
            self._log.connections.append(self.label)
            try:
                self._handle(conn)
            except (ConnectionError, OSError):
                pass
            finally:
                conn.close()

    def _handle(self, conn: socket.socket) -> None:
        conn.settimeout(2)
        if self._fail_before_command:
            return

        header = self._recv_exactly(conn, 2)
        methods = self._recv_exactly(conn, header[1])
        conn.sendall(b"\x05\x00")
        assert methods in (b"\x00", b"\x02")

        if self._fail_before_reply:
            self._recv_exactly(conn, 1)  # consume the CONNECT version byte
            return

        head = self._recv_exactly(conn, 4)
        if head[0] != 5:
            return
        atyp = head[3]
        if atyp == 1:
            raw = self._recv_exactly(conn, 4)
            host = socket.inet_ntop(socket.AF_INET, raw)
            is_domain = False
        elif atyp == 4:
            raw = self._recv_exactly(conn, 16)
            host = socket.inet_ntop(socket.AF_INET6, raw)
            is_domain = False
        elif atyp == 3:
            length = self._recv_exactly(conn, 1)[0]
            host = self._recv_exactly(conn, length).decode("idna")
            is_domain = True
        else:
            return

        port = int.from_bytes(self._recv_exactly(conn, 2), "big")
        self._log.delivered.append(
            DeliveredRequest(
                proxy_label=self.label,
                target=host,
                port=port,
                is_domain=is_domain,
            )
        )
        conn.sendall(b"\x05\x00\x00\x01" + b"\x00\x00\x00\x00" + b"\x00\x00")

    @staticmethod
    def _recv_exactly(conn: socket.socket, n: int) -> bytes:
        data = bytearray()
        while len(data) < n:
            chunk = conn.recv(n - len(data))
            if not chunk:
                raise ConnectionError("peer closed")
            data.extend(chunk)
        return bytes(data)


@pytest.fixture
def proxy_pair() -> Iterator[tuple[MemorySocks5Proxy, MemorySocks5Proxy]]:
    log = MemoryProxyLog()
    try:
        primary = MemorySocks5Proxy("primary", log)
        backup = MemorySocks5Proxy("backup", log)
    except OSError as exc:  # pragma: no cover - sandbox without local binding
        pytest.skip(f"local socket binding unavailable: {exc}")
    primary.start()
    backup.start()
    try:
        yield primary, backup
    finally:
        primary.stop()
        backup.stop()


def _socks5_connector_roundtrip(
    *,
    rdns: bool | None,
    resolve_locally: bool | None,
    resolver_log: ResolverLog,
    table: dict[str, str],
    host: str = NAME_A,
) -> tuple[bool, str, ResolutionPlan]:
    connector = create_connector(
        ProxyType.SOCKS5,
        None,
        None,
        rdns,
        RecordingSyncResolver(resolver_log, table),
    )
    stream = FakeSocksStream(
        [
            b"\x05\x00",
            b"\x05\x00\x00\x01\x00\x00\x00\x00\x00\x00",
        ]
    )
    plan = plan_resolution(ProxyType.SOCKS5, host, rdns, resolve_locally)
    connector.connect(stream, host, 80, resolution=plan)
    is_domain, target = _delivered_target(stream.written[-1])
    return is_domain, target, plan


def _sync_proxy(
    server: MemorySocks5Proxy,
    *,
    rdns: bool | None = None,
    resolve_locally: bool | None = None,
    resolver_log: ResolverLog | None = None,
    table: dict[str, str] | None = None,
    on_resolution: Callable[[ResolutionPlan], None] | None = None,
) -> SyncProxy:
    proxy = SyncProxy(
        ProxyType.SOCKS5,
        "127.0.0.1",
        server.port,
        rdns=rdns,
        resolve_locally=resolve_locally,
        on_resolution=on_resolution,
    )
    if resolver_log is not None and table is not None:
        proxy._resolver = RecordingSyncResolver(resolver_log, table)  # noqa: SLF001
    return proxy


def _anyio_proxy(
    server: MemorySocks5Proxy,
    *,
    rdns: bool | None = None,
    resolve_locally: bool | None = None,
    resolver_log: ResolverLog | None = None,
    table: dict[str, str] | None = None,
    on_resolution: Callable[[ResolutionPlan], None] | None = None,
) -> AnyioProxy:
    proxy = AnyioProxy(
        ProxyType.SOCKS5,
        "127.0.0.1",
        server.port,
        rdns=rdns,
        resolve_locally=resolve_locally,
        on_resolution=on_resolution,
    )
    if resolver_log is not None and table is not None:
        proxy._resolver = RecordingAsyncResolver(resolver_log, table)  # noqa: SLF001
    return proxy


def test_legacy_rdns_defaults_are_unchanged() -> None:
    assert plan_resolution(ProxyType.SOCKS5, NAME_A, None).location == (
        ResolutionLocation.PROXY
    )
    assert plan_resolution(ProxyType.SOCKS5, NAME_A, rdns=True).location == (
        ResolutionLocation.PROXY
    )
    assert plan_resolution(ProxyType.SOCKS5, NAME_A, rdns=False).location == (
        ResolutionLocation.LOCAL
    )
    assert plan_resolution(ProxyType.SOCKS4, NAME_A, None).location == (
        ResolutionLocation.LOCAL
    )
    assert plan_resolution(ProxyType.SOCKS4, NAME_A, rdns=True).location == (
        ResolutionLocation.PROXY
    )
    assert plan_resolution(ProxyType.HTTP, NAME_A, None).location == (
        ResolutionLocation.PROXY
    )
    assert (
        plan_resolution(ProxyType.SOCKS5, DIRECT_IP, rdns=False).location
        == ResolutionLocation.IP
    )


def test_resolve_locally_false_overrides_legacy_local_rdns() -> None:
    plan = plan_resolution(
        ProxyType.SOCKS5,
        NAME_A,
        rdns=False,
        resolve_locally=False,
    )
    assert plan.location == ResolutionLocation.PROXY
    assert plan.local_dns_allowed is False

    plan = plan_resolution(
        ProxyType.SOCKS4,
        NAME_A,
        rdns=None,
        resolve_locally=False,
    )
    assert plan.location == ResolutionLocation.PROXY


def test_connector_delivers_local_ip_when_rdns_false() -> None:
    resolver_log = ResolverLog()
    is_domain, target, plan = _socks5_connector_roundtrip(
        rdns=False,
        resolve_locally=None,
        resolver_log=resolver_log,
        table={NAME_A: LOCAL_ADDR_A},
    )
    assert [call[0] for call in resolver_log.calls] == [NAME_A]
    assert plan.location == ResolutionLocation.LOCAL
    assert is_domain is False
    assert target == LOCAL_ADDR_A


def test_connector_leaves_name_when_local_dns_forbidden() -> None:
    resolver_log = ResolverLog()
    is_domain, target, plan = _socks5_connector_roundtrip(
        rdns=False,
        resolve_locally=False,
        resolver_log=resolver_log,
        table={NAME_A: LOCAL_ADDR_A},
    )
    assert resolver_log.calls == []
    assert plan.location == ResolutionLocation.PROXY
    assert is_domain is True
    assert target == NAME_A


def test_connector_leaves_name_under_legacy_rdns_true() -> None:
    resolver_log = ResolverLog()
    is_domain, target, plan = _socks5_connector_roundtrip(
        rdns=True,
        resolve_locally=None,
        resolver_log=resolver_log,
        table={NAME_A: LOCAL_ADDR_A},
    )
    assert resolver_log.calls == []
    assert plan.location == ResolutionLocation.PROXY
    assert is_domain is True
    assert target == NAME_A


def test_connector_direct_ip_is_delivered_unchanged() -> None:
    resolver_log = ResolverLog()
    is_domain, target, plan = _socks5_connector_roundtrip(
        rdns=False,
        resolve_locally=False,
        resolver_log=resolver_log,
        table={},
        host=DIRECT_IP,
    )
    assert resolver_log.calls == []
    assert plan.location == ResolutionLocation.IP
    assert is_domain is False
    assert target == DIRECT_IP


def test_sync_interleaved_names_ip_and_fallback(
    proxy_pair: tuple[MemorySocks5Proxy, MemorySocks5Proxy],
) -> None:
    primary, _backup = proxy_pair
    resolver_log = ResolverLog()
    table = {NAME_A: LOCAL_ADDR_A, NAME_B: LOCAL_ADDR_B}
    plans: list[ResolutionPlan] = []

    proxy = _sync_proxy(
        primary,
        rdns=False,
        resolver_log=resolver_log,
        table=table,
        on_resolution=plans.append,
    )
    proxy.connect(dest_host=NAME_A, dest_port=80)
    proxy.connect(dest_host=DIRECT_IP, dest_port=80)
    proxy.connect(dest_host=NAME_B, dest_port=80)

    assert [plan.location for plan in plans] == [
        ResolutionLocation.LOCAL,
        ResolutionLocation.IP,
        ResolutionLocation.LOCAL,
    ]
    assert [call[0] for call in resolver_log.calls] == [NAME_A, NAME_B]
    assert [request.target for request in primary.delivered] == [
        LOCAL_ADDR_A,
        DIRECT_IP,
        LOCAL_ADDR_B,
    ]


def test_sync_resolver_not_called_when_local_dns_forbidden(
    proxy_pair: tuple[MemorySocks5Proxy, MemorySocks5Proxy],
) -> None:
    primary, _backup = proxy_pair
    resolver_log = ResolverLog()
    table = {NAME_A: LOCAL_ADDR_A}
    plans: list[ResolutionPlan] = []

    proxy = _sync_proxy(
        primary,
        rdns=False,
        resolve_locally=False,
        resolver_log=resolver_log,
        table=table,
        on_resolution=plans.append,
    )
    proxy.connect(dest_host=NAME_A, dest_port=80)

    assert resolver_log.calls == []
    assert plans[0].location == ResolutionLocation.PROXY
    assert primary.delivered[0].target == NAME_A
    assert primary.delivered[0].is_domain is True


def test_sync_fallback_keeps_current_connection_rule(
    proxy_pair: tuple[MemorySocks5Proxy, MemorySocks5Proxy],
) -> None:
    primary, backup = proxy_pair
    primary.fail_before_reply()

    primary_log = ResolverLog()
    backup_log = ResolverLog()
    backup_table = {NAME_B: LOCAL_ADDR_B, NAME_C: LOCAL_ADDR_A}

    # The failing attempt forbids local DNS, so the resolver must stay unused
    # even though the proxy closes before returning a CONNECT reply.
    failing_proxy = _sync_proxy(
        primary,
        rdns=False,
        resolve_locally=False,
        resolver_log=primary_log,
        table={NAME_B: LOCAL_ADDR_B},
    )
    with pytest.raises(Exception):  # noqa: B017
        failing_proxy.connect(dest_host=NAME_B, dest_port=80)

    assert primary_log.calls == []
    assert primary.delivered == []

    # The next attempt has its own connection rule and resolves locally.
    local_proxy = _sync_proxy(
        backup,
        rdns=False,
        resolver_log=backup_log,
        table=backup_table,
    )
    local_proxy.connect(dest_host=NAME_B, dest_port=80)
    assert [call[0] for call in backup_log.calls] == [NAME_B]
    assert backup.delivered[0].target == LOCAL_ADDR_B

    # A second connection on the same backup proxy that explicitly forbids
    # local DNS delivers the name itself and never reuses the earlier result.
    forbidden_log = ResolverLog()
    forbidden_proxy = _sync_proxy(
        backup,
        rdns=False,
        resolve_locally=False,
        resolver_log=forbidden_log,
        table=backup_table,
    )
    forbidden_proxy.connect(dest_host=NAME_C, dest_port=80)
    assert forbidden_log.calls == []
    assert backup.delivered[-1].target == NAME_C
    assert backup.delivered[-1].is_domain is True


@pytest.mark.anyio
async def test_anyio_interleaved_names_ip_and_fallback(
    proxy_pair: tuple[MemorySocks5Proxy, MemorySocks5Proxy],
) -> None:
    primary, backup = proxy_pair
    resolver_log = ResolverLog()
    table = {NAME_A: LOCAL_ADDR_A, NAME_B: LOCAL_ADDR_B}
    plans: list[ResolutionPlan] = []

    proxy = _anyio_proxy(
        primary,
        rdns=False,
        resolver_log=resolver_log,
        table=table,
        on_resolution=plans.append,
    )
    stream = await proxy.connect(dest_host=NAME_A, dest_port=80)
    await stream.aclose()
    stream = await proxy.connect(dest_host=DIRECT_IP, dest_port=80)
    await stream.aclose()
    stream = await proxy.connect(dest_host=NAME_B, dest_port=80)
    await stream.aclose()

    assert [plan.location for plan in plans] == [
        ResolutionLocation.LOCAL,
        ResolutionLocation.IP,
        ResolutionLocation.LOCAL,
    ]
    assert [call[0] for call in resolver_log.calls] == [NAME_A, NAME_B]
    assert [request.target for request in primary.delivered] == [
        LOCAL_ADDR_A,
        DIRECT_IP,
        LOCAL_ADDR_B,
    ]

    primary.fail_before_reply()
    forbidden_log = ResolverLog()
    forbidden = _anyio_proxy(
        primary,
        rdns=False,
        resolve_locally=False,
        resolver_log=forbidden_log,
        table={NAME_A: LOCAL_ADDR_A},
    )
    with pytest.raises(Exception):  # noqa: B017
        await forbidden.connect(dest_host=NAME_A, dest_port=80)
    assert forbidden_log.calls == []

    backup_log = ResolverLog()
    backup_proxy = _anyio_proxy(
        backup,
        rdns=False,
        resolver_log=backup_log,
        table={NAME_B: LOCAL_ADDR_B},
    )
    stream = await backup_proxy.connect(dest_host=NAME_B, dest_port=80)
    await stream.aclose()

    assert [call[0] for call in backup_log.calls] == [NAME_B]
    assert backup.delivered[0].target == LOCAL_ADDR_B

    explicit_log = ResolverLog()
    explicit_proxy = _anyio_proxy(
        backup,
        rdns=False,
        resolve_locally=False,
        resolver_log=explicit_log,
        table={NAME_A: LOCAL_ADDR_A},
    )
    stream = await explicit_proxy.connect(dest_host=NAME_A, dest_port=80)
    await stream.aclose()

    assert explicit_log.calls == []
    assert backup.delivered[-1].target == NAME_A
    assert backup.delivered[-1].is_domain is True


@pytest.mark.anyio
async def test_anyio_forbidden_local_dns_does_not_touch_real_resolver(
    proxy_pair: tuple[MemorySocks5Proxy, MemorySocks5Proxy],
) -> None:
    primary, _backup = proxy_pair
    resolver_log = ResolverLog()
    table = {NAME_A: LOCAL_ADDR_A}

    proxy = _anyio_proxy(
        primary,
        rdns=False,
        resolve_locally=False,
        resolver_log=resolver_log,
        table=table,
    )
    stream = await proxy.connect(dest_host=NAME_A, dest_port=80)
    await stream.aclose()

    assert resolver_log.calls == []
    assert primary.delivered[0].target == NAME_A
    assert primary.delivered[0].is_domain is True


def test_per_connect_override_does_not_change_stored_policy(
    proxy_pair: tuple[MemorySocks5Proxy, MemorySocks5Proxy],
) -> None:
    primary, _backup = proxy_pair
    resolver_log = ResolverLog()
    table = {NAME_A: LOCAL_ADDR_A}

    proxy = _sync_proxy(
        primary,
        rdns=False,
        resolve_locally=False,
        resolver_log=resolver_log,
        table=table,
    )
    proxy.connect(dest_host=NAME_A, dest_port=80, resolve_locally=True)

    assert [call[0] for call in resolver_log.calls] == [NAME_A]
    assert primary.delivered[0].target == LOCAL_ADDR_A


def test_socks4_legacy_local_default_still_calls_resolver() -> None:
    assert plan_resolution(ProxyType.SOCKS4, NAME_A, None).location == (
        ResolutionLocation.LOCAL
    )
    assert (
        plan_resolution(
            ProxyType.SOCKS4,
            NAME_A,
            None,
            resolve_locally=False,
        ).location
        == ResolutionLocation.PROXY
    )
