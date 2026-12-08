"""Build real redis-py pools wired to in-memory fake servers.

These helpers turn a :class:`FakeRedisServer` into fully constructed library
connections living in a normal :class:`~redis.connection.ConnectionPool`, so the
coordinator and the real client command/pipeline paths run unchanged. The only
thing bypassed is the TCP ``connect()`` syscall (forbidden in the sandbox); the
socket, the parser and every read/write call are the production objects.
"""

from __future__ import annotations

import hashlib
import threading
from typing import Optional

from redis.connection import Connection, ConnectionPool

from .fakeredis import FakeRedisServer


def attach_connection(
    server: FakeRedisServer,
    *,
    parser_class,
    protocol: Optional[int] = None,
    socket_timeout: float = 5.0,
    socket_read_size: int = 65536,
) -> Connection:
    """Construct a live Connection whose socket is the fake server's client end."""
    conn = Connection(
        host="lab",
        port=0,
        parser_class=parser_class,
        protocol=protocol,
        socket_timeout=socket_timeout,
        socket_connect_timeout=socket_timeout,
        socket_read_size=socket_read_size,
        health_check_interval=0,
    )
    # Hand the parser the already-open socketpair end and run the real parser
    # on_connect bind (SocketBuffer / hiredis Reader construction). No HELLO or
    # AUTH is needed because the fake server speaks raw RESP with no handshake.
    conn._sock = server.client_sock
    conn._sock.settimeout(socket_timeout)
    conn._parser.on_connect(conn)
    return conn


class LabConnectionPool(ConnectionPool):
    """A pool whose connections are always backed by in-memory fake servers.

    Overriding ``make_connection`` instead of only pre-loading the idle list
    means a connection the pool rebuilds after a health-check disconnect is
    still wired to a fresh socketpair, so the closed lab never falls through to a
    real TCP ``connect`` (forbidden in the sandbox). Every connection gets its
    own :class:`FakeRedisServer`, mirroring one physical server connection each.
    """

    def __init__(self, *args, server_factory, **kwargs) -> None:
        super().__init__(*args, **kwargs)
        self._server_factory = server_factory
        self.servers: list[FakeRedisServer] = []

    def make_connection(self):
        if self._created_connections >= self.max_connections:
            from redis.exceptions import MaxConnectionsError

            raise MaxConnectionsError("Too many connections")
        server = self._server_factory()
        self.servers.append(server)
        conn = attach_connection(
            server,
            parser_class=self.lab_parser_class,
            protocol=self.connection_kwargs.get("protocol"),
        )
        self._created_connections += 1
        return conn


def build_pool(
    servers: list[FakeRedisServer],
    *,
    parser_class,
    protocol: Optional[int] = None,
    large_size: int = 2 * 1024 * 1024,
) -> ConnectionPool:
    """Create a pool pre-populated with one live connection per fake server.

    The pool's connection factory produces equivalent fake-backed connections,
    so growth and reconnects stay inside the in-memory lab. All servers share the
    same value sizes so every connection returns byte-identical fixtures.
    """

    def server_factory() -> FakeRedisServer:
        return FakeRedisServer(large_size=large_size, nested_depth=4, nested_fan=3)

    pool = LabConnectionPool(
        connection_class=Connection,
        server_factory=server_factory,
        parser_class=parser_class,
        protocol=protocol,
        host="lab",
        port=0,
    )
    pool.lab_parser_class = parser_class
    for server in servers:
        conn = attach_connection(server, parser_class=parser_class, protocol=protocol)
        pool._available_connections.append(conn)
        pool._in_use_connections.discard(conn)
        pool._created_connections += 1
        pool.servers.append(server)
    return pool


class BusinessIdGenerator:
    """Monotonic, thread-safe business ids that are guaranteed unique."""

    def __init__(self, prefix: str = "biz") -> None:
        self._prefix = prefix
        self._counter = 0
        self._lock = threading.Lock()

    def next(self) -> str:
        with self._lock:
            self._counter += 1
            return f"{self._prefix}-{self._counter:08d}"


def digest_reply(reply) -> str:
    """Stable hash of a parsed reply, used to prove backend equivalence."""
    hasher = hashlib.sha256()

    def walk(value) -> None:
        if isinstance(value, (bytes, bytearray)):
            hasher.update(b"b:")
            hasher.update(bytes(value))
        elif isinstance(value, str):
            hasher.update(b"s:")
            hasher.update(value.encode())
        elif isinstance(value, int):
            hasher.update(b"i:")
            hasher.update(str(value).encode())
        elif value is None:
            hasher.update(b"n")
        elif isinstance(value, (list, tuple)):
            hasher.update(b"[")
            for item in value:
                walk(item)
            hasher.update(b"]")
        else:
            hasher.update(repr(value).encode())

    walk(reply)
    return hasher.update(b"end") or hasher.hexdigest()
