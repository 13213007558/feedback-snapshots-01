"""A minimal, in-memory RESP server over a socketpair.

The sandbox forbids binding a TCP port, so end-to-end verification drives a real
:class:`socket.socketpair`: a background thread plays the Redis server on one
end, and a real library :class:`~redis.connection.Connection` is attached to the
other end. Every byte still crosses a kernel socket and goes through the real
parser read path (``recv`` / ``recv_into``), so this exercises exactly the code a
hot-switch touches, without any network privilege.

It implements just enough of RESP2/RESP3 to serve the scenarios the cutover has
to prove equivalent: large binary bulk strings, deeply nested arrays, pipelines,
and short PING/ECHO requests.
"""

from __future__ import annotations

import socket
import threading


def _resp_bulk(payload: bytes) -> bytes:
    return b"$%d\r\n%s\r\n" % (len(payload), payload)


def _resp_int(value: int) -> bytes:
    return b":%d\r\n" % value


def _resp_array(parts: list[bytes]) -> bytes:
    return b"*%d\r\n" % len(parts) + b"".join(parts)


def _nested(depth: int, fan: int) -> bytes:
    """Build a RESP array nested ``depth`` levels, ``fan`` leaves per inner node."""
    if depth == 0:
        return _resp_array([_resp_bulk(b"leaf-%d" % depth) for _ in range(fan)])
    inner = _nested(depth - 1, fan)
    return _resp_array([inner for _ in range(fan)])


def _nested_value(depth: int, fan: int):
    if depth == 0:
        return [b"leaf-0" for _ in range(fan)]
    return [_nested_value(depth - 1, fan) for _ in range(fan)]


class FakeRedisServer:
    """One half of a socketpair answering RESP commands on a worker thread."""

    def __init__(self, *, large_size: int = 2 * 1024 * 1024,
                 nested_depth: int = 4, nested_fan: int = 3) -> None:
        self.client_sock, self._server_sock = socket.socketpair()
        self._large_value = bytes((i * 7 + 3) & 0xFF for i in range(large_size))
        self._nested_depth = nested_depth
        self._nested_fan = nested_fan
        self._stop = threading.Event()
        self._thread = threading.Thread(target=self._serve, daemon=True)
        self._lock = threading.Lock()
        self.bytes_written = 0
        self.commands_seen = 0
        self._thread.start()

    # -- public fixtures --------------------------------------------------

    @property
    def large_value(self) -> bytes:
        return self._large_value

    def nested_value(self):
        return _nested_value(self._nested_depth, self._nested_fan)

    def stop(self) -> None:
        self._stop.set()
        try:
            self._server_sock.shutdown(socket.SHUT_RDWR)
        except OSError:
            pass
        self._thread.join(timeout=2)
        self.client_sock.close()
        self._server_sock.close()

    # -- RESP decoding (just enough to read command names) ----------------

    def _read_line(self) -> bytes:
        data = b""
        while not data.endswith(b"\r\n"):
            chunk = self._server_sock.recv(1)
            if not chunk:
                raise ConnectionError("client closed")
            data += chunk
        return data[:-2]

    def _read_exact(self, n: int) -> bytes:
        chunks = []
        remaining = n + 2  # include trailing CRLF
        while remaining:
            chunk = self._server_sock.recv(remaining)
            if not chunk:
                raise ConnectionError("client closed")
            chunks.append(chunk)
            remaining -= len(chunk)
        return b"".join(chunks)[:-2]

    def _read_command(self) -> list[bytes]:
        header = self._read_line()
        if not header.startswith(b"*"):
            # inline command, space separated
            return header.split()
        argc = int(header[1:])
        parts: list[bytes] = []
        for _ in range(argc):
            bulk_header = self._read_line()
            length = int(bulk_header[1:])
            parts.append(self._read_exact(length) if length >= 0 else None)
        return parts

    def _reply_for(self, args: list[bytes]) -> bytes:
        cmd = args[0].upper()
        if cmd == b"PING":
            return _resp_bulk(b"PONG")
        if cmd == b"ECHO":
            return _resp_bulk(args[1])
        if cmd == b"GET":
            key = args[1]
            if key == b"large":
                return _resp_bulk(self._large_value)
            if key == b"nested":
                return _nested(self._nested_depth, self._nested_fan)
            return _resp_bulk(b"v:" + key)
        if cmd == b"INCR":
            return _resp_int(1)
        # Default: echo the command token back as a status so unknown commands
        # still keep the request/reply count balanced.
        return b"+OK\r\n"

    def _serve(self) -> None:
        while not self._stop.is_set():
            try:
                args = self._read_command()
            except (ConnectionError, OSError, ValueError):
                return
            with self._lock:
                self.commands_seen += 1
                reply = self._reply_for(args)
            try:
                self._server_sock.sendall(reply)
                with self._lock:
                    self.bytes_written += len(reply)
            except OSError:
                return
