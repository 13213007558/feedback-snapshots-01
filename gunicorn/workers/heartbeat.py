#
# This file is part of gunicorn released under the MIT license.
# See the NOTICE for more information.

"""
Heartbeat relocation channel.

The worker heartbeat is a temporary file the worker touches on every loop
iteration. The arbiter reads its modification time to decide whether a worker
is still alive (see ``gunicorn/workers/workertmp.py`` and
``Arbiter.murder_workers``). When that file lives on a slow filesystem a single
``os.utime`` can stall for longer than the timeout, so the arbiter kills a
worker that is merely waiting on the disk.

This module provides the small ``SCM_RIGHTS`` channel used to move a running
worker onto a heartbeat file on another (for example in-memory) directory
without restarting the master or the worker. One end of a ``socketpair`` is
kept by the arbiter and the other end is inherited by the worker at fork time.
The arbiter creates the new heartbeat file, passes its open file descriptor to
the worker, and the worker swaps it in atomically between two heartbeats.

Only a single file descriptor is ever passed and every message is a short JSON
document, so the framing stays deliberately trivial.
"""

import json
import socket
import struct

# Command carried in the JSON envelope. A rollback is just another migration
# whose target is the original directory, so a single command suffices.
CMD_MIGRATE = "migrate"

# Magic prefix that turns the control byte into a recognisable message and lets
# a worker detect stray data on the channel instead of treating it as a command.
_MAGIC = b"GH"
_PREAMBLE = 4
_MSG_SIZE = 32


def _encode(kind, generation):
    """Encode a heartbeat command without any attached descriptor."""
    payload = json.dumps({"cmd": kind, "gen": int(generation)},
                         separators=(",", ":")).encode("utf-8")
    return _MAGIC + struct.pack(">H", len(payload)) + payload


def _decode(data):
    """Decode the JSON envelope of a received heartbeat message."""
    if len(data) < _PREAMBLE or data[:2] != _MAGIC:
        raise ValueError("bad heartbeat message preamble")
    (length,) = struct.unpack(">H", data[2:4])
    if length == 0 or _PREAMBLE + length != len(data):
        raise ValueError("bad heartbeat message length")
    return json.loads(data[_PREAMBLE:_PREAMBLE + length].decode("utf-8"))


def pair():
    """Create a connected unix socket pair shared by arbiter and worker."""
    return socket.socketpair(socket.AF_UNIX, socket.SOCK_STREAM)


class HeartbeatChannel:
    """One end of the master/worker heartbeat relocation channel."""

    def __init__(self, sock):
        self._sock = sock

    def fileno(self):
        return self._sock.fileno()

    def close(self):
        try:
            self._sock.close()
        except OSError:
            pass

    def send_fd(self, kind, generation, fd):
        """Send a command and a single file descriptor to the other end."""
        message = _encode(kind, generation)
        self._sock.sendmsg(
            [message],
            [(socket.SOL_SOCKET, socket.SCM_RIGHTS, struct.pack("i", fd))],
        )

    def recv_fd(self):
        """Receive a command and its attached file descriptor.

        Returns a ``(command, generation, fd)`` tuple. The caller owns the
        returned descriptor and is responsible for closing it.
        """
        data, ancdata, _, _ = self._sock.recvmsg(
            _MSG_SIZE, socket.CMSG_SPACE(struct.calcsize("i"))
        )
        message = _decode(data)
        if not ancdata:
            raise ValueError("heartbeat message carried no descriptor")
        level, ctype, raw = ancdata[0]
        if level != socket.SOL_SOCKET or ctype != socket.SCM_RIGHTS:
            raise ValueError("unexpected ancillary message")
        (fd,) = struct.unpack("i", raw)
        return message["cmd"], int(message["gen"]), fd

    def send_ack(self, generation, ok, error=None):
        """Send a relocation result back to the arbiter (no descriptor)."""
        body = {"gen": int(generation), "ok": bool(ok)}
        if error is not None:
            body["error"] = str(error)
        payload = json.dumps(body, separators=(",", ":")).encode("utf-8")
        self._sock.sendall(_MAGIC + struct.pack(">H", len(payload)) + payload)

    def recv_ack(self):
        """Receive a relocation result from the worker."""
        header = self._recv_n(_PREAMBLE)
        (length,) = struct.unpack(">H", header[2:4])
        if header[:2] != _MAGIC or length == 0:
            raise ValueError("bad heartbeat acknowledgement")
        return _decode(header + self._recv_n(length))

    def recv_ack_nowait(self):
        """Non-blocking acknowledgement read.

        Returns the decoded acknowledgement, or ``None`` if the worker has
        not answered yet. Raises ``ConnectionError`` if the channel is closed.
        """
        previous_timeout = self._sock.gettimeout()
        self._sock.setblocking(False)
        try:
            data = self._sock.recv(4096)
        except BlockingIOError:
            return None
        finally:
            self._sock.settimeout(previous_timeout)

        if not data:
            raise ConnectionError("heartbeat channel closed")
        return _decode(data)

    def _recv_n(self, count):
        chunks = []
        remaining = count
        while remaining:
            chunk = self._sock.recv(remaining)
            if not chunk:
                raise ConnectionError("heartbeat channel closed")
            chunks.append(chunk)
            remaining -= len(chunk)
        return b"".join(chunks)
