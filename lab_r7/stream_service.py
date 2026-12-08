"""Four long-lived, continuously transferring connections through a gevent
synchronous forwarding service.

Topology (all loopback inside the lab container):

    StreamClient x4  --TCP-->  Forwarder (gevent StreamServer)
                                   |  resolves stream.r7lab via the
                                   |  gevent thread resolver / Hub pool
                                   v
                               StreamBackend (gevent StreamServer)

The backend pushes one framed record every 20 ms per session; each client also
sends a heartbeat every 100 ms. The forwarding connections are established
under the OLD generation and stay open across the resolver cutover: DNS is
only used at upstream connect time, so a configuration swap cannot tear them
down. Every connection's liveness, byte/frame counters and disconnect reason
are sampled for the verdict report.
"""
from __future__ import annotations

import os
import socket as stdlib_socket
import threading
import time
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional

import gevent
import gevent.socket as gsocket
from gevent.event import Event as GEvent
from gevent.server import StreamServer
from gevent.timeout import Timeout as GTimeout

STREAM_NAME = "stream.r7lab"
BACKEND_HOST = "127.0.0.1"
FORWARD_HOST = "127.0.0.1"
BACKEND_PORT = int(os.environ.get("R7_BACKEND_PORT", "19010"))
FORWARD_PORT = int(os.environ.get("R7_FORWARD_PORT", "19011"))
FRAME_INTERVAL_S = 0.03
HEARTBEAT_INTERVAL_S = 0.1
PAYLOAD = b"r7-cutover-stream-payload-0123456789abcdef"  # 44 bytes


def now_mono() -> float:
    return time.monotonic()


@dataclass
class SessionStats:
    session_id: str
    role: str
    accepted_mono: float
    peer: str = ""
    bytes_a_to_b: int = 0   # downstream bytes (backend -> client)
    bytes_b_to_a: int = 0   # upstream bytes (client -> backend)
    frames_sent: int = 0
    heartbeats: int = 0
    closed_mono: Optional[float] = None
    close_reason: str = ""
    error: str = ""

    def to_dict(self, t0: float) -> Dict[str, Any]:
        return {
            "session_id": self.session_id, "role": self.role,
            "accepted_at": round(self.accepted_mono - t0, 4),
            "peer": self.peer,
            "down_bytes": self.bytes_a_to_b, "up_bytes": self.bytes_b_to_a,
            "frames_sent": self.frames_sent, "heartbeats": self.heartbeats,
            "closed_at": (round(self.closed_mono - t0, 4)
                          if self.closed_mono else None),
            "close_reason": self.close_reason, "error": self.error,
        }


class BackendStats:
    def __init__(self, t0: float):
        self.t0 = t0
        self.sessions: List[SessionStats] = []
        self._lock = threading.Lock()
        self._n = 0

    def add(self, role: str, peer: str) -> SessionStats:
        with self._lock:
            self._n += 1
            sess = SessionStats(session_id="%s-%02d" % (role, self._n),
                                role=role, accepted_mono=now_mono(), peer=peer)
            self.sessions.append(sess)
            return sess

    def snapshot(self) -> List[Dict[str, Any]]:
        with self._lock:
            return [s.to_dict(self.t0) for s in self.sessions]


class ConnState:
    """Per persistent client connection, updated by its reader/writer."""

    def __init__(self, index: int, t0: float):
        self.index = index
        self.t0 = t0
        self.connect_started = now_mono()
        self.connected_mono: Optional[float] = None
        self.connect_error = ""
        self.frames = 0
        self.bytes_down = 0
        self.heartbeats = 0
        self.bytes_up = 0
        self.last_seq = -1
        self.seq_gaps = 0
        self.last_progress_mono: Optional[float] = None
        self.ever_disconnected = False
        self.disconnect_mono: Optional[float] = None
        self.disconnect_reason = ""
        self.shutdown_requested = False
        self._lock = threading.Lock()

    def mark_connected(self) -> None:
        self.connected_mono = now_mono()
        self.last_progress_mono = self.connected_mono

    def note_frame(self, seq: int, nbytes: int) -> None:
        with self._lock:
            self.frames += 1
            self.bytes_down += nbytes
            if self.last_seq >= 0 and seq != self.last_seq + 1:
                self.seq_gaps += 1
            self.last_seq = seq
            self.last_progress_mono = now_mono()

    def note_up(self, nbytes: int) -> None:
        with self._lock:
            self.bytes_up += nbytes
            self.heartbeats += 1

    def note_disconnect(self, reason: str, error: str = "") -> None:
        with self._lock:
            if self.shutdown_requested:
                self.disconnect_reason = "clean_shutdown"
                return
            self.ever_disconnected = True
            self.disconnect_mono = now_mono()
            self.disconnect_reason = reason
            if error:
                self.connect_error = error

    def snapshot(self) -> Dict[str, Any]:
        with self._lock:
            return {
                "conn": self.index,
                "connect_at": (round(self.connected_mono - self.t0, 4)
                               if self.connected_mono else None),
                "connect_error": self.connect_error,
                "frames_received": self.frames,
                "bytes_down": self.bytes_down,
                "heartbeats_sent": self.heartbeats,
                "bytes_up": self.bytes_up,
                "last_seq": self.last_seq,
                "seq_gaps": self.seq_gaps,
                "last_progress_age_s": (
                    round(now_mono() - self.last_progress_mono, 3)
                    if self.last_progress_mono else None),
                "ever_disconnected": self.ever_disconnected,
                "disconnect_at": (round(self.disconnect_mono - self.t0, 4)
                                 if self.disconnect_mono else None),
                "disconnect_reason": self.disconnect_reason,
                "alive": (self.connected_mono is not None
                          and not self.ever_disconnected),
            }


class StreamBackend:
    def __init__(self, t0: float):
        self.t0 = t0
        self.stats = BackendStats(t0)
        self.server = StreamServer((BACKEND_HOST, BACKEND_PORT),
                                   self._handle, backlog=64)

    def start(self) -> None:
        self.server.start()

    def stop(self) -> None:
        try:
            self.server.stop(timeout=2)
        except Exception:  # noqa: BLE001
            pass

    def _handle(self, sock, addr) -> None:
        sess = self.stats.add("backend", "%s:%s" % addr)
        stop = GEvent()

        def writer() -> None:
            seq = 0
            try:
                while not stop.is_set():
                    frame = ("R%d|%d|" % (seq, time.time_ns())).encode() + PAYLOAD + b"\n"
                    sock.sendall(frame)
                    sess.frames_sent += 1
                    sess.bytes_a_to_b += len(frame)
                    seq += 1
                    gevent.sleep(FRAME_INTERVAL_S)
            except Exception as exc:  # noqa: BLE001
                sess.error = repr(exc)
                stop.set()

        def reader() -> None:
            try:
                while not stop.is_set():
                    data = sock.recv(65536)
                    if not data:
                        sess.close_reason = "peer_eof"
                        stop.set()
                        return
                    sess.bytes_b_to_a += len(data)
                    sess.heartbeats += data.count(b"\n")
            except Exception as exc:  # noqa: BLE001
                sess.error = repr(exc)
                sess.close_reason = "recv_error"
                stop.set()

        gw = gevent.spawn(writer)
        gr = gevent.spawn(reader)
        try:
            stop.wait()
        finally:
            sess.closed_mono = now_mono()
            if not sess.close_reason:
                sess.close_reason = "server_stop"
            stop.set()
            gevent.kill(gw)
            gevent.kill(gr)
            try:
                sock.close()
            except OSError:
                pass


class Forwarder:
    """TCP forwarder that resolves the backend name through the thread resolver."""

    def __init__(self, lookup_manager, t0: float):
        self.lookups = lookup_manager
        self.t0 = t0
        self.stats = BackendStats(t0)
        self.server = StreamServer((FORWARD_HOST, FORWARD_PORT),
                                   self._handle, backlog=64)

    def start(self) -> None:
        self.server.start()

    def stop(self) -> None:
        try:
            self.server.stop(timeout=2)
        except Exception:  # noqa: BLE001
            pass

    def _resolve_backend_ip(self) -> str:
        result = self.lookups.resolve_via_public_resolver(STREAM_NAME, timeout_s=3.0)
        for family, _type, _proto, _canon, sockaddr in result:
            if family == stdlib_socket.AF_INET:
                return sockaddr[0]
        raise RuntimeError("no IPv4 address for %s" % STREAM_NAME)

    def _handle(self, client, addr) -> None:
        sess = self.stats.add("forward", "%s:%s" % addr)
        upstream = None
        try:
            ip = self._resolve_backend_ip()
            sess.peer = "%s -> %s:%d" % (addr, ip, BACKEND_PORT)
            upstream = gsocket.socket(stdlib_socket.AF_INET, stdlib_socket.SOCK_STREAM)
            upstream.settimeout(5)
            upstream.connect((ip, BACKEND_PORT))
            upstream.settimeout(None)
        except (Exception, GTimeout) as exc:
            sess.error = "connect_upstream:%r" % exc
            sess.close_reason = "upstream_connect_failed"
            sess.closed_mono = now_mono()
            try:
                client.close()
            except OSError:
                pass
            return

        stop = GEvent()

        def pump(src, dst, counter_attr: str) -> None:
            try:
                while not stop.is_set():
                    data = src.recv(65536)
                    if not data:
                        break
                    dst.sendall(data)
                    setattr(sess, counter_attr,
                            getattr(sess, counter_attr) + len(data))
            except Exception as exc:  # noqa: BLE001
                sess.error = "%s:%r" % (counter_attr, exc)
            finally:
                stop.set()

        c2u = gevent.spawn(pump, client, upstream, "bytes_b_to_a")
        u2c = gevent.spawn(pump, upstream, client, "bytes_a_to_b")
        try:
            stop.wait()
        finally:
            sess.closed_mono = now_mono()
            if not sess.close_reason:
                sess.close_reason = "forward_stop"
            stop.set()
            for greenlet in (c2u, u2c):
                gevent.kill(greenlet)
            for sock in (client, upstream):
                try:
                    sock.close()
                except OSError:
                    pass


class StreamClient:
    def __init__(self, index: int, states: List[ConnState], t0: float):
        self.state = ConnState(index, t0)
        states.append(self.state)
        self.index = index
        self.stop_event = GEvent()
        self.greenlet: Optional[gevent.Greenlet] = None

    def start(self) -> None:
        self.greenlet = gevent.spawn(self._run)

    def shutdown(self) -> None:
        self.state.shutdown_requested = True
        self.stop_event.set()
        if self.greenlet is not None:
            gevent.joinall([self.greenlet], timeout=3)

    def _run(self) -> None:
        sock = None
        try:
            sock = gsocket.socket(stdlib_socket.AF_INET, stdlib_socket.SOCK_STREAM)
            sock.settimeout(5)
            sock.connect((FORWARD_HOST, FORWARD_PORT))
            sock.settimeout(None)
            self.state.mark_connected()
        except Exception as exc:  # noqa: BLE001
            self.state.connect_error = repr(exc)
            self.state.note_disconnect("connect_failed", repr(exc))
            return

        buffer = b""

        def heartbeat_writer() -> None:
            seq = 0
            try:
                while not self.stop_event.is_set():
                    frame = ("C%d\n" % seq).encode()
                    sock.sendall(frame)
                    self.state.note_up(len(frame))
                    seq += 1
                    self.stop_event.wait(HEARTBEAT_INTERVAL_S)
            except Exception as exc:  # noqa: BLE001
                self.state.note_disconnect("heartbeat_error", repr(exc))
                self.stop_event.set()

        hb = gevent.spawn(heartbeat_writer)
        try:
            while not self.stop_event.is_set():
                try:
                    chunk = sock.recv(65536)
                except Exception as exc:  # noqa: BLE001
                    self.state.note_disconnect("recv_error", repr(exc))
                    break
                if not chunk:
                    self.state.note_disconnect("peer_eof")
                    break
                buffer += chunk
                while b"\n" in buffer:
                    line, buffer = buffer.split(b"\n", 1)
                    if line.startswith(b"R"):
                        parts = line.split(b"|")
                        try:
                            seq = int(parts[0][1:])
                        except (ValueError, IndexError):
                            continue
                        self.state.note_frame(seq, len(line) + 1)
        finally:
            self.stop_event.set()
            gevent.kill(hb)
            try:
                sock.close()
            except OSError:
                pass
            if not self.state.ever_disconnected and self.state.connected_mono:
                self.state.note_disconnect("client_shutdown")
