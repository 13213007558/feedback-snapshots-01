"""Acceptance regression for namespace-session end and reclamation.

The scenario is the one fixed by the task brief:

* A threading ``socketio.Server`` carries two namespaces on one Engine.IO
  connection: ``/edit`` (short-lived editing profiles) and ``/draft``
  (approved recovery drafts with an independent retention window).
* The ``/edit`` update schedules a deferred callback that blocks on a gate,
  so the ordering update -> callback pending -> disconnect -> reclaim is
  deterministic.
* The client reconnects while the old callback is still pending.  The tests
  inspect the real Engine.IO session dictionaries (``server.eio.sockets``),
  read and write ``/draft`` on the new session, then release the old
  callback and assert that the ended/expired editing profile never comes
  back.

Two link implementations drive the *same* assertions:

* :class:`InProcessLink` feeds real encoded packets through the real
  ``Server`` dispatch and real ``engineio.Socket`` session objects without
  opening a TCP port (always runnable).
* :class:`SocketLink` runs a real WSGI/WS server on a loopback port and a
  raw Socket.IO v4 client built on ``simple_websocket``; it skips when the
  sandbox forbids local binding.
"""

import queue
import threading
import time
from socketserver import ThreadingMixIn

import pytest

import socketio
from socketio import packet as sio_packet
from socketio.editing_service import (
    EDIT_NAMESPACE,
    DRAFT_NAMESPACE,
    CallbackGate,
    EditingService,
    NamespaceSessionGuard,
    RetentionExpiredError,
    SessionReclaimedError,
    TtlStore,
    reclaim_namespace_session,
)

pytestmark = pytest.mark.filterwarnings('ignore::DeprecationWarning')


# ---------------------------------------------------------------------------
# Small controllable clock
# ---------------------------------------------------------------------------
class FakeClock:
    def __init__(self, value=1_000_000.0):
        self.value = float(value)
        self._lock = threading.Lock()

    def __call__(self):
        with self._lock:
            return self.value

    def advance(self, seconds):
        with self._lock:
            self.value += seconds


# ---------------------------------------------------------------------------
# In-process link: real server packet pipeline, no network
# ---------------------------------------------------------------------------
class InProcessLink:
    """Drive a :class:`socketio.Server` through its real message handlers."""

    def __init__(self, server):
        import engineio
        self.server = server
        self.eio_sid = server.eio.generate_id()
        self.eio_socket = engineio.socket.Socket(server.eio, self.eio_sid)
        self.eio_socket.connected = True
        server.eio.sockets[self.eio_sid] = self.eio_socket
        self.environ = {'REMOTE_ADDR': '127.0.0.1',
                        'PATH_INFO': '/socket.io/'}
        server._handle_eio_connect(self.eio_sid, self.environ)
        self.sio_sids = {}
        self.frames = []

    def _drain(self, timeout=0.2):
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            try:
                pkt = self.eio_socket.queue.get(timeout=0.05)
            except queue.Empty:
                if self.frames:
                    return
                continue
            if pkt is None:
                return
            if getattr(pkt, 'packet_type', None) == 4:  # EIO MESSAGE
                frame = sio_packet.Packet(encoded_packet=pkt.data)
                self.frames.append(frame)

    def connect_ns(self, namespace, auth=None, timeout=2.0):
        encoded = sio_packet.Packet(
            sio_packet.CONNECT, data=auth or {}, namespace=namespace).encode()
        self.server._handle_eio_message(self.eio_sid, encoded)
        deadline = time.monotonic() + timeout
        seen = len(self.frames)
        while time.monotonic() < deadline:
            self._drain(0.1)
            for frame in self.frames[seen:]:
                if (frame.packet_type == sio_packet.CONNECT
                        and frame.namespace == namespace):
                    sid = frame.data.get('sid') if isinstance(
                        frame.data, dict) else None
                    self.sio_sids[namespace] = sid
                    return sid
            seen = len(self.frames)
        raise AssertionError(
            'no CONNECT acknowledgement for %s' % namespace)

    def emit(self, namespace, event, *args, ack_id=None):
        packet = sio_packet.Packet(
            sio_packet.EVENT, data=[event, *args], namespace=namespace,
            id=ack_id)
        self.server._handle_eio_message(self.eio_sid, packet.encode())

    def ack(self, ack_id, timeout=2.0):
        deadline = time.monotonic() + timeout
        seen = 0
        while time.monotonic() < deadline:
            self._drain(0.1)
            for frame in self.frames[seen:]:
                if frame.packet_type == sio_packet.ACK and frame.id == ack_id:
                    data = frame.data
                    return data[0] if isinstance(data, list) and data else data
            seen = len(self.frames)
        raise AssertionError('ACK %s not received' % ack_id)

    def call(self, namespace, event, *args, timeout=2.0):
        self._ack_seq = getattr(self, '_ack_seq', 0) + 1
        ack_id = self._ack_seq
        self.emit(namespace, event, *args, ack_id=ack_id)
        return self.ack(ack_id, timeout)

    def disconnect_ns(self, namespace):
        encoded = sio_packet.Packet(
            sio_packet.DISCONNECT, namespace=namespace).encode()
        self.server._handle_eio_message(self.eio_sid, encoded)
        self._drain(0.3)

    def close(self):
        self.server._handle_eio_disconnect(
            self.eio_sid, 'client transport closed')
        self.eio_socket.closed = True
        self.server.eio.sockets.pop(self.eio_sid, None)


# ---------------------------------------------------------------------------
# Real loopback socket server + raw WebSocket Socket.IO client
# ---------------------------------------------------------------------------
class LoopbackSocketServer:
    """Minimal threaded WSGI server with WebSocket support via simple-websocket."""

    def __init__(self, sio, host='127.0.0.1', port=0):
        from wsgiref.simple_server import (
            WSGIServer, WSGIRequestHandler, make_server)

        self.sio = sio
        self.host = host
        self.port = port
        self._make_server = make_server
        self._WSGIServer = WSGIServer
        self._WSGIRequestHandler = WSGIRequestHandler
        self.httpd = None
        self.thread = None

    def start(self):
        socketio_app = socketio.WSGIApp(self.sio)

        def app_wrapper(environ, start_response):
            # The threading WebSocket driver raises StopIteration after the
            # upgraded connection ends; wsgiref expects a normal WSGI return.
            try:
                return socketio_app(environ, start_response)
            except StopIteration:
                start_response('200 OK', [])
                return []

        class ThreadingWSGIServer(ThreadingMixIn, self._WSGIServer):
            daemon_threads = True
            allow_reuse_address = True

        class WebSocketRequestHandler(self._WSGIRequestHandler):
            def get_environ(self):
                environ = super().get_environ()
                # Hand the raw accepted socket to simple_websocket, matching
                # the repository's tests/web_server.py harness.
                environ['gunicorn.socket'] = self.connection
                return environ

        try:
            self.httpd = self._make_server(
                self.host, self.port, app_wrapper, ThreadingWSGIServer,
                WebSocketRequestHandler)
        except OSError:
            raise
        self.port = self.httpd.server_address[1]
        self.thread = threading.Thread(
            target=self.httpd.serve_forever, daemon=True)
        self.thread.start()
        self._wait_ready()
        return self.port

    def _wait_ready(self, timeout=5.0):
        import http.client
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            try:
                conn = http.client.HTTPConnection(
                    self.host, self.port, timeout=0.5)
                conn.request('GET', '/')
                conn.getresponse().read()
                conn.close()
                return
            except OSError:
                time.sleep(0.05)
        raise RuntimeError('loopback server did not become ready')

    def stop(self):
        if self.httpd is not None:
            self.httpd.shutdown()
            self.httpd.server_close()
        if self.thread is not None:
            self.thread.join(timeout=3)
        self.httpd = None
        self.thread = None
        try:
            self.sio.shutdown()
        except Exception:
            pass

    @property
    def url(self):
        return 'ws://%s:%d/socket.io/?EIO=4&transport=websocket' % (
            self.host, self.port)


class SocketLink:
    """Raw Socket.IO v4 client over one WebSocket connection."""

    def __init__(self, url):
        from simple_websocket import Client
        import engineio

        class _DaemonThread(threading.Thread):
            daemon = True

        self._eio = engineio
        self.ws = Client.connect(
            url, ping_interval=None, thread_class=_DaemonThread)
        self.eio_sid = None
        self._queue = queue.Queue()
        self._stop = threading.Event()
        self._ack_seq = 0
        self._reader = threading.Thread(target=self._read_loop, daemon=True)
        self._reader.start()
        self._wait_open()

    def _read_loop(self):
        while not self._stop.is_set():
            try:
                message = self.ws.receive()
            except Exception:
                break
            if message is None:
                break
            try:
                eio_pkt = self._eio.packet.Packet(encoded_packet=message)
            except Exception:
                continue
            if eio_pkt.packet_type == self._eio.packet.OPEN:
                if isinstance(eio_pkt.data, dict):
                    self.eio_sid = eio_pkt.data.get('sid')
                continue
            if eio_pkt.packet_type == self._eio.packet.PING:
                try:
                    self.ws.send(self._eio.packet.Packet(
                        self._eio.packet.PONG).encode())
                except Exception:
                    pass
                continue
            if eio_pkt.packet_type == self._eio.packet.MESSAGE:
                try:
                    frame = sio_packet.Packet(encoded_packet=eio_pkt.data)
                except Exception:
                    continue
                self._queue.put(frame)

    def _wait_open(self, timeout=3.0):
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline and self.eio_sid is None:
            time.sleep(0.01)
        if self.eio_sid is None:
            raise AssertionError('Engine.IO OPEN not received')

    def _send_sio(self, packet):
        encoded_sio = packet.encode()
        wrapped = self._eio.packet.Packet(
            self._eio.packet.MESSAGE, data=encoded_sio).encode()
        self.ws.send(wrapped)

    def _next_frame(self, predicate, timeout=2.0):
        deadline = time.monotonic() + timeout
        buffered = []
        while time.monotonic() < deadline:
            remaining = deadline - time.monotonic()
            try:
                frame = self._queue.get(timeout=min(0.1, max(0.0, remaining)))
            except queue.Empty:
                continue
            if predicate(frame):
                return frame
            buffered.append(frame)
        for frame in buffered:
            self._queue.put(frame)
        return None

    def connect_ns(self, namespace, auth=None, timeout=3.0):
        self._send_sio(sio_packet.Packet(
            sio_packet.CONNECT, data=auth or {}, namespace=namespace))
        frame = self._next_frame(
            lambda f: f.packet_type == sio_packet.CONNECT
            and f.namespace == namespace, timeout)
        if frame is None:
            raise AssertionError('no CONNECT ack for %s' % namespace)
        return frame.data.get('sid') if isinstance(frame.data, dict) else None

    def emit(self, namespace, event, *args, ack_id=None):
        self._send_sio(sio_packet.Packet(
            sio_packet.EVENT, data=[event, *args], namespace=namespace,
            id=ack_id))

    def ack(self, ack_id, timeout=3.0):
        frame = self._next_frame(
            lambda f: f.packet_type == sio_packet.ACK and f.id == ack_id,
            timeout)
        if frame is None:
            raise AssertionError('ACK %s not received' % ack_id)
        data = frame.data
        return data[0] if isinstance(data, list) and data else data

    def call(self, namespace, event, *args, timeout=3.0):
        self._ack_seq += 1
        ack_id = self._ack_seq
        self.emit(namespace, event, *args, ack_id=ack_id)
        return self.ack(ack_id, timeout)

    def disconnect_ns(self, namespace):
        self._send_sio(sio_packet.Packet(
            sio_packet.DISCONNECT, namespace=namespace))

    def close(self):
        self._stop.set()
        try:
            self.ws.close()
        except Exception:
            pass


# ---------------------------------------------------------------------------
# Shared scenario assertions
# ---------------------------------------------------------------------------
def build_service(clock=None, gate=None, edit_ttl=30.0, draft_ttl=3600.0):
    server = socketio.Server(
        async_mode='threading', logger=False,
        ping_interval=60, ping_timeout=60)
    service = EditingService(
        server, edit_ttl=edit_ttl, draft_ttl=draft_ttl,
        clock=clock or time.monotonic, commit_gate=gate)
    service.seed_approved_draft(
        'draft-recovery-1', body='approved recovery body',
        title='Approved recovery draft', editor='ada')
    return server, service


def eio_session_of(server, eio_sid):
    socket_obj = server.eio.sockets.get(eio_sid)
    return getattr(socket_obj, 'session', None) if socket_obj else None


def assert_full_reconnect_race(server, service, old_link, new_link_factory,
                               gate):
    """The headline acceptance: old callback pending across a full reconnect.

    ``new_link_factory`` is invoked only after the old link has been torn
    down, so the second link is a genuinely new connection established
    while the old callback is still suspended.  Returns
    ``(report, new_link)``; the caller owns closing ``new_link``.
    """
    old_edit_sid = old_link.connect_ns(EDIT_NAMESPACE, {'editor': 'ada'})
    old_draft_sid = old_link.connect_ns(DRAFT_NAMESPACE, {'editor': 'ada'})
    old_lease = service.guard.lease_for_sid(EDIT_NAMESPACE, old_edit_sid)
    assert old_lease is not None

    ack = old_link.call(
        EDIT_NAMESPACE, 'edit_update',
        {'name': 'Ada old profile', 'revision': 1})
    assert ack == {'ok': True, 'generation': old_lease.generation,
                   'lease_id': old_lease.lease_id}
    assert gate.entered.wait(2), 'old callback never became pending'
    assert service.wait_for('edit_callback_started', timeout=2)

    old_eio_session = eio_session_of(server, old_link.eio_sid)
    assert old_eio_session[EDIT_NAMESPACE]['lease_id'] == old_lease.lease_id

    # Destroy the old connection while the callback is suspended.
    old_link.close()
    ended = service.wait_for('edit_session_ended', timeout=3)
    assert ended is not None, 'edit disconnect was not processed'
    assert ended['namespace_data_reclaimed'] is True
    assert ended['generation'] == old_lease.generation
    assert service.guard.lease_for_sid(
        EDIT_NAMESPACE, old_edit_sid) is None
    # The old Engine.IO socket is closed (or already removed by the link
    # driver / the Engine.IO monitor); dict reaping timing is transport
    # specific and is not part of the reclamation boundary.
    deadline = time.monotonic() + 2.0
    while time.monotonic() < deadline:
        old_eio_socket = server.eio.sockets.get(old_link.eio_sid)
        if old_eio_socket is None or getattr(old_eio_socket, 'closed', False):
            break
        time.sleep(0.02)
    old_eio_socket = server.eio.sockets.get(old_link.eio_sid)
    assert old_eio_socket is None or old_eio_socket.closed

    # A brand-new Engine.IO connection and namespace sessions.
    new_link = new_link_factory()
    new_edit_sid = new_link.connect_ns(
        EDIT_NAMESPACE, {'editor': 'ada'})
    new_draft_sid = new_link.connect_ns(
        DRAFT_NAMESPACE, {'editor': 'ada'})
    new_lease = service.guard.lease_for_sid(EDIT_NAMESPACE, new_edit_sid)
    assert new_lease is not None
    assert new_lease.lease_id != old_lease.lease_id
    assert new_lease.generation == old_lease.generation + 1
    assert new_link.eio_sid != old_link.eio_sid

    new_eio_session = eio_session_of(server, new_link.eio_sid)
    assert new_eio_session is not None
    assert new_eio_session[EDIT_NAMESPACE]['lease_id'] == new_lease.lease_id
    assert 'profile' not in new_eio_session[EDIT_NAMESPACE]

    read_before = new_link.call(EDIT_NAMESPACE, 'edit_read')
    assert read_before['session_profile'] is None
    assert read_before['store_profile'] is None

    # The other namespace keeps its independently retained state and can be
    # read and written normally on the new connection.
    draft = new_link.call(DRAFT_NAMESPACE, 'draft_read',
                          'draft-recovery-1')
    assert draft is not None
    assert draft['status'] == 'approved'
    assert draft['body'] == 'approved recovery body'
    written = new_link.call(
        DRAFT_NAMESPACE, 'draft_write', 'draft-recovery-1',
        {'body': 'updated after reconnect'})
    assert written['body'] == 'updated after reconnect'
    assert new_link.call(DRAFT_NAMESPACE, 'draft_read',
                         'draft-recovery-1')['body'] == \
        'updated after reconnect'
    # The old connection's draft sid is gone, but the store record lives on.
    assert old_draft_sid != new_draft_sid

    # Resume the stale callback; its write must be fenced and contained.
    gate.release_now()
    rejected = service.wait_for('edit_callback_rejected', timeout=3)
    assert rejected is not None
    assert rejected['error_type'] == 'SessionReclaimedError'
    assert rejected['lease_id'] == old_lease.lease_id
    time.sleep(0.2)
    assert len(service.callback_errors) == 1
    stale_error = service.callback_errors[0]['error']
    assert isinstance(stale_error, SessionReclaimedError)
    assert stale_error.lease_id == old_lease.lease_id

    # The ended edit profile must not reappear in the new Engine.IO session
    # or in the service store, and reads still report nothing.
    final_session = eio_session_of(server, new_link.eio_sid)
    assert 'profile' not in final_session[EDIT_NAMESPACE]
    assert service.edit_profiles.snapshot().get('ada') is None
    read_after = new_link.call(EDIT_NAMESPACE, 'edit_read')
    assert read_after['session_profile'] is None
    assert read_after['store_profile'] is None

    names = service.event_names()
    def seq_index(event, occurrence=0):
        hits = [i for i, name in enumerate(names) if name == event]
        return hits[occurrence]
    assert seq_index('edit_update_applied') < seq_index('edit_callback_started')
    assert seq_index('edit_callback_started') < seq_index('edit_session_ended')
    assert seq_index('edit_session_ended') < seq_index(
        'edit_connect', 1)  # second /edit connect = reconnect
    assert seq_index('edit_connect', 1) < seq_index('edit_callback_resumed')
    assert seq_index('edit_callback_resumed') < seq_index(
        'edit_callback_rejected')
    report = {
        'old_eio_sid': old_link.eio_sid,
        'new_eio_sid': new_link.eio_sid,
        'old_generation': old_lease.generation,
        'new_generation': new_lease.generation,
        'ledger': names,
        'engineio_sessions': service.engineio_session_snapshot(),
    }
    return report, new_link


def assert_same_transport_namespace_reconnect(server, service, link, gate):
    """Disconnect/reconnect the /edit namespace on the shared Engine.IO link."""
    edit_sid = link.connect_ns(EDIT_NAMESPACE, {'editor': 'ada'})
    draft_sid = link.connect_ns(DRAFT_NAMESPACE, {'editor': 'ada'})
    assert edit_sid and draft_sid
    old_lease = service.guard.lease_for_sid(EDIT_NAMESPACE, edit_sid)
    ack = link.call(EDIT_NAMESPACE, 'edit_update', {'name': 'old'})
    assert ack['ok'] is True
    assert gate.entered.wait(2)

    link.disconnect_ns(EDIT_NAMESPACE)
    ended = service.wait_for('edit_session_ended', timeout=3)
    assert ended['namespace_data_reclaimed'] is True
    session = eio_session_of(server, link.eio_sid)
    assert EDIT_NAMESPACE not in session          # reclaimed from EIO session
    assert DRAFT_NAMESPACE in session             # sibling namespace untouched
    assert link.eio_sid in server.eio.sockets      # connection stays up

    new_edit_sid = link.connect_ns(EDIT_NAMESPACE, {'editor': 'ada'})
    new_lease = service.guard.lease_for_sid(EDIT_NAMESPACE, new_edit_sid)
    assert new_edit_sid != edit_sid
    assert new_lease.generation == old_lease.generation + 1
    assert session[EDIT_NAMESPACE]['lease_id'] == new_lease.lease_id
    assert 'profile' not in session[EDIT_NAMESPACE]

    assert link.call(DRAFT_NAMESPACE, 'draft_read',
                     'draft-recovery-1')['status'] == 'approved'
    gate.release_now()
    rejected = service.wait_for('edit_callback_rejected', timeout=3)
    assert rejected['error_type'] == 'SessionReclaimedError'
    time.sleep(0.2)
    assert 'profile' not in session[EDIT_NAMESPACE]
    assert service.edit_profiles.snapshot().get('ada') is None
    assert link.call(EDIT_NAMESPACE, 'edit_read')[
        'session_profile'] is None


# ---------------------------------------------------------------------------
# Unit tests for the lifecycle primitives
# ---------------------------------------------------------------------------
def test_guard_fences_old_generation_after_reconnect():
    clock = FakeClock()
    guard = NamespaceSessionGuard(clock=clock)
    first = guard.open('/edit', 's1', 'e1', 'ada')
    assert guard.is_current(first)
    guard.end('/edit', sid='s1', reason='disconnect')
    assert not guard.is_current(first)
    with pytest.raises(SessionReclaimedError):
        guard.check(first)

    second = guard.open('/edit', 's2', 'e2', 'ada')
    assert second.generation == first.generation + 1
    assert guard.is_current(second)
    with pytest.raises(SessionReclaimedError):
        guard.check(first)
    guard.check(second)  # new lease is writable


def test_ttl_stores_have_independent_windows():
    clock = FakeClock(0.0)
    edits = TtlStore(10.0, clock=clock, name='edit')
    drafts = TtlStore(1000.0, clock=clock, name='draft')
    edits.put('ada', {'profile': 1})
    drafts.put('d1', {'body': 'keep'})
    clock.advance(11)
    assert edits.expire() == ['ada']     # short window reaped
    assert edits.get('ada') is None       # short window expired
    assert drafts.get('d1') == {'body': 'keep'}  # long window still live
    clock.advance(990)
    assert drafts.get('d1') is None


def test_gate_suspends_and_releases():
    gate = CallbackGate(timeout=1.0)
    assert not gate.entered.is_set()
    worker = threading.Thread(target=gate.block, daemon=True)
    worker.start()
    assert gate.entered.wait(2)
    assert gate.enter_count == 1
    gate.release_now()
    worker.join(timeout=2)
    assert not worker.is_alive()


# ---------------------------------------------------------------------------
# In-process acceptance (always runs)
# ---------------------------------------------------------------------------
def test_inprocess_full_reconnect_race():
    gate = CallbackGate()
    server, service = build_service(gate=gate)
    old_link = InProcessLink(server)
    new_link = None
    try:
        report, new_link = assert_full_reconnect_race(
            server, service, old_link,
            lambda: InProcessLink(server), gate)
        assert report['old_generation'] == 1
        assert report['new_generation'] == 2
        snapshot = report['engineio_sessions']
        assert all('/edit' in sessions for sessions in snapshot.values())
    finally:
        old_link.close()
        if new_link is not None:
            new_link.close()


def test_inprocess_same_transport_namespace_reconnect():
    gate = CallbackGate()
    server, service = build_service(gate=gate)
    link = InProcessLink(server)
    try:
        assert_same_transport_namespace_reconnect(
            server, service, link, gate)
    finally:
        link.close()


def test_inprocess_retention_deadline_blocks_stale_callback():
    clock = FakeClock(1000.0)
    gate = CallbackGate()
    server, service = build_service(
        clock=clock, gate=gate, edit_ttl=10.0, draft_ttl=100.0)
    link = InProcessLink(server)
    try:
        edit_sid = link.connect_ns(EDIT_NAMESPACE, {'editor': 'bob'})
        assert service.guard.lease_for_sid(EDIT_NAMESPACE, edit_sid) is not None
        ack = link.call(EDIT_NAMESPACE, 'edit_update',
                        {'name': 'short-lived'})
        assert ack['ok'] is True
        assert gate.entered.wait(2)
        profile = eio_session_of(server, link.eio_sid)[EDIT_NAMESPACE]['profile']
        assert profile['expires_at'] == 1010.0

        clock.advance(11)
        reaped = service.reap_expired_edit_profiles()
        assert reaped and reaped[0][1] == 'bob'
        session = eio_session_of(server, link.eio_sid)
        assert 'profile' not in session[EDIT_NAMESPACE]
        assert link.call(EDIT_NAMESPACE, 'edit_read')[
            'session_profile'] is None

        gate.release_now()
        rejected = service.wait_for('edit_callback_rejected', timeout=3)
        assert rejected['error_type'] == 'RetentionExpiredError'
        time.sleep(0.2)
        assert isinstance(service.callback_errors[0]['error'],
                          RetentionExpiredError)
        assert 'profile' not in session[EDIT_NAMESPACE]
        assert len(service.edit_profiles) == 0
        assert link.call(EDIT_NAMESPACE, 'edit_read')[
            'session_profile'] is None
    finally:
        link.close()


def test_committed_profile_is_reclaimed_when_session_ends():
    """The callback may commit before teardown; the end rule still reclaims
    the committed profile and the reconnecting session starts empty."""
    gate = CallbackGate()
    server, service = build_service(gate=gate, edit_ttl=30.0)
    old_link = InProcessLink(server)
    new_link = None
    try:
        old_edit_sid = old_link.connect_ns(
            EDIT_NAMESPACE, {'editor': 'ada'})
        ack = old_link.call(EDIT_NAMESPACE, 'edit_update',
                            {'name': 'committed profile', 'revision': 3})
        assert ack['ok'] is True
        assert gate.entered.wait(2)
        gate.release_now()
        assert service.wait_for('edit_callback_committed', timeout=3)
        time.sleep(0.1)
        assert old_link.call(EDIT_NAMESPACE, 'edit_read')[
            'session_profile']['name'] == 'committed profile'
        assert len(service.edit_profiles) == 1

        old_link.close()
        ended = service.wait_for('edit_session_ended', timeout=3)
        assert ended['namespace_data_reclaimed'] is True
        assert ended['profile_store_removed'] is True
        assert service.guard.lease_for_sid(
            EDIT_NAMESPACE, old_edit_sid) is None
        assert len(service.edit_profiles) == 0

        new_link = InProcessLink(server)
        new_sid = new_link.connect_ns(EDIT_NAMESPACE, {'editor': 'ada'})
        assert new_sid != old_edit_sid
        read = new_link.call(EDIT_NAMESPACE, 'edit_read')
        assert read['session_profile'] is None
        assert read['store_profile'] is None
    finally:
        old_link.close()
        if new_link is not None:
            new_link.close()


def test_inprocess_happy_path_commits_and_draft_crud():
    server, service = build_service(edit_ttl=30.0)
    link = InProcessLink(server)
    try:
        edit_sid = link.connect_ns(EDIT_NAMESPACE, {'editor': 'carol'})
        draft_sid = link.connect_ns(DRAFT_NAMESPACE, {'editor': 'carol'})
        assert edit_sid and draft_sid
        ack = link.call(EDIT_NAMESPACE, 'edit_update',
                        {'name': 'carol profile', 'revision': 2})
        assert ack['ok'] is True
        assert service.wait_for('edit_callback_committed', timeout=3)
        read = link.call(EDIT_NAMESPACE, 'edit_read')
        assert read['session_profile']['name'] == 'carol profile'
        assert read['store_profile']['revision'] == 2
        assert read['lease_id'] == ack['lease_id']
        assert read['session_profile']['generation'] == ack['generation']

        draft = link.call(DRAFT_NAMESPACE, 'draft_read',
                          'draft-recovery-1')
        assert draft['status'] == 'approved'
        updated = link.call(DRAFT_NAMESPACE, 'draft_write',
                            'draft-recovery-1', {'body': 'v2'})
        assert updated['body'] == 'v2'
        approved = link.call(DRAFT_NAMESPACE, 'draft_approve',
                             'draft-recovery-1')
        assert approved['status'] == 'approved'
        assert link.call(DRAFT_NAMESPACE, 'draft_read',
                         'draft-recovery-1')['body'] == 'v2'
    finally:
        link.close()


def test_reclaim_helper_removes_only_namespace_key():
    server, service = build_service()
    link = InProcessLink(server)
    try:
        sid = link.connect_ns(EDIT_NAMESPACE, {'editor': 'ada'})
        link.connect_ns(DRAFT_NAMESPACE, {'editor': 'ada'})
        eio_session = eio_session_of(server, link.eio_sid)
        assert set(eio_session) == {EDIT_NAMESPACE, DRAFT_NAMESPACE}
        removed = reclaim_namespace_session(server, sid, EDIT_NAMESPACE)
        assert isinstance(removed, dict) and removed['editor'] == 'ada'
        assert EDIT_NAMESPACE not in eio_session
        assert DRAFT_NAMESPACE in eio_session
        assert reclaim_namespace_session(server, sid, EDIT_NAMESPACE) is None
    finally:
        link.close()


def test_guard_isolates_concurrent_editors():
    guard = NamespaceSessionGuard()
    ada = guard.open(EDIT_NAMESPACE, 's-ada', 'e-ada', 'ada')
    bob = guard.open(EDIT_NAMESPACE, 's-bob', 'e-bob', 'bob')
    guard.end(EDIT_NAMESPACE, sid='s-ada', reason='disconnect')
    with pytest.raises(SessionReclaimedError):
        guard.check(ada)
    guard.check(bob)
    assert guard.lease_for_sid(EDIT_NAMESPACE, 's-bob') is bob
    assert guard.lease_for_sid(EDIT_NAMESPACE, 's-ada') is None


def test_stale_callback_library_exception_is_contained():
    """A resumed stale ``save_session`` on a dead sid raises the library
    identity error (``KeyError('Session not found')``); the exception is
    captured by the callback and the brand-new session stays isolated while
    the server keeps answering on the new link."""
    server = socketio.Server(
        async_mode='threading', logger=False,
        ping_interval=60, ping_timeout=60)
    gate = CallbackGate(timeout=5.0)
    callback_errors = []

    @server.on('connect', namespace=EDIT_NAMESPACE)
    def _connect(sid, environ, auth=None):
        return None

    @server.on('edit_read', namespace=EDIT_NAMESPACE)
    def _edit_read(sid):
        session = server.get_session(sid, namespace=EDIT_NAMESPACE)
        return {'profile': session.get('profile')}

    @server.on('edit_go', namespace=EDIT_NAMESPACE)
    def _edit_go(sid, payload):
        session = server.get_session(sid, namespace=EDIT_NAMESPACE)
        session['profile'] = payload
        server.save_session(sid, session, namespace=EDIT_NAMESPACE)
        old_sid = sid

        def late_save():
            gate.enter()
            gate.release.wait(5)
            try:
                server.save_session(old_sid, session, namespace=EDIT_NAMESPACE)
                callback_errors.append(None)
            except Exception as exc:  # the pinned callback exception
                callback_errors.append(exc)

        server.start_background_task(late_save)
        return {'started': True}

    old_link = InProcessLink(server)
    old_sid = old_link.connect_ns(EDIT_NAMESPACE, {'editor': 'ada'})
    assert old_link.call(EDIT_NAMESPACE, 'edit_go',
                         {'name': 'old'}) == {'started': True}
    assert gate.entered.wait(2)
    old_session = eio_session_of(server, old_link.eio_sid)
    assert old_session[EDIT_NAMESPACE]['profile']['name'] == 'old'

    old_link.close()
    time.sleep(0.1)
    assert old_link.eio_sid not in server.eio.sockets

    new_link = InProcessLink(server)
    new_sid = new_link.connect_ns(EDIT_NAMESPACE, {'editor': 'ada'})
    assert new_sid != old_sid
    assert new_link.call(EDIT_NAMESPACE, 'edit_read') == {'profile': None}

    gate.release_now()
    deadline = time.monotonic() + 3.0
    while not callback_errors and time.monotonic() < deadline:
        time.sleep(0.02)
    assert len(callback_errors) == 1
    assert isinstance(callback_errors[0], KeyError)
    assert callback_errors[0].args[0] == 'Session not found'

    time.sleep(0.1)
    new_session = eio_session_of(server, new_link.eio_sid)
    assert new_session[EDIT_NAMESPACE].get('profile') is None
    assert new_link.call(EDIT_NAMESPACE, 'edit_read') == {'profile': None}
    old_link.close()
    new_link.close()


# ---------------------------------------------------------------------------
# Real local socket server over TCP + WebSocket (runs when binding allowed)
# ---------------------------------------------------------------------------
def test_real_websocket_local_server_full_race():
    pytest.importorskip('simple_websocket')
    gate = CallbackGate()
    server, service = build_service(gate=gate)
    httpd = LoopbackSocketServer(server)
    try:
        httpd.start()
    except OSError as exc:
        server.shutdown()
        pytest.skip('local loopback binding unavailable: %r' % exc)
    old_link = None
    new_link = None
    try:
        old_link = SocketLink(httpd.url)
        report, new_link = assert_full_reconnect_race(
            server, service, old_link,
            lambda: SocketLink(httpd.url), gate)
        assert report['old_eio_sid'] != report['new_eio_sid']
        # The raw clients really spoke Engine.IO over the loopback socket.
        assert old_link.eio_sid and new_link.eio_sid
    finally:
        if old_link is not None:
            old_link.close()
        if new_link is not None:
            new_link.close()
        httpd.stop()


def test_real_websocket_same_transport_namespace_reconnect():
    pytest.importorskip('simple_websocket')
    gate = CallbackGate()
    server, service = build_service(gate=gate)
    httpd = LoopbackSocketServer(server)
    try:
        httpd.start()
    except OSError as exc:
        server.shutdown()
        pytest.skip('local loopback binding unavailable: %r' % exc)
    link = None
    try:
        link = SocketLink(httpd.url)
        assert_same_transport_namespace_reconnect(
            server, service, link, gate)
    finally:
        if link is not None:
            link.close()
        httpd.stop()
