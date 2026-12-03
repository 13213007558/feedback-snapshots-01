# test_channel.py

import pytest
from socket import *
from curio.channel import Connection, Channel, AuthenticationError, CHALLENGE, AUTH_MESSAGE_LENGTH
from curio.io import SocketStream, Socket
from curio import spawn, sleep, CancelledError, TaskTimeout, timeout_after, TaskError, TaskGroup, \
    Event, Queue, TaskCancelled
import copy
import hmac
import os
import sys

@pytest.fixture
def conns():
    sock1, sock2 = socketpair()
    sock1_s = SocketStream(sock1)
    sock2_s = SocketStream(sock2)
    c1 = Connection(sock1_s, sock1_s)
    c2 = Connection(sock2_s, sock2_s)
    return (c1, c2)

def test_connection_hello(kernel, conns):
    results = []

    async def server(c):
        async with c:
            await c.send('server hello world')
            results.append(await c.recv())

    async def client(c):
        async with c:
            msg = await c.recv()
            results.append(msg)
            await c.send('client hello world')

    async def main(c1, c2):
        async with TaskGroup() as g:
            await g.spawn(server, c1)
            await g.spawn(client, c2)

    kernel.run(main(*conns))
    assert results == ['server hello world',
                       'client hello world']


def test_connection_hello_bytes(kernel, conns):
    results = []

    async def server(c):
        async with c:
            await c.send(b'server hello world')
            results.append(await c.recv())

    async def client(c):
        async with c:
            msg = await c.recv()
            results.append(msg)
            await c.send(b'client hello world')

    async def main(c1, c2):
        async with TaskGroup() as g:
            await g.spawn(server, c1)
            await g.spawn(client, c2)

    kernel.run(main(*conns))
    assert results == [b'server hello world',
                       b'client hello world']


def test_connection_large(kernel, conns):
    results = []
    data = list(range(1000000))

    async def server(c):
        async with c:
            await c.send(data)
            results.append(await c.recv())

    async def client(c):
        async with c:
            msg = await c.recv()
            results.append(msg)
            await c.send(len(msg))

    async def main(c1, c2):
        async with TaskGroup() as g:
            await g.spawn(server, c1)
            await g.spawn(client, c2)

    kernel.run(main(*conns))
    assert results == [data,
                       len(data)]


def test_connection_auth(kernel, conns):
    results = []

    async def server(c):
        async with c:
            await c.authenticate_server(b'peekaboo')
            await c.send('server hello world')
            results.append(await c.recv())

    async def client(c):
        async with c:
            await c.authenticate_client(b'peekaboo')
            msg = await c.recv()
            results.append(msg)
            await c.send('client hello world')

    async def main(c1, c2):
        async with TaskGroup() as g:
            await g.spawn(server, c1)
            await g.spawn(client, c2)

    kernel.run(main(*conns))

    assert results == ['server hello world',
                       'client hello world']



def test_connection_auth_fail(kernel, conns):
    async def server(c):
        async with c:
            with pytest.raises(AuthenticationError):
                await c.authenticate_server(b'peekaboo')

    async def client(c):
        async with c:
            with pytest.raises(AuthenticationError):
                await c.authenticate_client(b'what?')

    async def main(c1, c2):
        async with TaskGroup() as g:
            await g.spawn(server, c1)
            await g.spawn(client, c2)

    kernel.run(main(*conns))


def test_connection_send_partial_bytes(kernel, conns):
    results = []
    data = b'abcdefghijklmnopqrstuvwxyz'

    async def server(c):
        async with c:
            await c.send_bytes(data, offset=5, size=10)
            results.append(await c.recv())
            await c.send_bytes(data, offset=5)
            results.append(await c.recv())
            await c.send_bytes(data, size=10)
            results.append(await c.recv())

            # Try some bad inputs
            try:
                await c.send_bytes(data, offset=50)
            except ValueError as e:
                results.append(str(e))

            try:
                await c.send_bytes(data, size=50)
            except ValueError as e:
                results.append(str(e))

            try:
                await c.send_bytes(data, offset=-10)
            except ValueError as e:
                results.append(str(e))

            try:
                await c.send_bytes(data, size=-10)
            except ValueError as e:
                results.append(str(e))

    async def client(c):
        async with c:
            msg = await c.recv_bytes()
            results.append(msg)
            await c.send(len(msg))
            msg = await c.recv_bytes()
            results.append(msg)
            await c.send(len(msg))
            msg = await c.recv_bytes()
            results.append(msg)
            await c.send(len(msg))

    async def main(c1, c2):
        async with TaskGroup() as g:
            await g.spawn(server, c1)
            await g.spawn(client, c2)

    kernel.run(main(*conns))
    assert results == [data[5:15], 10,
                       data[5:], len(data[5:]),
                       data[:10], 10,
                       'buffer length < offset',
                       'buffer length < offset + size',
                       'offset is negative',
                       'size is negative',

                       ]

@pytest.mark.skipif(sys.platform.startswith("win"),
                    reason="not supported on Windows")
def test_connection_from_connection(kernel):
    import multiprocessing
    p1, p2 = multiprocessing.Pipe()
    c1 = Connection.from_Connection(p1)
    c2 = Connection.from_Connection(p2)

    results = []

    async def server(c):
        async with c:
            await c.send('server hello world')
            results.append(await c.recv())

    async def client(c):
        async with c:
            msg = await c.recv()
            results.append(msg)
            await c.send('client hello world')

    async def main(c1, c2):
        async with TaskGroup() as g:
            await g.spawn(server, c1)
            await g.spawn(client, c2)

    kernel.run(main(c1, c2))
    assert results == ['server hello world',
                       'client hello world']


def test_connection_recv_cancel(kernel, conns):
    results = []

    async def client(c):
        async with c:
            try:
                msg = await c.recv()
                results.append(msg)
            except CancelledError:
                results.append('cancel')

    async def main(c):
        task = await spawn(client, c)
        await sleep(1)
        await task.cancel()
        results.append('done cancel')

    c1, c2 = conns
    kernel.run(main(c2))
    assert results == ['cancel', 'done cancel']


def test_connection_recv_timeout(kernel, conns):
    results = []

    async def client(c):
        try:
            msg = await timeout_after(1.0, c.recv())
            results.append(msg)
        except TaskTimeout:
            results.append('timeout')

    async def main(c):
        task = await spawn(client, c)
        await task.join()
        results.append('done')

    c1, c2 = conns
    kernel.run(main(c2))
    assert results == ['timeout', 'done']


def test_connection_send_cancel(kernel, conns):
    results = []

    async def client(c):
        async with c:
            try:
                msg = 'x' * 10000000   # Should be large enough to cause send blocking
                await c.send(msg)
                await c.send(msg)  # Send twice to get blocking
                results.append('success')
            except CancelledError:
                results.append('cancel')

    async def main(c):
        task = await spawn(client, c)
        await sleep(1)
        await task.cancel()
        results.append('done cancel')

    c1, c2 = conns
    kernel.run(main(c2))
    assert results == ['cancel', 'done cancel']


def test_connection_send_timeout(kernel, conns):
    results = []

    async def client(c):
        try:
            msg = 'x' * 10000000
            await timeout_after(1, c.send(msg))
            await timeout_after(1, c.send(msg))
            results.append('success')
        except TaskTimeout:
            results.append('timeout')

    async def main(c):
        task = await spawn(client, c)
        await task.join()
        results.append('done')

    c1, c2 = conns
    kernel.run(main(c2))
    assert results == ['timeout', 'done']


@pytest.fixture
def chs():
    ch1 = Channel(('localhost', 0))
    ch1.bind()
    ch2 = copy.deepcopy(ch1)
    return ch1, ch2

def test_channel_hello(kernel, chs):
    results = []

    async def server(ch):
        c = await ch.accept()
        async with c:
            await c.send('server hello world')
            results.append(await c.recv())

    async def client(ch):
        c = await ch.connect()
        async with c:
            msg = await c.recv()
            results.append(msg)
            await c.send('client hello world')

    async def main(ch1, ch2):
        async with TaskGroup() as g:
            await g.spawn(server, ch1)
            await g.spawn(client, ch2)

    kernel.run(main(*chs))
    assert results == ['server hello world',
                       'client hello world']


def test_channel_hello_auth(kernel, chs):
    results = []

    async def server(ch):
        c = await ch.accept(authkey=b'peekaboo')
        async with c:
            await c.send('server hello world')
            results.append(await c.recv())

    async def client(ch):
        c = await ch.connect(authkey=b'peekaboo')
        async with c:
            msg = await c.recv()
            results.append(msg)
            await c.send('client hello world')

    async def main(ch1, ch2):
        async with TaskGroup() as g:
            await g.spawn(server, ch1)
            await g.spawn(client, ch2)

    kernel.run(main(*chs))
    assert results == ['server hello world',
                       'client hello world']


def test_channel_hello_auth_fail(kernel, chs):

    async def server(ch):
        c = await ch.accept(authkey=b'peekaboo')
        async with c:
            await c.send('server hello world')

    async def client(ch):
        with pytest.raises(AuthenticationError):
            c = await ch.connect(authkey=b'what?')

    async def main(ch1, ch2):
        t1 = await spawn(server, ch1)
        t2 = await spawn(client, ch2)
        await t2.join()
        await t1.cancel()

    kernel.run(main(*chs))

def test_recv_bytes_into(kernel, chs):
    import array
    results = { }
    async def client(ch):
        c = await ch.connect(authkey=b'peekaboo')
        a = array.array('i', [0]*100000)
        nrecv = await c.recv_bytes_into(a)
        results['nrecv'] = nrecv
        results['got'] = a
        await c.close()

    async def server(serv):
        c = await serv.accept(authkey=b'peekaboo')
        a = array.array('i', range(100000))
        nsent = await c.send_bytes(a)
        results['nsent'] = nsent
        results['sent'] = a
        await c.close()

    async def main(ch1, ch2):
        t1 = await spawn(server(ch1))
        t2 = await spawn(client(ch2))
        await t1.join()
        await t2.join()

    kernel.run(main, *chs)
    assert results['nrecv'] == results['nsent']
    assert results['got'] == results['sent']


# ----------------------------------------------------------------------
# Handoff tests.  These tests exercise the ownership rules for
# connections established by Channel.accept() and Channel.connect():
# a successfully confirmed connection belongs to the caller, whereas an
# endpoint that was never delivered is reclaimed (closed exactly once)
# by accept()/connect() itself.  Everything is driven over socketpairs
# with events providing a pausable timeline, so no binding is required.

class CloseCountingSocket:
    '''
    Wrapper around a real socket that counts close() calls.
    '''
    def __init__(self, sock):
        self._sock = sock
        self.close_count = 0

    def __getattr__(self, name):
        return getattr(self._sock, name)

    def close(self):
        self.close_count += 1
        self._sock.close()


class StubListener:
    '''
    Stands in for a bound listening socket on a Channel.  Hands out
    one end of a socketpair fed to it by a fake client.
    '''
    def __init__(self):
        self._incoming = Queue()

    async def accept(self):
        return await self._incoming.get()

    async def feed(self, client, addr=('stub', 0)):
        await self._incoming.put((client, addr))

    async def close(self):
        pass


class PreconnectedSocket(Socket):
    '''
    A curio Socket that is already paired with a peer.  connect() is
    a no-op so that Channel.connect() can be tested without binding.
    '''
    async def connect(self, address):
        self.connected_address = address


def make_accept_channel():
    '''
    Returns (channel, listener, counted, peer, peer_stream) where channel
    is a Channel with a stub listener, counted is a CloseCountingSocket
    handed to accepted clients, and peer/peer_stream drive the other
    end of the socketpair.
    '''
    s1, s2 = socketpair()
    counted = CloseCountingSocket(s1)
    listener = StubListener()
    ch = Channel(('stub', 0))
    ch.sock = listener
    peer_stream = SocketStream(s2)
    peer = Connection(peer_stream, peer_stream)
    return ch, listener, counted, peer, peer_stream


def make_connect_channel(monkeypatch):
    '''
    Returns (channel, counted, peer, peer_stream) where channel is a
    Channel whose connect() produces a PreconnectedSocket over a
    socketpair.  peer/peer_stream drive the other end.
    '''
    s1, s2 = socketpair()
    counted = CloseCountingSocket(s1)
    monkeypatch.setattr('curio.channel.socket.socket',
                        lambda family, socktype: PreconnectedSocket(counted))
    ch = Channel(('stub', 0))
    peer_stream = SocketStream(s2)
    peer = Connection(peer_stream, peer_stream)
    return ch, counted, peer, peer_stream


def test_channel_accept_handoff_normal(kernel):
    # A normal connection and a single message send, on a pausable timeline
    results = {}
    ch, listener, counted, peer, peer_stream = make_accept_channel()
    replied = Event()

    async def acceptor():
        async with await ch.accept(authkey=b'peekaboo') as c:
            results['accepted'] = c
            await c.send('server hello')
            results['owner_read'] = await c.recv()
            await replied.wait()       # pause here, holding the channel open

    async def fake_client():
        await listener.feed(Socket(counted))
        await peer.authenticate_client(b'peekaboo')
        results['client_read'] = await peer.recv()
        await peer.send('client reply')
        await replied.set()
        results['client_eof'] = await peer_stream.read(100)

    async def main():
        t_accept = await spawn(acceptor)
        t_client = await spawn(fake_client)
        await t_accept.join()
        await t_client.join()

    kernel.run(main)
    assert results['client_read'] == 'server hello'
    assert results['owner_read'] == 'client reply'
    assert results['client_eof'] == b''
    assert counted.close_count == 1


def test_channel_accept_cancel_before_confirm(kernel):
    # Cancellation before the receive-confirmation: the undelivered
    # endpoint is reclaimed by accept() itself
    results = {}
    ch, listener, counted, peer, peer_stream = make_accept_channel()
    challenge_seen = Event()
    pause = Event()

    async def acceptor():
        try:
            c = await ch.accept(authkey=b'peekaboo')
            results['accepted'] = c
        except CancelledError as e:
            results['accept_abandoned'] = e

    async def fake_client():
        await listener.feed(Socket(counted))
        msg = await peer.recv_bytes(maxlength=256)
        results['client_read'] = msg[:len(CHALLENGE)]
        await challenge_seen.set()
        await pause.wait()             # withhold the auth response
        results['client_eof'] = await peer_stream.read(100)

    async def main():
        t_accept = await spawn(acceptor)
        t_client = await spawn(fake_client)
        await challenge_seen.wait()    # handshake paused before confirmation
        await t_accept.cancel()        # abandon the accept
        await t_accept.cancel()        # duplicate cancellation is a no-op
        await pause.set()
        await t_client.join()

    kernel.run(main)
    assert results['client_read'] == CHALLENGE
    assert results['client_eof'] == b''
    assert isinstance(results['accept_abandoned'], TaskCancelled)
    assert 'accepted' not in results
    assert counted.close_count == 1


def test_channel_accept_cancel_after_confirm(kernel):
    # Cancellation after the receive-confirmation: the confirmed owner
    # keeps using the channel and closes it exactly once
    results = {}
    ch, listener, counted, peer, peer_stream = make_accept_channel()
    delivered = Event()
    parked = Event()

    async def acceptor():
        async with await ch.accept(authkey=b'peekaboo') as c:
            results['accepted'] = c
            await c.send('server hello')
            results['owner_read'] = await c.recv()
            await delivered.set()
            await parked.wait()        # never set; cancelled here

    async def fake_client():
        await listener.feed(Socket(counted))
        await peer.authenticate_client(b'peekaboo')
        results['client_read'] = await peer.recv()
        await peer.send('client reply')
        results['client_eof'] = await peer_stream.read(100)

    async def main():
        t_accept = await spawn(acceptor)
        t_client = await spawn(fake_client)
        await delivered.wait()         # confirmed owner actively using the channel
        await t_accept.cancel()
        await t_accept.cancel()        # duplicate cancellation is a no-op
        await t_client.join()

    kernel.run(main)
    assert results['client_read'] == 'server hello'
    assert results['owner_read'] == 'client reply'
    assert results['client_eof'] == b''
    assert counted.close_count == 1


def test_channel_accept_timeout_reclaim(kernel):
    # A handshake that never completes is reclaimed by accept() after
    # its timeout; accept() moves on and delivers the next connection
    results = {}
    listener = StubListener()
    ch = Channel(('stub', 0))
    ch.sock = listener

    s1a, s1b = socketpair()
    counted1 = CloseCountingSocket(s1a)
    peer1_stream = SocketStream(s1b)
    peer1 = Connection(peer1_stream, peer1_stream)

    s2a, s2b = socketpair()
    counted2 = CloseCountingSocket(s2a)
    peer2_stream = SocketStream(s2b)
    peer2 = Connection(peer2_stream, peer2_stream)

    async def acceptor():
        async with await ch.accept(authkey=b'peekaboo') as c:
            results['accepted'] = c
            await c.send('welcome aboard')

    async def silent_client():
        await listener.feed(Socket(counted1))
        await peer1.recv_bytes(maxlength=256)   # read the challenge, stay silent
        results['peer1_eof'] = await peer1_stream.read(100)

    async def good_client():
        await sleep(1.5)                        # let the first handshake time out
        await listener.feed(Socket(counted2))
        await peer2.authenticate_client(b'peekaboo')
        results['peer2_read'] = await peer2.recv()
        results['peer2_eof'] = await peer2_stream.read(100)

    async def main():
        t_accept = await spawn(acceptor)
        t1 = await spawn(silent_client)
        t2 = await spawn(good_client)
        await t1.join()
        await t2.join()
        await t_accept.join()

    kernel.run(main)
    assert results['peer1_eof'] == b''
    assert results['peer2_read'] == 'welcome aboard'
    assert results['peer2_eof'] == b''
    assert counted1.close_count == 1
    assert counted2.close_count == 1


def test_channel_connect_handoff_normal(kernel, monkeypatch):
    # A normal outgoing connection and a single message send
    results = {}
    ch, counted, peer, peer_stream = make_connect_channel(monkeypatch)
    replied = Event()

    async def connector():
        async with await ch.connect(authkey=b'peekaboo') as c:
            results['connected'] = c
            await c.send('client hello')
            results['owner_read'] = await c.recv()
            await replied.wait()       # pause here, holding the channel open

    async def fake_server():
        await peer.authenticate_server(b'peekaboo')
        results['server_read'] = await peer.recv()
        await peer.send('server reply')
        await replied.set()
        results['server_eof'] = await peer_stream.read(100)

    async def main():
        t_server = await spawn(fake_server)
        t_connect = await spawn(connector)
        await t_connect.join()
        await t_server.join()

    kernel.run(main)
    assert results['server_read'] == 'client hello'
    assert results['owner_read'] == 'server reply'
    assert results['server_eof'] == b''
    assert counted.close_count == 1


def test_channel_connect_cancel_before_confirm(kernel, monkeypatch):
    # Cancellation before the receive-confirmation (WELCOME withheld):
    # the undelivered endpoint is reclaimed by connect() itself
    results = {}
    ch, counted, peer, peer_stream = make_connect_channel(monkeypatch)
    digest_seen = Event()
    pause = Event()

    async def connector():
        try:
            c = await ch.connect(authkey=b'peekaboo')
            results['connected'] = c
        except CancelledError as e:
            results['connect_abandoned'] = e

    async def fake_server():
        message = os.urandom(AUTH_MESSAGE_LENGTH)
        await peer.send_bytes(CHALLENGE + message)
        digest = hmac.new(b'peekaboo', message, 'md5').digest()
        response = await peer.recv_bytes(maxlength=256)
        results['server_got_digest'] = (response == digest)
        await digest_seen.set()
        await pause.wait()             # withhold the WELCOME confirmation
        results['server_eof'] = await peer_stream.read(100)

    async def main():
        t_server = await spawn(fake_server)
        t_connect = await spawn(connector)
        await digest_seen.wait()       # handshake paused before confirmation
        await t_connect.cancel()       # abandon the connect
        await t_connect.cancel()       # duplicate cancellation is a no-op
        await pause.set()
        await t_server.join()

    kernel.run(main)
    assert results['server_got_digest'] is True
    assert results['server_eof'] == b''
    assert isinstance(results['connect_abandoned'], TaskCancelled)
    assert 'connected' not in results
    assert counted.close_count == 1


def test_channel_connect_cancel_after_confirm(kernel, monkeypatch):
    # Cancellation after the receive-confirmation: the confirmed owner
    # keeps using the channel and closes it exactly once
    results = {}
    ch, counted, peer, peer_stream = make_connect_channel(monkeypatch)
    delivered = Event()
    parked = Event()

    async def connector():
        async with await ch.connect(authkey=b'peekaboo') as c:
            results['connected'] = c
            await c.send('client hello')
            results['owner_read'] = await c.recv()
            await delivered.set()
            await parked.wait()        # never set; cancelled here

    async def fake_server():
        await peer.authenticate_server(b'peekaboo')
        results['server_read'] = await peer.recv()
        await peer.send('server reply')
        results['server_eof'] = await peer_stream.read(100)

    async def main():
        t_server = await spawn(fake_server)
        t_connect = await spawn(connector)
        await delivered.wait()         # confirmed owner actively using the channel
        await t_connect.cancel()
        await t_connect.cancel()       # duplicate cancellation is a no-op
        await t_server.join()

    kernel.run(main)
    assert results['server_read'] == 'client hello'
    assert results['owner_read'] == 'server reply'
    assert results['server_eof'] == b''
    assert counted.close_count == 1


def test_channel_connect_auth_fail_reclaim(kernel, monkeypatch):
    # A rejected authentication leaves no connection behind: connect()
    # reclaims the undelivered endpoint before raising
    results = {}
    ch, counted, peer, peer_stream = make_connect_channel(monkeypatch)

    async def fake_server():
        with pytest.raises(AuthenticationError):
            await peer.authenticate_server(b'right-key')
        results['server_eof'] = await peer_stream.read(100)

    async def main():
        t_server = await spawn(fake_server)
        with pytest.raises(AuthenticationError):
            await ch.connect(authkey=b'wrong-key')
        await t_server.join()

    kernel.run(main)
    assert results['server_eof'] == b''
    assert counted.close_count == 1


def test_channel_connect_failure_reclaim(kernel, monkeypatch):
    # If the underlying connect() itself fails, the endpoint is
    # reclaimed exactly once
    results = {}
    s1, s2 = socketpair()
    counted = CloseCountingSocket(s1)

    class FailingSocket(Socket):
        async def connect(self, address):
            raise OSError('connection refused')

    monkeypatch.setattr('curio.channel.socket.socket',
                        lambda family, socktype: FailingSocket(counted))
    ch = Channel(('stub', 0))

    async def main():
        with pytest.raises(OSError):
            await ch.connect()

    kernel.run(main)
    s2.close()
    assert counted.close_count == 1
