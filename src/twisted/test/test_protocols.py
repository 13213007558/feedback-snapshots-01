# Copyright (c) Twisted Matrix Laboratories.
# See LICENSE for details.

"""
Test cases for twisted.protocols package.
"""

from zope.interface import implementer

from twisted.internet import address, defer, interfaces, protocol, reactor
from twisted.protocols import portforward, wire
from twisted.python.compat import iterbytes
from twisted.test import proto_helpers
from twisted.trial import unittest


class WireTests(unittest.TestCase):
    """
    Test wire protocols.
    """

    def test_echo(self):
        """
        Test wire.Echo protocol: send some data and check it send it back.
        """
        t = proto_helpers.StringTransport()
        a = wire.Echo()
        a.makeConnection(t)
        a.dataReceived(b"hello")
        a.dataReceived(b"world")
        a.dataReceived(b"how")
        a.dataReceived(b"are")
        a.dataReceived(b"you")
        self.assertEqual(t.value(), b"helloworldhowareyou")

    def test_who(self):
        """
        Test wire.Who protocol.
        """
        t = proto_helpers.StringTransport()
        a = wire.Who()
        a.makeConnection(t)
        self.assertEqual(t.value(), b"root\r\n")

    def test_QOTD(self):
        """
        Test wire.QOTD protocol.
        """
        t = proto_helpers.StringTransport()
        a = wire.QOTD()
        a.makeConnection(t)
        self.assertEqual(t.value(), b"An apple a day keeps the doctor away.\r\n")

    def test_discard(self):
        """
        Test wire.Discard protocol.
        """
        t = proto_helpers.StringTransport()
        a = wire.Discard()
        a.makeConnection(t)
        a.dataReceived(b"hello")
        a.dataReceived(b"world")
        a.dataReceived(b"how")
        a.dataReceived(b"are")
        a.dataReceived(b"you")
        self.assertEqual(t.value(), b"")


class TestableProxyClientFactory(portforward.ProxyClientFactory):
    """
    Test proxy client factory that keeps the last created protocol instance.

    @ivar protoInstance: the last instance of the protocol.
    @type protoInstance: L{portforward.ProxyClient}
    """

    def buildProtocol(self, addr):
        """
        Create the protocol instance and keeps track of it.
        """
        proto = portforward.ProxyClientFactory.buildProtocol(self, addr)
        self.protoInstance = proto
        return proto


class TestableProxyFactory(portforward.ProxyFactory):
    """
    Test proxy factory that keeps the last created protocol instance.

    @ivar protoInstance: the last instance of the protocol.
    @type protoInstance: L{portforward.ProxyServer}

    @ivar clientFactoryInstance: client factory used by C{protoInstance} to
        create forward connections.
    @type clientFactoryInstance: L{TestableProxyClientFactory}
    """

    def buildProtocol(self, addr):
        """
        Create the protocol instance, keeps track of it, and makes it use
        C{clientFactoryInstance} as client factory.
        """
        proto = portforward.ProxyFactory.buildProtocol(self, addr)
        self.clientFactoryInstance = TestableProxyClientFactory()
        # Force the use of this specific instance
        proto.clientProtocolFactory = lambda: self.clientFactoryInstance
        self.protoInstance = proto
        return proto


class PortforwardingTests(unittest.TestCase):
    """
    Test port forwarding.
    """

    def setUp(self):
        self.serverProtocol = wire.Echo()
        self.clientProtocol = protocol.Protocol()
        self.openPorts = []

    def tearDown(self):
        try:
            self.proxyServerFactory.protoInstance.transport.loseConnection()
        except AttributeError:
            pass
        try:
            pi = self.proxyServerFactory.clientFactoryInstance.protoInstance
            pi.transport.loseConnection()
        except AttributeError:
            pass
        try:
            self.clientProtocol.transport.loseConnection()
        except AttributeError:
            pass
        try:
            self.serverProtocol.transport.loseConnection()
        except AttributeError:
            pass
        return defer.gatherResults(
            [defer.maybeDeferred(p.stopListening) for p in self.openPorts]
        )

    def test_portforward(self):
        """
        Test port forwarding through Echo protocol.
        """
        realServerFactory = protocol.ServerFactory()
        realServerFactory.protocol = lambda: self.serverProtocol
        realServerPort = reactor.listenTCP(0, realServerFactory, interface="127.0.0.1")
        self.openPorts.append(realServerPort)
        self.proxyServerFactory = TestableProxyFactory(
            "127.0.0.1", realServerPort.getHost().port
        )
        proxyServerPort = reactor.listenTCP(
            0, self.proxyServerFactory, interface="127.0.0.1"
        )
        self.openPorts.append(proxyServerPort)

        nBytes = 1000
        received = []
        d = defer.Deferred()

        def testDataReceived(data):
            received.extend(iterbytes(data))
            if len(received) >= nBytes:
                self.assertEqual(b"".join(received), b"x" * nBytes)
                d.callback(None)

        self.clientProtocol.dataReceived = testDataReceived

        def testConnectionMade():
            self.clientProtocol.transport.write(b"x" * nBytes)

        self.clientProtocol.connectionMade = testConnectionMade

        clientFactory = protocol.ClientFactory()
        clientFactory.protocol = lambda: self.clientProtocol

        reactor.connectTCP("127.0.0.1", proxyServerPort.getHost().port, clientFactory)

        return d

    def test_registerProducers(self):
        """
        The proxy client registers itself as a producer of the proxy server and
        vice versa.
        """
        # create a ProxyServer instance
        addr = address.IPv4Address("TCP", "127.0.0.1", 0)
        server = portforward.ProxyFactory("127.0.0.1", 0).buildProtocol(addr)

        # set the reactor for this test
        reactor = proto_helpers.MemoryReactor()
        server.reactor = reactor

        # make the connection
        serverTransport = proto_helpers.StringTransport()
        server.makeConnection(serverTransport)

        # check that the ProxyClientFactory is connecting to the backend
        self.assertEqual(len(reactor.tcpClients), 1)
        # get the factory instance and check it's the one we expect
        host, port, clientFactory, timeout, _ = reactor.tcpClients[0]
        self.assertIsInstance(clientFactory, portforward.ProxyClientFactory)

        # Connect it
        client = clientFactory.buildProtocol(addr)
        clientTransport = proto_helpers.StringTransport()
        client.makeConnection(clientTransport)

        # check that the producers are registered
        self.assertIs(clientTransport.producer, serverTransport)
        self.assertIs(serverTransport.producer, clientTransport)
        # check the streaming attribute in both transports
        self.assertTrue(clientTransport.streaming)
        self.assertTrue(serverTransport.streaming)


class _DeferredOutputTransport(proto_helpers.StringTransport):
    """
    An in-memory transport which buffers data until it is explicitly
    flushed, with a send buffer that applies backpressure to its producer.
    """

    def __init__(self):
        proto_helpers.StringTransport.__init__(self)
        self.pending: list[bytes] = []
        self.flushed = b""
        self.writeHalfClosed = False

    def write(self, data):
        self.pending.append(data)

    def loseWriteConnection(self):
        self.writeDisconnecting = True

    def value(self):
        return self.flushed + b"".join(self.pending)

    def flush(self, amount=None):
        """
        Send up to C{amount} bytes from the buffer, or all of it when
        C{amount} is L{None}.  Once the buffer empties, deliver any pending
        write half-close notification.
        """
        if not self.pending:
            self._maybeWriteConnectionLost()
            return
        data = b"".join(self.pending)
        if amount is None:
            amount = len(data)
        sent, rest = data[:amount], data[amount:]
        self.pending = [rest] if rest else []
        self.flushed += sent
        if not self.pending:
            self._maybeWriteConnectionLost()

    def _maybeWriteConnectionLost(self):
        if self.writeDisconnecting and not self.writeHalfClosed:
            self.writeHalfClosed = True
            p = interfaces.IHalfCloseableProtocol(
                getattr(self, "protocol", None), None
            )
            if p is not None:
                p.writeConnectionLost()

    def getOutboundBufferSize(self):
        return sum(len(d) for d in self.pending)

    def getOutboundReadSize(self):
        if self.outboundBufferLimit is None:
            return self.bufferSize
        free = self.getOutboundBufferLimit() - self.getOutboundBufferSize()
        return max(1, min(self.bufferSize, free))


class HalfCloseTests(unittest.TestCase):
    """
    Tests for end-of-stream forwarding in L{portforward}.
    """

    def setUp(self):
        self._oldBudget = portforward.getOutboundBufferBudget()
        self.addCleanup(portforward.setOutboundBufferBudget, self._oldBudget)
        self._pairs = []
        self.addCleanup(self._tearDownPairs)

    def test_defaultBudget(self):
        """
        By default, the outbound buffering budget is 12 MiB.
        """
        portforward.setOutboundBufferBudget(None)
        self.assertIsNone(portforward.getOutboundBufferBudget())
        portforward.setOutboundBufferBudget(
            portforward.DEFAULT_OUTBOUND_BUFFER_BUDGET
        )
        self.assertEqual(
            portforward.getOutboundBufferBudget(),
            portforward.DEFAULT_OUTBOUND_BUFFER_BUDGET,
        )
        self.assertEqual(
            portforward.DEFAULT_OUTBOUND_BUFFER_BUDGET, 12 * 1024 * 1024
        )

    def _tearDownPairs(self):
        """
        Disconnect every pair created by this test so that none of them
        contributes to the process-wide buffer budget for later tests.
        """
        for server, client in self._pairs:
            for p in server, client:
                p.peer = None
                p._leaveForwarding()
            server.peer = client.peer = None

    def _makePair(self):
        """
        Build a connected proxy server/client pair using in-memory transports.

        @return: A 2-tuple of the server protocol and the client protocol.
        """
        addr = address.IPv4Address("TCP", "127.0.0.1", 0)
        factory = portforward.ProxyFactory("127.0.0.1", 0)
        server = factory.buildProtocol(addr)
        server.reactor = proto_helpers.MemoryReactor()
        serverTransport = _DeferredOutputTransport()
        server.makeConnection(serverTransport)
        clientFactory = server.clientProtocolFactory()
        clientFactory.setServer(server)
        client = clientFactory.buildProtocol(addr)
        clientTransport = _DeferredOutputTransport()
        client.makeConnection(clientTransport)
        self._pairs.append((server, client))
        return server, client

    def test_halfCloseDeliversQueuedData(self):
        """
        When the source half-closes its write side while the destination still
        has data queued, the end-of-stream is queued behind that data and the
        queued data is delivered first.  Neither connection is closed early.
        """
        server, client = self._makePair()
        server.dataReceived(b"payload")
        self.assertEqual(client.transport.getOutboundBufferSize(), 7)
        self.assertEqual(client.transport.value(), b"payload")

        # Notification that the source's write side is closed arrives.  It
        # must not close the connection that still has queued data.
        server.readConnectionLost()
        self.assertTrue(client.transport.writeDisconnecting)
        self.assertFalse(client.transport.disconnecting)
        self.assertFalse(server.transport.disconnecting)
        self.assertEqual(client.transport.getOutboundBufferSize(), 7)

        client.transport.flush(3)
        self.assertEqual(client.transport.flushed, b"pay")
        self.assertFalse(client.transport.writeHalfClosed)
        client.transport.flush()
        self.assertEqual(client.transport.value(), b"payload")
        self.assertTrue(client.transport.writeHalfClosed)
        self.assertFalse(client.transport.disconnecting)

    def test_endOfStreamSurvivesPausedProducer(self):
        """
        An end-of-stream is delivered even when the producer registered with
        the transport has been paused to apply backpressure.
        """
        server, client = self._makePair()
        server.dataReceived(b"queued")
        self.assertEqual(client.transport.getOutboundBufferSize(), 6)
        # Simulate a transport with a paused streaming producer, as would
        # happen when the peer's application is not reading.
        client.transport.producerPaused = True
        server.readConnectionLost()
        self.assertTrue(client.transport.writeDisconnecting)
        client.transport.flush()
        self.assertTrue(client.transport.writeHalfClosed)
        self.assertEqual(client.transport.value(), b"queued")

    def test_bothDirectionsHalfClose(self):
        """
        Each direction's end-of-stream is forwarded independently, and a
        connection is only closed when both directions have finished.
        """
        server, client = self._makePair()
        server.readConnectionLost()
        self.assertTrue(client.transport.writeDisconnecting)
        self.assertFalse(server.transport.disconnecting)

        client.readConnectionLost()
        self.assertTrue(server.transport.writeDisconnecting)
        self.assertFalse(client.transport.disconnecting)

        # Once each direction has finished flushing, both sides close.
        server.transport.flush()
        client.transport.flush()

    def test_outboundBudgetAppliesToExistingConnections(self):
        """
        Lowering the outbound buffer budget reconfigures transports which are
        already connected, not only those created afterwards.
        """
        server, client = self._makePair()
        # Two transports share the budget evenly.
        portforward.setOutboundBufferBudget(64 * 1024)
        self.assertEqual(len(portforward.getOutboundBufferStats()), 2)
        self.assertEqual(server.transport.getOutboundBufferLimit(), 32 * 1024)
        self.assertEqual(client.transport.getOutboundBufferLimit(), 32 * 1024)

    def test_outboundBudgetIsDividedAcrossConnections(self):
        """
        The total budget is divided evenly across all live forwarding
        transports.
        """
        server, client = self._makePair()
        portforward.setOutboundBufferBudget(64 * 1024)
        self.assertEqual(server.transport.getOutboundBufferLimit(), 32 * 1024)
        self.assertEqual(client.transport.getOutboundBufferLimit(), 32 * 1024)

        secondServer, secondClient = self._makePair()
        self.assertEqual(server.transport.getOutboundBufferLimit(), 16 * 1024)
        self.assertEqual(secondServer.transport.getOutboundBufferLimit(), 16 * 1024)
        self.assertEqual(secondClient.transport.getOutboundBufferLimit(), 16 * 1024)

    def test_outboundStatsReportBufferedBytes(self):
        """
        L{portforward.getOutboundBufferStats} reports the application-level
        bytes queued for each live transport.
        """
        server, client = self._makePair()
        self.assertEqual(sum(portforward.getOutboundBufferStats().values()), 0)
        server.dataReceived(b"x" * 100)
        # The destination buffers accepted writes until they are flushed, so
        # the application-side reading reports exactly what is queued.
        self.assertEqual(sum(portforward.getOutboundBufferStats().values()), 100)
        client.transport.flush()
        self.assertEqual(sum(portforward.getOutboundBufferStats().values()), 0)
        self.assertEqual(client.transport.value(), b"x" * 100)

    def test_readSizeIsLimitedToOutboundHeadroom(self):
        """
        A transport reads no more from its peer than there is room for in its
        outbound buffer, so a single large read cannot overshoot the limit.
        """
        server, client = self._makePair()
        portforward.setOutboundBufferBudget(64 * 1024)
        # Two transports share the budget, so each may buffer 32 KiB.  Make
        # half of that already outbound.
        client.transport.pending = [b"x" * (16 * 1024)]
        self.assertEqual(client.transport.getOutboundBufferSize(), 16 * 1024)
        self.assertEqual(client.transport.getOutboundReadSize(), 16 * 1024)
        self.assertEqual(client.transport.getOutboundReadSize(), 16 * 1024)
        # A full buffer still allows a minimum read to make progress.
        client.transport.pending = [b"x" * (32 * 1024)]
        self.assertEqual(client.transport.getOutboundBufferSize(), 32 * 1024)
        self.assertEqual(client.transport.getOutboundReadSize(), 1)

    def test_budgetCanBeDisabled(self):
        """
        Setting the budget to L{None} removes the additional limit from
        existing transports.
        """
        server, client = self._makePair()
        portforward.setOutboundBufferBudget(1024)
        self.assertLess(server.transport.getOutboundBufferLimit(), 1024)
        portforward.setOutboundBufferBudget(None)
        self.assertEqual(
            server.transport.getOutboundBufferLimit(), server.transport.bufferSize
        )


@implementer(interfaces.IPushProducer)
class DummyPushProducer:
    """
    A push producer which records the calls made to it.
    """

    def __init__(self):
        self.actions = []

    def pauseProducing(self):
        self.actions.append("pause")

    def resumeProducing(self):
        self.actions.append("resume")

    def stopProducing(self):
        self.actions.append("stop")


class StringTransportTests(unittest.TestCase):
    """
    Test L{proto_helpers.StringTransport} helper behaviour.
    """

    def test_noUnicode(self):
        """
        Test that L{proto_helpers.StringTransport} doesn't accept unicode data.
        """
        s = proto_helpers.StringTransport()
        self.assertRaises(TypeError, s.write, "foo")
