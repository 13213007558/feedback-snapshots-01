# -*- test-case-name: twisted.test.test_protocols.PortforwardingTests -*-
# Copyright (c) Twisted Matrix Laboratories.
# See LICENSE for details.

"""
A simple port forwarder.
"""
from __future__ import annotations

import weakref

from zope.interface import implementer

from twisted.internet import protocol
from twisted.internet.interfaces import (
    IAddress,
    IConsumer,
    IHalfCloseableProtocol,
    IPushProducer,
    IStreamServerEndpoint,
    ITransport,
)

DEFAULT_OUTBOUND_BUFFER_BUDGET = 12 * 1024 * 1024
"""
The default total number of bytes which may be buffered for transmission by
the connections managed by this module.
"""

# Proxy instances which are currently forwarding data, i.e. those which have a
# peer.  Each forwarded connection contributes two members, one for each
# direction.  A weak set is used so that abandoned protocols do not keep the
# budget artificially small.  An empty budget of L{None} disables the limit.
_forwarding: weakref.WeakSet[Proxy] = weakref.WeakSet()

# The total number of bytes which may be buffered by all forwarding
# connections, or L{None} to leave each transport with its own default.
_outboundBufferBudget: int | None = DEFAULT_OUTBOUND_BUFFER_BUDGET


def setOutboundBufferBudget(budget: int | None) -> None:
    """
    Set the total amount of outbound data which may be buffered by the
    forwarding connections in this process, and apply the new limit to the
    connections which are already open.

    Splitting the budget evenly across the live forwarding connections and
    applying it in place means that a busy, slow connection cannot grow
    without bound while unrelated connections remain responsive, without
    requiring the process to be restarted.  Reads from each peer are also
    limited to the free space in that connection's outbound buffer, so the
    limit is respected even when the peer sends a burst of data.

    @param budget: The maximum number of bytes to buffer across all live
        forwarding connections, or L{None} to remove this limit.
    """
    global _outboundBufferBudget
    if budget is not None and budget < 1:
        raise ValueError("budget must be positive")
    _outboundBufferBudget = budget
    _rebalanceOutboundBuffers()


def getOutboundBufferBudget() -> int | None:
    """
    Get the total outbound buffering budget for forwarding connections.

    @return: The budget in bytes, or L{None} if no global limit is in effect.
    """
    return _outboundBufferBudget


def getOutboundBufferStats() -> dict[int, int]:
    """
    Get the number of bytes currently buffered for transmission by each live
    forwarding transport.

    This provides an application-side reading of the send backlog which can be
    compared with the time spent waiting in C{send} calls observed from
    outside the process.

    @return: A mapping from the C{id} of each transport to the number of bytes
        queued for it.
    """
    stats = {}
    for p in list(_forwarding):
        transport = p.transport
        if transport is None:
            continue
        size = getattr(transport, "getOutboundBufferSize", None)
        stats[id(transport)] = 0 if size is None else size()
    return stats


def _rebalanceOutboundBuffers() -> None:
    """
    Divide the current budget evenly among all live forwarding connections
    and apply the result to each transport.

    Both halves of a forwarded connection accept data from the peer, so both
    are counted when dividing the budget.
    """
    members = list(_forwarding)
    if _outboundBufferBudget is None or not members:
        limit: int | None = None
    else:
        limit = max(1, _outboundBufferBudget // len(members))
    for p in members:
        setter = getattr(p.transport, "setOutboundBufferLimit", None)
        if setter is not None:
            setter(limit)


@implementer(IHalfCloseableProtocol)
class Proxy(protocol.Protocol):
    noisy = True
    peer: Proxy | None = None
    factory: protocol.Factory[Proxy]

    _readHalfClosed = False
    _writeHalfClosed = False

    def setPeer(self, peer: Proxy | None) -> None:
        oldPeer = self.peer
        self.peer = peer
        if oldPeer is not None and oldPeer is not peer:
            oldPeer._leaveForwarding()
        if peer is not None:
            self._enterForwarding()
            peer._enterForwarding()

    def connectionLost(self, reason):
        peer = self.peer
        self.peer = None
        self._leaveForwarding()
        if peer is not None and peer.peer is self:
            peer.peer = None
            peer._leaveForwarding()
            peer.transport.loseConnection()
        # The write side of this transport has stopped, so no further
        # half-close notification can arrive for it.
        self._writeHalfClosed = True

    def dataReceived(self, data):
        peer = self.peer
        if peer is not None:
            peer.transport.write(data)

    def readConnectionLost(self):
        """
        The peer which is sending us data has half-closed its write side.

        Relay the end-of-stream to the other connection by half-closing its
        write side, but keep both connections open.  The other connection may
        still have data queued to deliver from the opposite direction, and
        closing it now would discard that queued data.
        """
        self._readHalfClosed = True
        self._forwardEndOfStream()

    def writeConnectionLost(self):
        """
        Our write side finished flushing and has been shut down.

        If the other direction has also finished, close the connection.
        """
        self._writeHalfClosed = True
        if self._readHalfClosed:
            self.transport.loseConnection()

    def _forwardEndOfStream(self) -> None:
        peer = self.peer
        if peer is None or peer._writeHalfClosed:
            return
        transport = peer.transport
        halfClose = getattr(transport, "loseWriteConnection", None)
        if halfClose is not None:
            halfClose()
        else:
            # Some transports (for example simple in-memory test transports)
            # do not support half-closing.  Closing fully at least lets the
            # peer observe the end of the stream.
            transport.loseConnection()

    def _enterForwarding(self) -> None:
        # A protocol may be registered as a peer before its transport is
        # attached, so always reapply the current limit rather than only when
        # the membership changes.
        _forwarding.add(self)
        _rebalanceOutboundBuffers()

    def _leaveForwarding(self) -> None:
        if self in _forwarding:
            _forwarding.discard(self)
            _rebalanceOutboundBuffers()


class ProxyClient(Proxy):
    factory: protocol.Factory[ProxyClient]  # type:ignore

    def connectionMade(self) -> None:
        assert self.peer is not None
        self.peer.setPeer(self)

        # Wire this and the peer transport together to enable
        # flow control (this stops connections from filling
        # this proxy memory when one side produces data at a
        # higher rate than the other can consume).
        self.transport.registerProducer(self.peer.transport, True)  # type:ignore
        self.peer.transport.registerProducer(self.transport, True)  # type:ignore

        # We're connected, everybody can read to their hearts content.
        self.peer.transport.resumeProducing()  # type:ignore


class ProxyClientFactory(protocol.ClientFactory[ProxyClient]):
    protocol = ProxyClient

    def setServer(self, server):
        self.server = server

    def buildProtocol(self, addr: IAddress | None) -> ProxyClient:
        prot = super().buildProtocol(addr)
        assert prot is not None, "peer must build protocol"
        prot.setPeer(self.server)
        return prot

    def clientConnectionFailed(self, connector, reason):
        self.server.transport.loseConnection()


class _MakeTypesHappy(IPushProducer, IConsumer, ITransport):
    """
    L{ProxyServer}'s transport is implicitly assumed to provide several
    interfaces so include them all here.
    """


class ProxyServer(Proxy):
    clientProtocolFactory = ProxyClientFactory
    reactor = None
    transport: _MakeTypesHappy
    factory: ProxyFactory  # type:ignore[assignment]
    endpoint: IStreamServerEndpoint | None

    def connectionMade(self) -> None:
        # Don't read anything from the connecting client until we have
        # somewhere to send it to.
        self.transport.pauseProducing()

        client = self.clientProtocolFactory()
        client.setServer(self)

        if self.reactor is None:
            from twisted.internet import reactor

            self.reactor = reactor
        self.reactor.connectTCP(self.factory.host, self.factory.port, client)


class ProxyFactory(protocol.Factory[ProxyServer]):
    """
    Factory for port forwarder.

    Outbound buffering is limited process-wide; see
    L{setOutboundBufferBudget}.  The limit is applied to connections which
    are already established as well as to new ones.
    """

    protocol = ProxyServer

    def __init__(self, host: str, port: int) -> None:
        self.host = host
        self.port = port
