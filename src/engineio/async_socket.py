import asyncio
import contextlib
import sys
import time

from . import base_socket
from . import exceptions
from . import packet
from . import payload


class AsyncSocket(base_socket.BaseSocket):
    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        # Events that mark the three control points of a long-polling GET
        # request, so that a request cancelled by a reconnecting client can be
        # told apart from one whose response was already handed off to the
        # web adapter:
        #   poll_waiting:      waiting on the queue, no packet taken yet
        #   packets_dequeued:  one or more packets taken from the queue, but
        #                      the HTTP response has not been handed off yet
        #   response_handoff:  the HTTP response was handed off to the web
        #                      adapter and may already be on its way to the
        #                      client
        self.poll_waiting = self.server.create_event()
        self.packets_dequeued = self.server.create_event()
        self.response_handoff = self.server.create_event()
        # packets taken from the queue by the current poll but not yet
        # handed off as an HTTP response
        self._in_flight_packets = []

    async def poll(self):
        """Wait for packets to send to the client."""
        # Reset the per-request control point events. The handoff event is
        # only set by the request handler, once the response leaves the
        # socket, so it is reset here as well; the in-flight list is the
        # authoritative state used when a cancellation races a new poll.
        self.poll_waiting.clear()
        self.packets_dequeued.clear()
        self.response_handoff.clear()
        self._in_flight_packets = []
        self.poll_waiting.set()
        # The blocking queue read runs in a separate, shielded task. If the
        # request task is cancelled while waiting, the queue read is not torn
        # down together with it, which avoids losing a packet that arrives at
        # the same instant. The cancellation handler below either returns such
        # a packet to the queue or cancels the orphaned read cleanly.
        wait_task = asyncio.ensure_future(asyncio.wait_for(
            self.queue.get(),
            self.server.ping_interval + self.server.ping_timeout))
        try:
            first_packet = await asyncio.shield(wait_task)
        except asyncio.TimeoutError:
            raise exceptions.QueueEmpty()
        except asyncio.CancelledError:
            await self._handle_wait_cancellation(wait_task)
            raise
        self.queue.task_done()
        if first_packet is None:
            self._in_flight_packets = []
            self.packets_dequeued.set()
            return []
        packets = [first_packet]
        while True:
            try:
                pkt = self.queue.get_nowait()
                self.queue.task_done()
                if pkt is None:
                    self.queue.put_nowait(None)
                    break
                packets.append(pkt)
            except asyncio.QueueEmpty:
                break
        # Remember the dequeued batch until the response is handed off. A
        # cancellation before that point returns these packets to the queue;
        # a cancellation afterwards must not, since delivery can no longer be
        # ruled out.
        self._in_flight_packets = packets
        self.packets_dequeued.set()
        return packets

    async def _handle_wait_cancellation(self, wait_task):
        """Clean up a poll that was cancelled while blocked on the queue."""
        if wait_task.done() and not wait_task.cancelled():
            # The shielded read had already retrieved a packet before the
            # cancellation was delivered. The cancelled request cannot respond
            # with it, so put it back at the head of the queue.
            try:
                first_packet = wait_task.result()
            except (asyncio.TimeoutError, asyncio.CancelledError):
                first_packet = None
            if first_packet is not None:
                self.queue.task_done()
                await self._requeue_packets([first_packet])
        else:
            # The read is still pending: cancel it so that it does not consume
            # a packet meant for the next poll. Cancelling an asyncio queue
            # getter removes it cleanly from the queue's waiter list.
            wait_task.cancel()
            with contextlib.suppress(asyncio.CancelledError,
                                    asyncio.TimeoutError):
                await wait_task

    async def handle_poll_cancellation(self):
        """Return the current poll's batch to the queue after a cancellation.

        Called when a long-polling GET request is cancelled before its
        response was handed off to the web adapter. Packets already handed
        off are kept as known state and are never re-queued, since the server
        cannot tell whether the client received them.
        """
        if self.response_handoff.is_set():
            return
        packets = self._in_flight_packets
        self._in_flight_packets = []
        await self._requeue_packets(packets)

    def mark_response_handoff(self):
        """Record that the HTTP response for the current poll was handed off
        to the web adapter and is therefore considered delivered."""
        self._in_flight_packets = []
        self.response_handoff.set()

    async def _requeue_packets(self, packets):
        """Return packets taken by a cancelled poll back to the queue.

        The packets are inserted ahead of anything already waiting so that the
        next poll observes them in their original order. Only items still in
        the queue are temporarily drained; the dequeued batch is not in the
        queue and therefore must not be fetched again. Every item removed
        during the temporary drain is matched by a ``task_done()`` call to
        keep the queue's unfinished-task accounting balanced for ``join()``.
        """
        if not packets:
            return
        pending = []
        while True:
            try:
                pending.append(self.queue.get_nowait())
                self.queue.task_done()
            except asyncio.QueueEmpty:
                break
        for pkt in packets + pending:
            self.queue.put_nowait(pkt)

    async def receive(self, pkt):
        """Receive packet from the client."""
        self.server.logger.info('%s: Received packet %s data %s',
                                self.sid, packet.packet_names[pkt.packet_type],
                                pkt.data if not isinstance(pkt.data, bytes)
                                else '<binary>')
        if pkt.packet_type == packet.PONG:
            self.schedule_ping()
        elif pkt.packet_type == packet.MESSAGE:
            await self.server._trigger_event(
                'message', self.sid, pkt.data,
                run_async=self.server.async_handlers)
        elif pkt.packet_type == packet.UPGRADE:
            await self.send(packet.Packet(packet.NOOP))
        elif pkt.packet_type == packet.CLOSE:
            await self.close(wait=False, abort=True,
                             reason=self.server.reason.CLIENT_DISCONNECT)
        else:
            raise exceptions.UnknownPacketError()

    async def check_ping_timeout(self):
        """Make sure the client is still sending pings."""
        if self.closed:
            raise exceptions.SocketIsClosedError()
        last_ping = self.last_ping
        if last_ping and time.time() - last_ping > self.server.ping_timeout:
            self.server.logger.info('%s: Client is gone, closing socket',
                                    self.sid)
            # Passing abort=False here will cause close() to write a
            # CLOSE packet. This has the effect of updating half-open sockets
            # to their correct state of disconnected
            await self.close(wait=False, abort=False,
                             reason=self.server.reason.PING_TIMEOUT)
            return False
        return True

    async def send(self, pkt):
        """Send a packet to the client."""
        if not await self.check_ping_timeout():
            return
        else:
            await self.queue.put(pkt)
        self.server.logger.info('%s: Sending packet %s data %s',
                                self.sid, packet.packet_names[pkt.packet_type],
                                pkt.data if not isinstance(pkt.data, bytes)
                                else '<binary>')

    async def handle_get_request(self, environ):
        """Handle a long-polling GET request from the client."""
        connections = [
            s.strip()
            for s in environ.get('HTTP_CONNECTION', '').lower().split(',')]
        transport = environ.get('HTTP_UPGRADE', '').lower()
        if 'upgrade' in connections and transport in self.upgrade_protocols:
            self.server.logger.info('%s: Received request to upgrade to %s',
                                    self.sid, transport)
            return await getattr(self, '_upgrade_' + transport)(environ)
        if self.upgrading or self.upgraded:
            # we are upgrading to WebSocket, do not return any more packets
            # through the polling endpoint
            return [packet.Packet(packet.NOOP)]
        # Reset the per-request control points for this new GET. A previous
        # request (for example the connect poll) may have left them set, which
        # would otherwise make observers believe this request already dequeued
        # a batch.
        self.poll_waiting.clear()
        self.packets_dequeued.clear()
        self.response_handoff.clear()
        self._in_flight_packets = []
        try:
            packets = await self.poll()
        except exceptions.QueueEmpty:
            exc = sys.exc_info()
            await self.close(wait=False,
                             reason=self.server.reason.TRANSPORT_ERROR)
            raise exc[1].with_traceback(exc[2])
        return packets

    async def handle_post_request(self, environ):
        """Handle a long-polling POST request from the client."""
        length = int(environ.get('CONTENT_LENGTH', '0'))
        if length > self.server.max_http_buffer_size:
            raise exceptions.ContentTooLongError()
        else:
            body = (await environ['wsgi.input'].read(length)).decode('utf-8')
            p = payload.Payload(encoded_payload=body)
            for pkt in p.packets:
                await self.receive(pkt)

    async def close(self, wait=True, abort=False, reason=None):
        """Close the socket connection."""
        if not self.closed and not self.closing:
            self.closing = True
            await self.server._trigger_event(
                'disconnect', self.sid,
                reason or self.server.reason.SERVER_DISCONNECT,
                run_async=False)
            if not abort:
                await self.send(packet.Packet(packet.CLOSE))
            self.closed = True
            if wait:
                await self.queue.join()

    def schedule_ping(self):
        # only schedule a new ping if the previous ping wait cycle completed
        if self.last_ping:
            self.last_ping = None
            self.server.start_background_task(self._send_ping)

    async def _send_ping(self):
        await asyncio.sleep(self.server.ping_interval)
        if not self.closing and not self.closed:
            self.last_ping = time.time()
            await self.send(packet.Packet(packet.PING))

    async def _upgrade_websocket(self, environ):
        """Upgrade the connection from polling to websocket."""
        if self.upgraded:
            raise OSError('Socket has been upgraded already')
        if self.server._async['websocket'] is None:
            # the selected async mode does not support websocket
            return self.server._bad_request()
        ws = self.server._async['websocket'](
            self._websocket_handler, self.server)
        return await ws(environ)

    async def _websocket_handler(self, ws):
        """Engine.IO handler for websocket transport."""
        async def websocket_wait():
            data = await ws.wait()
            if data and len(data) > self.server.max_http_buffer_size:
                raise ValueError('packet is too large')
            return data

        if self.connected:
            # the socket was already connected, so this is an upgrade
            self.upgrading = True  # hold packet sends during the upgrade

            try:
                pkt = await websocket_wait()
            except OSError:  # pragma: no cover
                return
            decoded_pkt = packet.Packet(encoded_packet=pkt)
            if decoded_pkt.packet_type != packet.PING or \
                    decoded_pkt.data != 'probe':
                self.server.logger.info(
                    '%s: Failed websocket upgrade, no PING packet', self.sid)
                self.upgrading = False
                return
            await ws.send(packet.Packet(packet.PONG, data='probe').encode())
            await self.queue.put(packet.Packet(packet.NOOP))  # end poll

            try:
                pkt = await websocket_wait()
            except OSError:  # pragma: no cover
                self.upgrading = False
                return
            decoded_pkt = packet.Packet(encoded_packet=pkt)
            if decoded_pkt.packet_type != packet.UPGRADE:
                self.upgraded = False
                self.server.logger.info(
                    ('%s: Failed websocket upgrade, expected UPGRADE packet, '
                     'received %s instead.'),
                    self.sid, pkt)
                self.upgrading = False
                return
            self.upgraded = True
            self.upgrading = False
        else:
            self.connected = True
            self.upgraded = True

        # start separate writer thread
        async def writer():
            while True:
                packets = None
                try:
                    packets = await self.poll()
                except exceptions.QueueEmpty:
                    break
                if not packets:
                    # empty packet list returned -> connection closed
                    break
                try:
                    for pkt in packets:
                        await ws.send(pkt.encode())
                except:
                    break
            await ws.close()

        writer_task = asyncio.ensure_future(writer())

        self.server.logger.info(
            '%s: Upgrade to websocket successful', self.sid)

        while True:
            p = None
            wait_task = asyncio.ensure_future(websocket_wait())
            try:
                p = await asyncio.wait_for(
                    wait_task,
                    self.server.ping_interval + self.server.ping_timeout)
            except asyncio.CancelledError:  # pragma: no cover
                # there is a bug (https://bugs.python.org/issue30508) in
                # asyncio that causes a "Task exception never retrieved" error
                # to appear when wait_task raises an exception before it gets
                # cancelled. Calling wait_task.exception() prevents the error
                # from being issued in Python 3.6, but causes other errors in
                # other versions, so we run it with all errors suppressed and
                # hope for the best.
                try:
                    wait_task.exception()
                except:
                    pass
                break
            except:
                break
            if p is None:
                # connection closed by client
                break
            pkt = packet.Packet(encoded_packet=p)
            try:
                await self.receive(pkt)
            except exceptions.UnknownPacketError:  # pragma: no cover
                pass
            except exceptions.SocketIsClosedError:  # pragma: no cover
                self.server.logger.info('Receive error -- socket is closed')
                break
            except:  # pragma: no cover
                # if we get an unexpected exception we log the error and exit
                # the connection properly
                self.server.logger.exception('Unknown receive error')

        await self.queue.put(None)  # unlock the writer task so it can exit
        await asyncio.wait_for(writer_task, timeout=None)
        await self.close(wait=False, abort=True,
                         reason=self.server.reason.TRANSPORT_CLOSE)
