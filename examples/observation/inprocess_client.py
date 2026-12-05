"""A Socket.IO client driven entirely through the WSGI interface.

This helper exists so that the restricted observation example can run in
environments where no TCP port can be opened. Each "client" is just a series
of WSGI calls made with a fabricated environ against the same server object,
using the Engine.IO long-polling transport. It is intentionally minimal and
is not a replacement for the real socketio client classes.
"""
import io

from engineio import packet as eio_packet
from engineio import payload as eio_payload


class InProcessClient:
    def __init__(self, sio, app, path='/socket.io/'):
        self.sio = sio
        self.app = app
        self.path = path
        self.eio_sid = None
        self.sio_sid = None
        self.messages = []

    def _request(self, method, query='', body=None):
        encoded = body.encode() if isinstance(body, str) else (body or b'')
        environ = {
            'REQUEST_METHOD': method,
            'PATH_INFO': self.path,
            'QUERY_STRING': query,
            'CONTENT_LENGTH': str(len(encoded)),
            'wsgi.input': io.BytesIO(encoded),
            'HTTP_CONNECTION': 'close',
        }
        result = {}

        def start_response(status, headers):
            result['status'] = status

        data = b''.join(self.app(environ, start_response))
        return result['status'], data

    def connect(self, namespace='/'):
        _, body = self._request('GET', 'EIO=4&transport=polling')
        self.eio_sid = eio_payload.Payload(
            encoded_payload=body.decode()).packets[0].data['sid']
        connect_packet = '0' if namespace == '/' else f'0{namespace},'
        self._post(connect_packet)
        # the connect acknowledgement and the first engine.io ping are both
        # already queued, so drain everything the server has for us now
        self._drain_available()
        self.sio_sid = self._lookup_sid(namespace)
        return self.sio_sid

    def emit(self, event, *data, namespace='/'):
        from socketio import packet as sio_packet
        pkt = sio_packet.Packet(
            sio_packet.EVENT, data=[event, *data], namespace=namespace)
        self._post(pkt.encode())
        # let the server process the posted event and any immediate replies
        self._drain_available()

    def receive_all(self):
        self._drain_available()
        messages = self.messages
        self.messages = []
        return messages

    def disconnect(self, namespace='/'):
        packet = '1' if namespace == '/' else f'1{namespace},'
        self._post(packet)

    def _post(self, sio_data):
        engineio_packet = eio_packet.Packet(
            eio_packet.MESSAGE, data=sio_data)
        body = eio_payload.Payload(packets=[engineio_packet]).encode()
        self._request('POST',
                      f'EIO=4&transport=polling&sid={self.eio_sid}', body)

    def _drain_available(self):
        # only issue long-polling GETs while the engine.io socket already has
        # queued packets, so the call never blocks waiting for new data
        socket = self.sio.eio._get_socket(self.eio_sid)
        while not socket.queue.empty():
            self._poll()

    def _poll(self):
        _, body = self._request(
            'GET', f'EIO=4&transport=polling&sid={self.eio_sid}')
        for packet in eio_payload.Payload(
                encoded_payload=body.decode()).packets:
            if packet.packet_type == eio_packet.PING:
                # answer the engine.io ping so the session stays alive
                pong = eio_packet.Packet(eio_packet.PONG, data=packet.data)
                body = eio_payload.Payload(packets=[pong]).encode()
                self._request(
                    'POST',
                    f'EIO=4&transport=polling&sid={self.eio_sid}', body)
            elif packet.packet_type == eio_packet.MESSAGE:
                self.messages.append(packet.data)

    def _lookup_sid(self, namespace):
        from socketio import packet as sio_packet
        # the connect acknowledgement is the first buffered Socket.IO packet
        for raw in self.messages:
            pkt = sio_packet.Packet(encoded_packet=raw)
            if pkt.packet_type == sio_packet.CONNECT and \
                    (pkt.namespace or '/') == namespace:
                self.messages.remove(raw)
                return pkt.data['sid']
        raise RuntimeError('Socket.IO connect acknowledgement not received')
