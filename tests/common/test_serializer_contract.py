"""Acceptance checks for the argument contract shared by the two serializers.

The JSON and MsgPack serializers have independent packet encoders and
decoders, but they hand their output to the same application handlers. These
checks therefore look at three layers, for both the server and the client
side:

* the packet that was actually put on the wire (encoded frame),
* the arguments recovered after decoding,
* the application handler invocation and its acknowledgement.

Seeing an event name in a packet is deliberately not enough to call an event
approved: every positive case asserts the complete decoded arguments and the
single business callback, and the negative case asserts that a registered
event carrying an otherwise ordinary but unapproved argument type does not
reach the business callback in either serializer.
"""

import threading
from dataclasses import dataclass, field

import pytest

import socketio
from socketio import packet

try:
    import msgpack
except ImportError:  # the runtime only needs msgpack for this serializer
    msgpack = None

SERIALIZERS = ['default', 'msgpack']
DIRECTIONS = ['c2s', 's2c']
HAS_MSGPACK = msgpack is not None
requires_msgpack = pytest.mark.skipif(
    not HAS_MSGPACK, reason='msgpack is not installed')

# Fictional messages. All arguments below are approved by the shared rule.
REGISTERED_EVENTS = ['chat:send', 'presence:update', 'order:created',
                     'settings:update']
POSITIVE_MESSAGES = [
    ('chat:send', {'room': 'lobby', 'text': 'hello', 'lang': 'en'}),
    ('presence:update', ['alice', {'status': 'online', 'score': 4.5}]),
    ('order:created',
     ({'id': 1001, 'note': None, 'paid': True}, ['sku:A-1', 'sku:B-2'])),
    # The positive shape of the event used for the negative case.
    ('settings:update', {'room': 'lobby', 'options': {'theme': 'dark'}}),
]

NEGATIVE_EVENT = 'settings:update'
# An ordinary Python dict, but integer mapping keys are not permitted by the
# business rule for this registered event.
NEGATIVE_DATA = {'room': 'lobby', 'options': {1: 'one', 2: 'two'}}

EXPECTED_POSITIVE_ARGS = {
    'chat:send': ({'room': 'lobby', 'text': 'hello', 'lang': 'en'},),
    'presence:update': (['alice', {'status': 'online', 'score': 4.5}],),
    'order:created': (
        {'id': 1001, 'note': None, 'paid': True}, ['sku:A-1', 'sku:B-2']),
    'settings:update': (
        {'room': 'lobby', 'options': {'theme': 'dark'}},),
}


@dataclass
class Frame:
    direction: str
    packet_type: int
    payload: object


@dataclass
class Failure:
    direction: str
    stage: str
    payload: object
    error: Exception


@dataclass
class Observation:
    serializer: str
    direction: str
    event: str
    wire_frames: list = field(default_factory=list)
    received: list = field(default_factory=list)
    decoded: list = field(default_factory=list)
    decode_failures: list = field(default_factory=list)
    gate_calls: list = field(default_factory=list)
    business_calls: list = field(default_factory=list)
    rejections: list = field(default_factory=list)
    acks: list = field(default_factory=list)

    @property
    def event_frames(self):
        return [f for f in self.wire_frames if f.packet_type == packet.EVENT]

    @property
    def received_events(self):
        return [r for r in self.received if r[1] == packet.EVENT]

    @property
    def decoded_args(self):
        return [d[2] for d in self.decoded if d[1] == self.event]


class WireTap:
    """Relay Socket.IO packets between a real Server and a real Client.

    No network sockets are used. Every packet encoded by either end is
    recorded and then handed to the receiving end's ``_handle_eio_message``,
    which is what the transport does with bytes it received.
    """

    def __init__(self, serializer, observation):
        self.observation = observation
        self.server = socketio.Server(
            serializer=serializer, async_mode='threading',
            async_handlers=False, logger=False)
        self.client = socketio.Client(
            serializer=serializer, reconnection=False, handle_sigint=False,
            logger=False)
        self._install()

    def _install(self):
        self.server._send_packet = self._server_send
        self.server._send_eio_packet = self._server_send_eio
        self.client._send_packet = self._client_send
        self.server._handle_event = self._watch(self.server._handle_event,
                                                'c2s')
        self.client._handle_event = self._watch(self.client._handle_event,
                                                's2c')

    def _watch(self, original, direction):
        def wrapper(*args):
            data = args[-1]
            self.observation.decoded.append(
                (direction, data[0], tuple(data[1:])))
            return original(*args)
        return wrapper

    def _server_send(self, eio_sid, pkt):
        self._transmit('s2c', self.client, pkt.packet_type, pkt.encode())

    def _server_send_eio(self, eio_sid, eio_pkt):
        # The manager path needs the Socket.IO type for observation. The
        # encoded payload is decoded again by ``_deliver``.
        try:
            pkt_type = self.server.packet_class(
                encoded_packet=eio_pkt.data).packet_type
        except Exception:
            pkt_type = packet.EVENT
        self._transmit('s2c', self.client, pkt_type, eio_pkt.data)

    def _client_send(self, pkt):
        self._transmit('c2s', self.server, pkt.packet_type, pkt.encode())

    def _transmit(self, direction, receiver, pkt_type, encoded):
        frames = encoded if isinstance(encoded, list) else [encoded]
        for index, payload in enumerate(frames):
            frame_type = pkt_type if index == 0 else packet.BINARY_EVENT
            self.observation.wire_frames.append(
                Frame(direction, frame_type, payload))
            if index == 0:
                self._deliver(direction, receiver, payload)
            else:
                self._deliver_attachment(direction, receiver, payload)

    def _deliver(self, direction, receiver, payload):
        try:
            received = receiver.packet_class(encoded_packet=payload)
        except Exception as exc:
            self.observation.decode_failures.append(
                Failure(direction, 'decode', payload, exc))
            return
        self.observation.received.append(
            (direction, received.packet_type, received.data))
        try:
            self._dispatch(direction, receiver, payload)
        except Exception as exc:
            self.observation.decode_failures.append(
                Failure(direction, 'dispatch', payload, exc))

    def _deliver_attachment(self, direction, receiver, payload):
        try:
            self._dispatch(direction, receiver, payload)
        except Exception as exc:
            self.observation.decode_failures.append(
                Failure(direction, 'attachment', payload, exc))

    def _dispatch(self, direction, receiver, payload):
        if direction == 'c2s':
            receiver._handle_eio_message('eio-1', payload)
        else:
            receiver._handle_eio_message(payload)

    def connect(self):
        self.server._handle_eio_connect('eio-1', {})
        self.client._connect_event = threading.Event()
        self.client.sid = 'eio-1'
        self.client.connection_namespaces = ['/']
        self.client._handle_eio_connect()
        self.client.connected = True


def approve(event, args):
    """The business rule that both serializers must satisfy."""
    if event == 'chat:send':
        if len(args) != 1 or not isinstance(args[0], dict):
            return False, 'chat:send expects one mapping'
        message = args[0]
        if set(message) != {'room', 'text', 'lang'}:
            return False, 'chat:send has unapproved keys'
        if not all(isinstance(value, str) for value in message.values()):
            return False, 'chat:send values must be strings'
        if message['lang'] not in ('en', 'zh'):
            return False, 'chat:send language is not approved'
        return True, 'chat:send approved'
    if event == 'presence:update':
        if len(args) != 1 or not isinstance(args[0], list) or \
                len(args[0]) != 2:
            return False, 'presence:update expects [user, status]'
        user, status = args[0]
        if not isinstance(user, str) or not isinstance(status, dict):
            return False, 'presence:update has unapproved types'
        if status.get('status') not in ('online', 'busy', 'offline'):
            return False, 'presence:update state is not approved'
        return True, 'presence:update approved'
    if event == 'order:created':
        if len(args) != 2:
            return False, 'order:created expects two arguments'
        order, items = args
        if not isinstance(order, dict) or not isinstance(items, list):
            return False, 'order:created has unapproved types'
        if any(not isinstance(item, str) for item in items):
            return False, 'order:created item is not a string'
        return True, 'order:created approved'
    if event == 'settings:update':
        if len(args) != 1 or not isinstance(args[0], dict):
            return False, 'settings:update expects one mapping'
        options = args[0].get('options')
        if not isinstance(options, dict):
            return False, 'settings:update options must be a mapping'
        if any(not isinstance(key, str) for key in options):
            return False, 'settings:update option keys must be strings'
        if any(key not in ('theme',) for key in options):
            return False, 'settings:update option names are not approved'
        return True, 'settings:update approved'
    return False, 'event is not registered'


def build_link(serializer, observation):
    """Create a connected Server/Client pair wired through a WireTap."""
    link = WireTap(serializer, observation)

    def make_handler(role, event):
        def handler(*raw):
            # Server handlers receive the sid first; client handlers do not.
            args = raw[1:] if role == 'server' else raw
            approved, reason = approve(event, args)
            observation.gate_calls.append((role, event, args))
            if not approved:
                observation.rejections.append((role, event, args, reason))
                return {'approved': False, 'reason': reason}
            observation.business_calls.append((role, event, args))
            return {'approved': True}
        return handler

    for name in REGISTERED_EVENTS:
        link.server.on(name, make_handler('server', name))
        link.client.on(name, make_handler('client', name))
    link.connect()
    return link


def push(link, direction, event, data, observation):
    """Emit one event and record the acknowledgement callback."""
    def callback(*args):
        observation.acks.append((direction, args))

    if direction == 'c2s':
        link.client.emit(event, data=data, callback=callback)
    else:
        link.server.emit(event, data=data, to=link.client.get_sid(),
                         callback=callback)


def exercise(serializer, direction, event, data):
    """Run one emit through both application ends and collect evidence."""
    observation = Observation(serializer, direction, event)
    link = build_link(serializer, observation)
    push(link, direction, event, data, observation)
    return observation


def _event_frame(observation, serializer, event):
    frames = observation.event_frames
    assert len(frames) == 1, frames
    frame = frames[0]
    if serializer == 'default':
        assert isinstance(frame.payload, str)
        assert event in frame.payload
    elif serializer == 'msgpack':
        assert isinstance(frame.payload, bytes)
        assert event.encode() in frame.payload
    else:  # pragma: no cover
        raise AssertionError(f'unknown serializer {serializer}')
    return frame


@requires_msgpack
@pytest.mark.parametrize('serializer', SERIALIZERS)
@pytest.mark.parametrize('direction', DIRECTIONS)
def test_approved_messages_round_trip(serializer, direction):
    for event, data in POSITIVE_MESSAGES:
        expected = EXPECTED_POSITIVE_ARGS[event]
        obs = exercise(serializer, direction, event, data)

        assert obs.decode_failures == [], (obs.decode_failures,)

        # 1. The packet on the wire carries the event and the full payload.
        _event_frame(obs, serializer, event)

        # 2. The decoded arguments are exactly the values that were sent.
        assert len(obs.received_events) == 1
        assert obs.received_events[0][0] == direction
        assert obs.received_events[0][2] == [event, *expected]
        assert obs.decoded_args == [expected]

        # 3. The registered handler runs once with real arguments, and the
        #    business callback runs once after approval.
        assert len(obs.gate_calls) == 1
        assert obs.gate_calls[0] == (
            'server' if direction == 'c2s' else 'client', event, expected)
        assert len(obs.business_calls) == 1
        assert obs.business_calls[0][2] == expected
        assert obs.rejections == []

        # The acknowledgement proves the handler was called, not just that
        # the event name was seen.
        assert len(obs.acks) == 1
        assert obs.acks[0][0] == direction
        assert obs.acks[0][1][0]['approved'] is True


@requires_msgpack
@pytest.mark.parametrize('serializer', SERIALIZERS)
@pytest.mark.parametrize('direction', DIRECTIONS)
def test_registered_event_with_unapproved_parameter_type(serializer,
                                                         direction):
    observation = Observation(serializer, direction, NEGATIVE_EVENT)
    link = build_link(serializer, observation)
    push(link, direction, NEGATIVE_EVENT, NEGATIVE_DATA, observation)

    # The event name is registered and present on the wire. That alone is
    # explicitly not treated as full approval.
    assert len(observation.event_frames) == 1
    frame = observation.event_frames[0]
    if serializer == 'default':
        assert isinstance(frame.payload, str)
        assert NEGATIVE_EVENT in frame.payload
    elif serializer == 'msgpack':
        assert isinstance(frame.payload, bytes)
        wire = msgpack.loads(frame.payload, strict_map_key=False)
        assert wire['data'][0] == NEGATIVE_EVENT

    assert observation.business_calls == []

    if serializer == 'default':
        # JSON formats integer mapping keys as strings during encoding. The
        # frame therefore already carries changed arguments; decoding
        # succeeds, the registered handler runs once, and the business gate
        # rejects the coerced option names. The change happens at encode.
        assert '"options":{"1":"one","2":"two"}' in frame.payload
        assert observation.decode_failures == []
        changed = {'room': 'lobby', 'options': {'1': 'one', '2': 'two'}}
        assert len(observation.received_events) == 1
        assert observation.received_events[0][2] == [NEGATIVE_EVENT, changed]
        assert observation.decoded_args == [(changed,)]
        assert len(observation.gate_calls) == 1
        assert observation.gate_calls[0][2] == (changed,)
        assert list(observation.gate_calls[0][2][0]['options']) == ['1', '2']
        assert len(observation.rejections) == 1
        assert 'option names are not approved' in observation.rejections[0][3]
        assert len(observation.acks) == 1
        assert observation.acks[0][1][0]['approved'] is False
    else:  # pragma: no branch
        # MsgPack preserves integer keys on the wire, and decoding rejects
        # them before the registered handler or business callback runs. The
        # change relative to JSON happens at decode.
        wire = msgpack.loads(frame.payload, strict_map_key=False)
        assert wire['type'] == packet.EVENT
        assert wire['data'][1]['options'] == {1: 'one', 2: 'two'}
        assert len(observation.decode_failures) == 1
        failure = observation.decode_failures[0]
        assert failure.stage == 'decode'
        assert isinstance(failure.error, ValueError)
        assert 'int is not allowed for map key' in str(failure.error)
        assert observation.received_events == []
        assert observation.gate_calls == []
        assert observation.rejections == []
        assert observation.decoded == []
        assert observation.acks == []

    # A legitimate emit on the same connection still round-trips and reaches
    # the business callback exactly once with the expected arguments.
    good = {'room': 'lobby', 'options': {'theme': 'dark'}}
    approved_before = len(observation.business_calls)
    acks_before = len(observation.acks)
    push(link, direction, NEGATIVE_EVENT, good, observation)
    assert len(observation.business_calls) == approved_before + 1
    assert observation.business_calls[-1][2] == (good,)
    assert len(observation.acks) == acks_before + 1
    assert observation.acks[-1][0] == direction
    assert observation.acks[-1][1][0]['approved'] is True


@requires_msgpack
@pytest.mark.parametrize('direction', DIRECTIONS)
def test_serializers_agree_on_decoded_arguments(direction):
    """Both serializers expose identical argument values and approval."""
    for event, data in POSITIVE_MESSAGES:
        expected = EXPECTED_POSITIVE_ARGS[event]
        evidences = []
        for serializer in SERIALIZERS:
            obs = exercise(serializer, direction, event, data)
            assert obs.decode_failures == []
            assert obs.rejections == []
            assert obs.decoded_args == [expected]
            assert len(obs.business_calls) == 1
            assert obs.business_calls[0][2] == expected
            assert len(obs.acks) == 1
            evidences.append((obs.decoded_args, obs.business_calls,
                              obs.acks))
        assert evidences[0] == evidences[1]
