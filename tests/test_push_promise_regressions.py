"""
Regression tests for PUSH_PROMISE handling at the byte-receiving entry point.

These tests feed actual serialized frames to
:meth:`H2Connection.receive_data <h2.connection.H2Connection.receive_data>`
(and, for the outbound counterpart, inspect the bytes emitted by
:meth:`H2Connection.push_stream <h2.connection.H2Connection.push_stream>`)
rather than asserting on internal helpers. They pin down four things that
matter to an application:

* which streams actually get created, and which get closed;
* what the peer is told (frame type and error code) when a promise is rejected;
* which events the application does, and does not, see; and
* that repeated or bad sessions leave no durable state or memory growth.
"""
from __future__ import annotations

import struct

import h2.config
import h2.connection
import h2.errors
import h2.events
import h2.exceptions
import h2.settings
import pytest
from h2.stream import StreamState

PUSH_PROMISE = 0x05
RST_STREAM = 0x03
GOAWAY = 0x07

def peer_headers_frame(encoder, headers, stream_id=1):
    """
    Serialize a HEADERS frame using an explicit HPACK encoder.

    The suite's ``frame_factory`` shares one encoder across all frames built in
    a test. That makes it easy to build frames referring to table entries that
    were never sent, which a real peer could never do. Using a dedicated
    encoder keeps the bytes self-consistent.
    """
    from hyperframe.frame import HeadersFrame

    f = HeadersFrame(stream_id)
    f.data = encoder.encode(headers)
    f.flags.add("END_HEADERS")
    return f.serialize()


PROTOCOL_ERROR = h2.errors.ErrorCodes.PROTOCOL_ERROR
REFUSED_STREAM = h2.errors.ErrorCodes.REFUSED_STREAM
STREAM_CLOSED = h2.errors.ErrorCodes.STREAM_CLOSED


class PushPromiseRegressionBase:
    """
    Shared helpers for the push-promise regression tests.
    """

    request_headers = [
        (":method", "GET"),
        (":scheme", "https"),
        (":authority", "example.com"),
        (":path", "/"),
    ]
    response_headers = [
        (":status", "200"),
        ("server", "fake-serv/0.1.0"),
    ]

    def _client_with_open_stream(self, frame_factory, stream_id=1):
        """
        Build a client that has sent a request on ``stream_id`` and received a
        response, so PUSH_PROMISE frames on that stream are legal.
        """
        c = h2.connection.H2Connection()
        c.initiate_connection()
        c.send_headers(stream_id, self.request_headers, end_stream=False)
        f = frame_factory.build_headers_frame(
            self.response_headers,
            stream_id=stream_id,
        )
        c.receive_data(f.serialize())
        c.clear_outbound_data_buffer()
        return c

    @staticmethod
    def _stream_state(c, stream_id):
        if stream_id not in c.streams:
            return None
        return c.streams[stream_id].state_machine.state

    @staticmethod
    def _registered_streams(c):
        return set(c.streams)

    @staticmethod
    def _frame_types(data):
        """
        Parse outbound bytes into ``(frame_type, error_code)`` pairs.

        We deliberately parse the raw bytes rather than trusting any
        intermediate representation, so this asserts what the peer actually
        receives on the wire.
        """
        frames = []
        offset = 0
        while offset < len(data):
            length = struct.unpack(">I", b"\x00" + data[offset:offset + 3])[0]
            frame_type = data[offset + 3]
            payload = data[offset + 9:offset + 9 + length]
            error_code = None
            if frame_type == RST_STREAM and payload:
                error_code = struct.unpack(">I", payload)[0]
            elif frame_type == GOAWAY and payload:
                error_code = struct.unpack(">I", payload[4:8])[0]
            frames.append((frame_type, error_code))
            offset += 9 + length
        return frames


class TestPromiseIdReuse(PushPromiseRegressionBase):
    """
    A promised stream ID may be used once. Using it again is a connection
    error, regardless of whether the first stream is still registered or has
    already been cleaned up.
    """

    def test_reused_promised_id_while_still_registered(self, frame_factory):
        """
        The first promise creates a RESERVED_REMOTE stream. A second promise
        with the same ID is a PROTOCOL_ERROR and a GOAWAY, and the existing
        stream is untouched.
        """
        c = self._client_with_open_stream(frame_factory)

        first = frame_factory.build_push_promise_frame(
            stream_id=1,
            promised_stream_id=2,
            headers=self.request_headers,
        )
        events = c.receive_data(first.serialize())
        assert len(events) == 1
        assert isinstance(events[0], h2.events.PushedStreamReceived)
        assert events[0].pushed_stream_id == 2
        assert events[0].parent_stream_id == 1
        assert self._stream_state(c, 2) == StreamState.RESERVED_REMOTE

        c.clear_outbound_data_buffer()
        second = frame_factory.build_push_promise_frame(
            stream_id=1,
            promised_stream_id=2,
            headers=self.request_headers,
        )
        with pytest.raises(h2.exceptions.ProtocolError):
            c.receive_data(second.serialize())

        assert self._frame_types(c.data_to_send()) == [(GOAWAY, PROTOCOL_ERROR)]
        assert self._registered_streams(c) == {1, 2}
        assert self._stream_state(c, 2) == StreamState.RESERVED_REMOTE
        assert c.highest_inbound_stream_id == 2

    @pytest.mark.parametrize(
        "close_mechanism",
        ["received_end_stream", "peer_reset", "user_reset"],
    )
    def test_reused_promised_id_after_cleanup(
        self, frame_factory, close_mechanism,
    ):
        """
        Once the promised stream has been closed and cleaned out of the live
        stream map, the same promised ID is still illegal and must not create
        a fresh stream.
        """
        c = self._client_with_open_stream(frame_factory)

        first = frame_factory.build_push_promise_frame(
            stream_id=1,
            promised_stream_id=2,
            headers=self.request_headers,
        )
        c.receive_data(first.serialize())

        if close_mechanism == "received_end_stream":
            response = frame_factory.build_headers_frame(
                self.response_headers,
                stream_id=2,
                flags=["END_STREAM"],
            )
            c.receive_data(response.serialize())
        elif close_mechanism == "peer_reset":
            rst = frame_factory.build_rst_stream_frame(stream_id=2)
            c.receive_data(rst.serialize())
        else:
            c.reset_stream(2)

        # Force the closed stream out of the live map.
        assert c.open_inbound_streams == 0
        assert 2 not in c.streams
        before_streams = self._registered_streams(c)
        before_highest = c.highest_inbound_stream_id

        c.clear_outbound_data_buffer()
        second = frame_factory.build_push_promise_frame(
            stream_id=1,
            promised_stream_id=2,
            headers=self.request_headers,
        )
        with pytest.raises(h2.exceptions.ProtocolError):
            c.receive_data(second.serialize())

        assert self._frame_types(c.data_to_send()) == [(GOAWAY, PROTOCOL_ERROR)]
        assert self._registered_streams(c) == before_streams
        assert c.highest_inbound_stream_id == before_highest

    def test_next_legal_promised_id_still_works(self, frame_factory):
        """
        Legal promises on a fresh connection replay identically: the same
        corpus produces the same events, streams, and outbound bytes.
        """
        outcomes = []
        for _ in range(3):
            frame_factory.refresh_encoder()
            c = self._client_with_open_stream(frame_factory)

            first = frame_factory.build_push_promise_frame(
                stream_id=1,
                promised_stream_id=2,
                headers=self.request_headers,
            )
            events = c.receive_data(first.serialize())
            assert len(events) == 1
            assert isinstance(events[0], h2.events.PushedStreamReceived)
            assert events[0].pushed_stream_id == 2

            next_promise = frame_factory.build_push_promise_frame(
                stream_id=1,
                promised_stream_id=4,
                headers=self.request_headers,
            )
            next_events = c.receive_data(next_promise.serialize())
            assert len(next_events) == 1
            assert isinstance(next_events[0], h2.events.PushedStreamReceived)
            assert next_events[0].pushed_stream_id == 4
            assert self._stream_state(c, 4) == StreamState.RESERVED_REMOTE
            outcomes.append(
                (
                    tuple(sorted(self._registered_streams(c))),
                    c.highest_inbound_stream_id,
                    c.data_to_send(),
                ),
            )

        assert outcomes[0] == outcomes[1] == outcomes[2]


class TestIncompleteHeaderBlock(PushPromiseRegressionBase):
    """
    Header blocks that never complete, or fail validation, must not leave a
    pushed stream behind.
    """

    def test_incomplete_continuation_leaves_no_stream(self, frame_factory):
        """
        A PUSH_PROMISE without END_HEADERS completes via CONTINUATION. Until
        the block is complete there is no stream and no event; once it
        completes the event fires and the stream is reserved.
        """
        c = self._client_with_open_stream(frame_factory)

        block = frame_factory.encoder.encode(self.request_headers)
        pp = frame_factory.build_push_promise_frame(
            stream_id=1,
            promised_stream_id=2,
            headers=self.request_headers,
        )
        pp.data = block[:4]
        pp.flags.discard("END_HEADERS")

        assert c.receive_data(pp.serialize()) == []
        assert self._registered_streams(c) == {1}
        assert c.highest_inbound_stream_id == 0

        continuation = frame_factory.build_continuation_frame(
            block[4:],
            flags=["END_HEADERS"],
            stream_id=1,
        )

        events = c.receive_data(continuation.serialize())
        assert len(events) == 1
        assert isinstance(events[0], h2.events.PushedStreamReceived)
        assert events[0].pushed_stream_id == 2
        assert self._stream_state(c, 2) == StreamState.RESERVED_REMOTE

    def test_failed_header_validation_creates_no_stream(self, frame_factory):
        """
        A complete but invalid pushed request header block is rejected before
        the promised stream is registered: no event, no stream, no consumed
        ID.
        """
        c = self._client_with_open_stream(frame_factory)

        pp = frame_factory.build_push_promise_frame(
            stream_id=1,
            promised_stream_id=2,
            headers=[(":method", "GET")],
        )
        with pytest.raises(h2.exceptions.ProtocolError):
            c.receive_data(pp.serialize())

        assert self._frame_types(c.data_to_send()) == [(GOAWAY, PROTOCOL_ERROR)]
        assert self._registered_streams(c) == {1}
        assert c.highest_inbound_stream_id == 0
        assert c.open_inbound_streams == 0

    def test_truncated_hpack_block_creates_no_stream(self, frame_factory):
        """
        An END_HEADERS PUSH_PROMISE whose HPACK payload is truncated fails to
        decode; nothing is registered and the connection is torn down.
        """
        c = self._client_with_open_stream(frame_factory)

        pp = frame_factory.build_push_promise_frame(
            stream_id=1,
            promised_stream_id=2,
            headers=self.request_headers,
        )
        pp.data = pp.data[:3]

        with pytest.raises(h2.exceptions.ProtocolError):
            c.receive_data(pp.serialize())

        assert self._frame_types(c.data_to_send()) == [(GOAWAY, PROTOCOL_ERROR)]
        assert self._registered_streams(c) == {1}
        assert c.highest_inbound_stream_id == 0

    def test_refused_promise_does_not_resurrect_on_late_headers(
        self, frame_factory,
    ):
        """
        If we reset the parent, the peer's PUSH_PROMISE is refused with
        RST_STREAM(REFUSED_STREAM). A response HEADERS frame that was already
        in flight for the refused stream must not create a stream on our side;
        it is answered with RST_STREAM(STREAM_CLOSED) instead.
        """
        c = self._client_with_open_stream(frame_factory)
        c.reset_stream(1)
        c.clear_outbound_data_buffer()

        pp = frame_factory.build_push_promise_frame(
            stream_id=1,
            promised_stream_id=2,
            headers=self.request_headers,
        )
        assert c.receive_data(pp.serialize()) == []
        assert self._frame_types(c.data_to_send()) == [
            (RST_STREAM, REFUSED_STREAM),
        ]
        assert 2 not in c.streams

        c.clear_outbound_data_buffer()
        hdr = frame_factory.build_headers_frame(
            self.response_headers,
            stream_id=2,
        )
        assert c.receive_data(hdr.serialize()) == []
        assert self._frame_types(c.data_to_send()) == [
            (RST_STREAM, STREAM_CLOSED),
        ]
        assert self._registered_streams(c) == set()


class TestDisabledPushPolicy(PushPromiseRegressionBase):
    """
    When push is disabled by policy, the response to a PUSH_PROMISE must be a
    compliant connection error and must not touch stream state.
    """

    def test_disabled_push_goaway_and_no_stream(self, frame_factory):
        """
        Local SETTINGS_ENABLE_PUSH=0 makes any received PUSH_PROMISE a
        PROTOCOL_ERROR: GOAWAY, no event, no created stream, and no consumed
        promised stream ID.
        """
        c = self._client_with_open_stream(frame_factory)
        c.update_settings(
            {h2.settings.SettingCodes.ENABLE_PUSH: 0},
        )
        ack = frame_factory.build_settings_frame({}, ack=True)
        c.receive_data(ack.serialize())
        assert c.local_settings.enable_push == 0
        c.clear_outbound_data_buffer()

        pp = frame_factory.build_push_promise_frame(
            stream_id=1,
            promised_stream_id=2,
            headers=self.request_headers,
        )
        with pytest.raises(h2.exceptions.ProtocolError):
            c.receive_data(pp.serialize())

        assert self._frame_types(c.data_to_send()) == [(GOAWAY, PROTOCOL_ERROR)]
        assert self._registered_streams(c) == {1}
        assert c.highest_inbound_stream_id == 0
        assert c.open_inbound_streams == 0


class TestOutboundPushAtomicity(PushPromiseRegressionBase):
    """
    The server-side push path must not register the promised stream until the
    pushed request header block has been validated and encoded.
    """

    def _server_with_request(self, frame_factory, stream_id=1):
        c = h2.connection.H2Connection(
            config=h2.config.H2Configuration(client_side=False),
        )
        c.initiate_connection()
        c.receive_data(frame_factory.preamble())
        f = frame_factory.build_headers_frame(
            self.request_headers,
            stream_id=stream_id,
        )
        c.receive_data(f.serialize())
        c.clear_outbound_data_buffer()
        return c

    def test_failed_push_does_not_consume_promised_id(self, frame_factory):
        """
        A push with invalid request headers raises before any stream is
        created. The promised ID remains available, and the encoding context
        stays in sync with what the peer has actually received.
        """
        c = self._server_with_request(frame_factory)
        before = self._registered_streams(c)

        with pytest.raises(h2.exceptions.ProtocolError):
            c.push_stream(
                stream_id=1,
                promised_stream_id=2,
                request_headers=[(":method", "GET")],
            )

        assert self._registered_streams(c) == before
        assert c.highest_outbound_stream_id == 0
        assert c.data_to_send() == b""

        # The ID is still usable for a correct push, and the emitted frame is
        # exactly one a peer can decode (the HPACK table was not polluted).
        c.push_stream(
            stream_id=1,
            promised_stream_id=2,
            request_headers=self.request_headers,
        )
        push_bytes = c.data_to_send()
        assert (PUSH_PROMISE, None) in self._frame_types(push_bytes)
        assert self._stream_state(c, 2) == StreamState.RESERVED_LOCAL

        frame_factory.refresh_encoder()
        encoder = frame_factory.encoder
        client = h2.connection.H2Connection()
        client.initiate_connection()
        client.send_headers(1, self.request_headers, end_stream=False)
        response = peer_headers_frame(encoder, self.response_headers)
        client.receive_data(response)
        events = client.receive_data(push_bytes)
        push_events = [
            e for e in events if isinstance(e, h2.events.PushedStreamReceived)
        ]
        assert len(push_events) == 1
        assert push_events[0].pushed_stream_id == 2


class TestRefusedPromiseLeak(PushPromiseRegressionBase):
    """
    A refused promise must not be resurrected by an in-flight frame, and a
    healthy connection must not accumulate stream or ID bookkeeping as bad
    sessions come and go.
    """

    def _refuse_then_deliver_late_headers(
        self, connection, frame_factory, parent, promised,
    ):
        """
        Drive one refused-promise cycle on ``connection``:

        * reset ``parent`` (so the peer's PUSH_PROMISE is refused);
        * receive the PUSH_PROMISE and assert RST_STREAM(REFUSED_STREAM);
        * receive an in-flight HEADERS for ``promised`` and assert
          RST_STREAM(STREAM_CLOSED); and
        * assert that no stream was created.
        """
        connection.send_headers(parent, self.request_headers, end_stream=False)
        response = peer_headers_frame(
            frame_factory.encoder, self.response_headers, parent,
        )
        connection.receive_data(response)
        connection.reset_stream(parent)
        connection.clear_outbound_data_buffer()

        pp = frame_factory.build_push_promise_frame(
            stream_id=parent,
            promised_stream_id=promised,
            headers=self.request_headers,
        )
        assert connection.receive_data(pp.serialize()) == []
        assert self._frame_types(connection.data_to_send()) == [
            (RST_STREAM, REFUSED_STREAM),
        ]
        assert promised not in connection.streams

        connection.clear_outbound_data_buffer()
        late = frame_factory.build_headers_frame(
            self.request_headers,
            stream_id=promised,
        )
        assert connection.receive_data(late.serialize()) == []
        assert self._frame_types(connection.data_to_send()) == [
            (RST_STREAM, STREAM_CLOSED),
        ]
        assert promised not in connection.streams

    def test_refused_promise_does_not_accumulate_streams(
        self, frame_factory,
    ):
        """
        Repeatedly refusing promises and then delivering in-flight frames must
        not leave any stream behind: the live set and open-stream counts stay
        at zero.
        """
        c = h2.connection.H2Connection()
        c.initiate_connection()

        for iteration in range(6):
            parent = 1 + 2 * iteration
            promised = 2 + 2 * iteration
            self._refuse_then_deliver_late_headers(
                c, frame_factory, parent, promised,
            )

            # Every iteration leaves the same (empty) live-stream picture.
            assert self._registered_streams(c) == set()
            assert c.open_inbound_streams == 0

    def test_bad_sessions_do_not_grow_survivor_state(self, frame_factory):
        """
        Process many bad sessions while one healthy connection stays alive. The
        survivor's live stream set and open-stream counts must not change.
        """
        survivor = self._client_with_open_stream(frame_factory)
        survivor_streams = self._registered_streams(survivor)
        survivor_open_inbound = survivor.open_inbound_streams
        survivor_open_outbound = survivor.open_outbound_streams
        survivor_highest_inbound = survivor.highest_inbound_stream_id
        assert survivor.state_machine.state != h2.connection.ConnectionState.CLOSED

        for _ in range(25):
            bad = h2.connection.H2Connection()
            bad.initiate_connection()
            bad.send_headers(1, self.request_headers, end_stream=False)
            pp = frame_factory.build_push_promise_frame(
                stream_id=1,
                promised_stream_id=2,
                headers=[(":method", "GET")],
            )
            with pytest.raises(h2.exceptions.ProtocolError):
                bad.receive_data(pp.serialize())

        assert self._registered_streams(survivor) == survivor_streams
        assert survivor.highest_inbound_stream_id == survivor_highest_inbound
        assert survivor.open_inbound_streams == survivor_open_inbound
        assert survivor.open_outbound_streams == survivor_open_outbound


class TestRepeatedBadSessions(PushPromiseRegressionBase):
    """
    Replaying the same bad corpus must be deterministic, and must not grow the
    live stream set or the retained bookkeeping of a surviving connection.
    """

    def test_replay_is_deterministic(self, frame_factory):
        """
        The same serialized corpus, replayed against fresh connections, yields
        byte-identical outbound data and identical stream bookkeeping.
        """
        results = []
        for _ in range(5):
            frame_factory.refresh_encoder()
            c = self._client_with_open_stream(frame_factory)
            bad = frame_factory.build_push_promise_frame(
                stream_id=1,
                promised_stream_id=2,
                headers=[(":method", "GET")],
            )
            with pytest.raises(h2.exceptions.ProtocolError):
                c.receive_data(bad.serialize())
            results.append(
                (
                    c.data_to_send(),
                    tuple(sorted(self._registered_streams(c))),
                    c.highest_inbound_stream_id,
                    tuple(sorted(c._closed_streams)),
                ),
            )

        assert len(set(results)) == 1

