"""
Tests that received SETTINGS frames take effect atomically.

A SETTINGS frame must form a consistent new settings state as a whole or
not at all: when any entry in the frame is invalid, the connection is torn
down with the appropriate error and none of the frame's other, readable
entries may change the connection state. Previously confirmed settings and
flow control windows must remain correct.

The same corpus is exercised through two ingress paths: short reads, where
the data dribbles in as small chunks, and contiguous frames, where several
frames arrive in a single ``receive_data`` call.
"""
from __future__ import annotations

import time

import pytest

import h2.config
import h2.connection
import h2.errors
import h2.events
import h2.exceptions
import h2.settings

FEED_MODES = ["contiguous", "short_reads"]


class TestAtomicSettingsFrames:
    """
    Received SETTINGS frames are validated and applied as a unit.
    """

    server_config = h2.config.H2Configuration(client_side=False)

    example_request_headers = [
        (":authority", "example.com"),
        (":path", "/"),
        (":scheme", "https"),
        (":method", "GET"),
    ]

    # A complete, legal SETTINGS frame worth applying.
    good_settings = {
        h2.settings.SettingCodes.INITIAL_WINDOW_SIZE: 1000,
        h2.settings.SettingCodes.MAX_CONCURRENT_STREAMS: 7,
    }

    # Broken frames whose leading entries are readable and whose final
    # entry is invalid. Neither the readable entries nor the invalid one
    # may take effect.
    bad_settings_protocol_error = {
        h2.settings.SettingCodes.HEADER_TABLE_SIZE: 111,
        h2.settings.SettingCodes.MAX_CONCURRENT_STREAMS: 3,
        h2.settings.SettingCodes.ENABLE_PUSH: 5,
    }
    bad_settings_flow_control_error = {
        h2.settings.SettingCodes.MAX_CONCURRENT_STREAMS: 3,
        h2.settings.SettingCodes.INITIAL_WINDOW_SIZE: 2**31,
    }

    def _server_with_open_stream(self, frame_factory):
        """
        A handshaked server-side connection with stream 1 open and all
        pending output drained.
        """
        c = h2.connection.H2Connection(config=self.server_config)
        c.initiate_connection()
        frame_factory.refresh_encoder()
        c.receive_data(frame_factory.preamble())
        f = frame_factory.build_headers_frame(self.example_request_headers)
        c.receive_data(f.serialize())
        c.data_to_send()
        return c

    @staticmethod
    def _feed(conn, blob, feed_mode):
        """
        Push data through one of the two ingress paths. Returns a tuple of
        the events that were delivered and the ProtocolError that ended the
        feed, if any.
        """
        if feed_mode == "contiguous":
            chunks = [blob]
        else:
            chunks = [blob[i:i+5] for i in range(0, len(blob), 5)]

        events = []
        error = None
        try:
            for chunk in chunks:
                events.extend(conn.receive_data(chunk))
        except h2.exceptions.ProtocolError as e:
            error = e
        return events, error

    @pytest.mark.parametrize("feed_mode", FEED_MODES)
    def test_valid_settings_frame_applies_and_is_acked(self, frame_factory, feed_mode) -> None:
        """
        A complete legal SETTINGS frame produces a RemoteSettingsChanged
        event, a SETTINGS ACK on the wire, and the corresponding flow
        control window change.
        """
        c = self._server_with_open_stream(frame_factory)
        f = frame_factory.build_settings_frame(settings=self.good_settings)

        events, error = self._feed(c, f.serialize(), feed_mode)

        assert error is None
        assert len(events) == 1
        event = events[0]
        assert isinstance(event, h2.events.RemoteSettingsChanged)
        change = event.changed_settings[h2.settings.SettingCodes.INITIAL_WINDOW_SIZE]
        assert change.original_value == 65535
        assert change.new_value == 1000

        expected_ack = frame_factory.build_settings_frame(settings={}, ack=True)
        assert c.data_to_send() == expected_ack.serialize()
        assert c.remote_settings.initial_window_size == 1000
        assert c.streams[1].outbound_flow_control_window == 1000

    @pytest.mark.parametrize("feed_mode", FEED_MODES)
    @pytest.mark.parametrize(
        ("bad_settings", "error_code"),
        [
            (bad_settings_protocol_error, h2.errors.ErrorCodes.PROTOCOL_ERROR),
            (bad_settings_flow_control_error, h2.errors.ErrorCodes.FLOW_CONTROL_ERROR),
        ],
    )
    def test_invalid_settings_frame_rejected_atomically(self, frame_factory, feed_mode, bad_settings, error_code) -> None:
        """
        A SETTINGS frame whose final entry is invalid is rejected as a
        whole: the error is identifiable, a GOAWAY frame (and no SETTINGS
        ACK) is emitted, and none of the frame's readable entries change
        the settings state or the flow control windows.
        """
        c = self._server_with_open_stream(frame_factory)
        f = frame_factory.build_settings_frame(settings=bad_settings)

        events, error = self._feed(c, f.serialize(), feed_mode)

        assert isinstance(error, h2.exceptions.InvalidSettingsValueError)
        assert error.error_code == error_code
        assert events == []

        expected_goaway = frame_factory.build_goaway_frame(
            last_stream_id=1,
            error_code=error_code,
        )
        assert c.data_to_send() == expected_goaway.serialize()

        assert c.remote_settings.initial_window_size == 65535
        assert c.remote_settings.header_table_size == 4096
        assert h2.settings.SettingCodes.MAX_CONCURRENT_STREAMS not in dict(c.remote_settings)
        assert c.remote_settings.acknowledge() == {}
        assert c.streams[1].outbound_flow_control_window == 65535

    @pytest.mark.parametrize("feed_mode", FEED_MODES)
    def test_good_frame_then_bad_frame(self, frame_factory, feed_mode) -> None:
        """
        When a legal SETTINGS frame is immediately followed by a broken
        one, the legal frame is applied and ACKed, the broken one is
        rejected with a GOAWAY frame, and the previously confirmed window
        stays at the value the legal frame established.
        """
        c = self._server_with_open_stream(frame_factory)
        good = frame_factory.build_settings_frame(settings=self.good_settings)
        bad = frame_factory.build_settings_frame(settings=self.bad_settings_protocol_error)

        events, error = self._feed(c, good.serialize() + bad.serialize(), feed_mode)

        assert isinstance(error, h2.exceptions.InvalidSettingsValueError)
        assert error.error_code == h2.errors.ErrorCodes.PROTOCOL_ERROR
        if feed_mode == "short_reads":
            # The good frame completed in an earlier read, so its event was
            # delivered before the bad frame completed.
            assert len(events) == 1
            assert isinstance(events[0], h2.events.RemoteSettingsChanged)
        else:
            # The exception discards the events of the aborted read.
            assert events == []

        expected_output = (
            frame_factory.build_settings_frame(settings={}, ack=True).serialize() +
            frame_factory.build_goaway_frame(
                last_stream_id=1,
                error_code=h2.errors.ErrorCodes.PROTOCOL_ERROR,
            ).serialize()
        )
        assert c.data_to_send() == expected_output

        # The good frame's settings were confirmed before the rejection and
        # remain in effect.
        assert c.remote_settings.initial_window_size == 1000
        assert c.streams[1].outbound_flow_control_window == 1000

        # The bad frame's readable entries never took effect: the values
        # confirmed via the good frame are still in place.
        assert c.remote_settings.header_table_size == 4096
        assert c.remote_settings.max_concurrent_streams == 7
        assert c.remote_settings.acknowledge() == {}

    @pytest.mark.parametrize("split", range(1, 21))
    def test_incomplete_settings_frame_waits_for_more_data(self, frame_factory, split) -> None:
        """
        A SETTINGS frame that has not yet reached its declared length
        produces no events, no output, and no error: the connection waits
        for the remaining bytes and processes the frame once it is whole.
        """
        c = self._server_with_open_stream(frame_factory)
        f = frame_factory.build_settings_frame(settings=self.good_settings)
        blob = f.serialize()
        assert len(blob) == 21

        assert c.receive_data(blob[:split]) == []
        assert c.data_to_send() == b""

        events = c.receive_data(blob[split:])
        assert len(events) == 1
        assert isinstance(events[0], h2.events.RemoteSettingsChanged)

        expected_ack = frame_factory.build_settings_frame(settings={}, ack=True)
        assert c.data_to_send() == expected_ack.serialize()
        assert c.streams[1].outbound_flow_control_window == 1000

    def test_healthy_connection_after_rejection(self, frame_factory) -> None:
        """
        After a broken SETTINGS frame tears a connection down, a subsequent
        healthy connection starts with the default window and applies legal
        settings frames normally.
        """
        c = self._server_with_open_stream(frame_factory)
        bad = frame_factory.build_settings_frame(settings=self.bad_settings_protocol_error)

        with pytest.raises(h2.exceptions.InvalidSettingsValueError):
            c.receive_data(bad.serialize())
        c.data_to_send()

        healthy = self._server_with_open_stream(frame_factory)
        assert healthy.streams[1].outbound_flow_control_window == 65535

        good = frame_factory.build_settings_frame(settings=self.good_settings)
        events = healthy.receive_data(good.serialize())
        assert len(events) == 1
        assert isinstance(events[0], h2.events.RemoteSettingsChanged)
        assert healthy.streams[1].outbound_flow_control_window == 1000

        expected_ack = frame_factory.build_settings_frame(settings={}, ack=True)
        assert healthy.data_to_send() == expected_ack.serialize()

    def test_settings_update_is_atomic(self) -> None:
        """
        Settings.update stages either all provided values or none of them:
        a failure partway through leaves no pending changes behind.
        """
        s = h2.settings.Settings()
        before = dict(s)

        with pytest.raises(h2.exceptions.InvalidSettingsValueError) as e:
            s.update({
                h2.settings.SettingCodes.HEADER_TABLE_SIZE: 111,
                h2.settings.SettingCodes.ENABLE_PUSH: 5,
            })

        assert e.value.error_code == h2.errors.ErrorCodes.PROTOCOL_ERROR
        assert dict(s) == before
        assert s.acknowledge() == {}

    def test_many_small_frames_short_reads_performance(self, frame_factory) -> None:
        """
        Feeding a legal group of 1000 small frames as short reads takes at
        most 15%% longer than feeding the same group as one contiguous
        block.
        """
        frame_count = 1000
        frames = [
            frame_factory.build_ping_frame(b"\x00" * 8).serialize()
            for _ in range(frame_count)
        ]
        blob = b"".join(frames)

        def run(feed_mode):
            c = h2.connection.H2Connection(config=self.server_config)
            c.initiate_connection()
            c.receive_data(frame_factory.preamble())
            c.data_to_send()

            start = time.perf_counter()
            if feed_mode == "contiguous":
                c.receive_data(blob)
            else:
                for f in frames:
                    c.receive_data(f)
            elapsed = time.perf_counter() - start
            c.data_to_send()
            return elapsed

        run("contiguous")
        run("short_reads")
        contiguous = min(run("contiguous") for _ in range(5))
        short_reads = min(run("short_reads") for _ in range(5))

        assert short_reads <= contiguous * 1.15
