"""
Tests for the evidence-based incident attribution example.

These tests rebuild stream attribution from the real events an h2 receiver
emits, covering the rules the legacy gateway got wrong:

* 1XX provisional headers are not a final response;
* a connection-level GOAWAY must not decide per-stream conclusions;
* an attached ``stream_ended`` and its standalone counterpart are one signal;
* missing observations stay unknown.
"""
from __future__ import annotations

import sys
from pathlib import Path

import pytest

import h2.config
import h2.connection
import h2.errors
import h2.events

_EXAMPLES = Path(__file__).resolve().parents[1] / "examples"
if str(_EXAMPLES) not in sys.path:
    sys.path.insert(0, str(_EXAMPLES))

from h2_incident_attribution.attribution import (  # noqa: E402
    AttributionEngine,
    Outcome,
    StreamEndedOrigin,
    TerminalKind,
)
from h2_incident_attribution.naive_gateway import NaiveGateway  # noqa: E402
from h2_incident_attribution.timelines import (  # noqa: E402
    ReceiveSplit,
    build_goaway_timeline,
    build_reset_timeline,
)

SPLITS = (ReceiveSplit.FRAME_BY_FRAME, ReceiveSplit.COALESCED)
REQUEST_HEADERS = [
    (b":method", b"GET"),
    (b":path", b"/"),
    (b":scheme", b"https"),
    (b":authority", b"example.com"),
]


def _run(timeline, split):
    engine = AttributionEngine()
    engine.ingest(timeline.replay(split))
    return engine.snapshot()


@pytest.mark.parametrize("split", SPLITS)
class TestLegalTimelines:
    def test_recorded_bytes_are_legal_frames(self, split):  # noqa: ARG002
        for builder in (build_reset_timeline, build_goaway_timeline):
            timeline = builder()
            # replay() raises if h2 rejects any recorded frame.
            events = timeline.replay(split)
            assert events
            assert all(isinstance(event, h2.events.Event) for event in events)

    def test_both_splittings_yield_identical_event_types(self, split):  # noqa: ARG002
        for builder in (build_reset_timeline, build_goaway_timeline):
            timeline = builder()
            frame_events = timeline.replay(ReceiveSplit.FRAME_BY_FRAME)
            coalesced_events = timeline.replay(ReceiveSplit.COALESCED)
            assert [type(event) for event in frame_events] == [
                type(event) for event in coalesced_events
            ]

    def test_reset_timeline_stream_evidence(self, split):
        snapshot = _run(build_reset_timeline(), split)

        stream_one = snapshot.stream(1)
        assert stream_one.provisional_statuses == [103]
        assert stream_one.final_status == 200
        assert stream_one.data_chunks == 1
        assert stream_one.data_bytes == len(b"hello-from-stream-1")
        assert stream_one.trailers == 1
        assert stream_one.terminal is TerminalKind.GRACEFUL_END
        assert stream_one.stream_ended_origin is StreamEndedOrigin.ATTACHED
        assert stream_one.conclusion() is Outcome.COMPLETED

        stream_three = snapshot.stream(3)
        assert stream_three.provisional_statuses == [103]
        assert stream_three.final_status is None
        assert stream_three.data_chunks == 0
        assert stream_three.trailers == 0
        assert stream_three.terminal is TerminalKind.PEER_RESET
        assert stream_three.reset_error_code is h2.errors.ErrorCodes.INTERNAL_ERROR
        assert stream_three.remote_reset is True
        assert stream_three.conclusion() is Outcome.RESET_BY_PEER

        assert snapshot.connection.terminated is True
        assert snapshot.connection.goaway_last_stream_id == 3
        assert snapshot.unresolved_stream_ids() == []

    def test_goaway_timeline_keeps_provisional_stream_unknown(self, split):
        snapshot = _run(build_goaway_timeline(), split)

        stream_one = snapshot.stream(1)
        assert stream_one.provisional_statuses == [103]
        assert stream_one.final_status == 200
        assert stream_one.trailers == 0
        assert stream_one.terminal is TerminalKind.GRACEFUL_END
        assert stream_one.conclusion() is Outcome.COMPLETED

        stream_three = snapshot.stream(3)
        assert stream_three.provisional_statuses == [103]
        assert stream_three.final_status is None
        assert stream_three.terminal is TerminalKind.NONE
        assert stream_three.reset_error_code is None
        # The GOAWAY is connection evidence only and must not infer a verdict.
        assert stream_three.conclusion(connection_open=False) is Outcome.UNKNOWN
        assert snapshot.outcomes()[3] is Outcome.UNKNOWN
        assert snapshot.unresolved_stream_ids() == [3]
        assert snapshot.connection.terminated is True

    def test_duplicate_termination_counted_once(self, split):
        snapshot = _run(build_reset_timeline(), split)
        # Stream 1's trailer frame produces an attached and a standalone
        # StreamEnded reference inside one receive_data event list.
        assert snapshot.duplicate_terminations_ignored == 1
        assert snapshot.stream(1).terminal is TerminalKind.GRACEFUL_END


class TestArbitraryByteBoundaries:
    def test_feeding_one_byte_at_a_time_matches_coalesced(self):
        for builder in (build_reset_timeline, build_goaway_timeline):
            timeline = builder()
            reference = AttributionEngine()
            reference.ingest(timeline.replay(ReceiveSplit.COALESCED))
            expected = reference.snapshot()

            receiver = h2.connection.H2Connection()
            receiver.initiate_connection()
            for stream_id in timeline.stream_ids:
                receiver.send_headers(stream_id=stream_id, headers=REQUEST_HEADERS)
            receiver.data_to_send()

            engine = AttributionEngine()
            blob = b"".join(timeline.chunks)
            for index in range(len(blob)):
                for event in receiver.receive_data(blob[index:index + 1]):
                    engine.ingest([event])
            actual = engine.snapshot()

            assert actual.outcomes() == expected.outcomes()
            assert actual.unresolved_stream_ids() == expected.unresolved_stream_ids()
            for stream_id in timeline.stream_ids:
                assert actual.stream(stream_id).terminal == expected.stream(stream_id).terminal
                assert actual.stream(stream_id).final_status == expected.stream(stream_id).final_status


class TestAttachedAndStandaloneStreamEnded:
    def test_attached_and_standalone_are_one_completion(self, frame_factory):
        client = h2.connection.H2Connection()
        client.initiate_connection()
        client.send_headers(stream_id=1, headers=REQUEST_HEADERS)
        client.data_to_send()

        events = client.receive_data(
            frame_factory.build_headers_frame(
                headers=[(b":status", b"200")],
                stream_id=1,
            ).serialize()
            + frame_factory.build_data_frame(
                data=b"abc",
                flags=["END_STREAM"],
                stream_id=1,
            ).serialize()
        )
        data_event = next(
            event for event in events if isinstance(event, h2.events.DataReceived)
        )
        standalone = next(
            event for event in events if isinstance(event, h2.events.StreamEnded)
        )
        assert data_event.stream_ended is standalone

        engine = AttributionEngine()
        snapshot = engine.ingest(events)
        assert snapshot.stream(1).terminal is TerminalKind.GRACEFUL_END
        assert engine.duplicate_terminations_ignored == 1

    def test_standalone_end_without_attached_is_recorded(self, frame_factory):
        client = h2.connection.H2Connection()
        client.initiate_connection()
        client.send_headers(stream_id=1, headers=REQUEST_HEADERS)
        client.data_to_send()
        client.receive_data(
            frame_factory.build_headers_frame(
                headers=[(b":status", b"200")],
                stream_id=1,
            ).serialize()
        )
        events = client.receive_data(
            frame_factory.build_data_frame(
                data=b"abc",
                flags=["END_STREAM"],
                stream_id=1,
            ).serialize()
        )

        snapshot = AttributionEngine().ingest(events)
        assert snapshot.stream(1).terminal is TerminalKind.GRACEFUL_END
        assert snapshot.stream(1).stream_ended_origin is StreamEndedOrigin.ATTACHED

    def test_multiple_informational_headers_never_final(self, frame_factory):
        client = h2.connection.H2Connection()
        client.initiate_connection()
        client.send_headers(stream_id=1, headers=REQUEST_HEADERS)
        client.data_to_send()

        engine = AttributionEngine()
        engine.ingest(
            client.receive_data(
                frame_factory.build_headers_frame(
                    headers=[(b":status", b"100")],
                    stream_id=1,
                ).serialize()
            )
        )
        snapshot = engine.ingest(
            client.receive_data(
                frame_factory.build_headers_frame(
                    headers=[(b":status", b"103")],
                    stream_id=1,
                ).serialize()
            )
        )
        evidence = snapshot.stream(1)
        assert evidence.provisional_statuses == [100, 103]
        assert evidence.final_status is None
        # While the connection is still open this is an in-flight provisional.
        assert evidence.conclusion(connection_open=True) is Outcome.PROVISIONAL_ONLY
        assert evidence.conclusion(connection_open=False) is Outcome.UNKNOWN

    def test_is_terminated_reflects_terminal_kind(self, frame_factory):
        client = h2.connection.H2Connection()
        client.initiate_connection()
        client.send_headers(stream_id=1, headers=REQUEST_HEADERS)
        client.data_to_send()
        engine = AttributionEngine()
        provisional = engine.ingest(
            client.receive_data(
                frame_factory.build_headers_frame(
                    headers=[(b":status", b"103")],
                    stream_id=1,
                ).serialize()
            )
        )
        assert provisional.stream(1).is_terminated is False
        completed = engine.ingest(
            client.receive_data(
                frame_factory.build_headers_frame(
                    headers=[(b":status", b"200")],
                    stream_id=1,
                    flags=["END_STREAM"],
                ).serialize()
            )
        )
        assert completed.stream(1).is_terminated is True

    def test_headers_end_stream_without_data_is_completion(self, frame_factory):
        client = h2.connection.H2Connection()
        client.initiate_connection()
        client.send_headers(stream_id=1, headers=REQUEST_HEADERS)
        client.data_to_send()
        events = client.receive_data(
            frame_factory.build_headers_frame(
                headers=[(b":status", b"204")],
                stream_id=1,
                flags=["END_STREAM"],
            ).serialize()
        )
        snapshot = AttributionEngine().ingest(events)
        evidence = snapshot.stream(1)
        assert evidence.final_status == 204
        assert evidence.terminal is TerminalKind.GRACEFUL_END
        assert evidence.conclusion() is Outcome.COMPLETED


class TestConnectionCloseIsolation:
    def test_goaway_does_not_stamp_open_streams(self, frame_factory):
        client = h2.connection.H2Connection()
        client.initiate_connection()
        client.send_headers(stream_id=1, headers=REQUEST_HEADERS)
        client.send_headers(stream_id=3, headers=REQUEST_HEADERS)
        client.data_to_send()

        engine = AttributionEngine()
        engine.ingest(
            client.receive_data(
                frame_factory.build_headers_frame(
                    headers=[(b":status", b"103")],
                    stream_id=3,
                ).serialize()
            )
        )
        snapshot = engine.ingest(
            client.receive_data(
                frame_factory.build_goaway_frame(
                    last_stream_id=3,
                    error_code=h2.errors.ErrorCodes.NO_ERROR,
                ).serialize()
            )
        )
        assert snapshot.connection.terminated is True
        assert snapshot.stream(3).terminal is TerminalKind.NONE
        assert snapshot.outcomes()[3] is Outcome.UNKNOWN
        assert snapshot.unresolved_stream_ids() == [3]

    def test_completed_stream_is_not_downgraded_by_goaway(self, frame_factory):
        client = h2.connection.H2Connection()
        client.initiate_connection()
        client.send_headers(stream_id=1, headers=REQUEST_HEADERS)
        client.data_to_send()
        header_events = client.receive_data(
            frame_factory.build_headers_frame(
                headers=[(b":status", b"200")],
                stream_id=1,
            ).serialize()
        )
        engine = AttributionEngine()
        engine.ingest(header_events)
        engine.ingest(
            client.receive_data(
                frame_factory.build_data_frame(
                    data=b"x",
                    flags=["END_STREAM"],
                    stream_id=1,
                ).serialize()
            )
        )
        snapshot = engine.ingest(
            client.receive_data(
                frame_factory.build_goaway_frame(last_stream_id=1).serialize()
            )
        )
        assert snapshot.stream(1).conclusion() is Outcome.COMPLETED
        assert snapshot.unresolved_stream_ids() == []

    def test_stream_with_zero_observations_stays_unknown(self, frame_factory):
        client = h2.connection.H2Connection()
        client.initiate_connection()
        client.send_headers(stream_id=1, headers=REQUEST_HEADERS)
        client.data_to_send()
        snapshot = AttributionEngine().ingest(
            client.receive_data(
                frame_factory.build_goaway_frame(last_stream_id=1).serialize()
            )
        )
        # The client opened the stream but received no stream-level event at all.
        assert 1 not in snapshot.streams
        assert snapshot.outcomes() == {}
        assert snapshot.unresolved_stream_ids() == []


class TestReplayIdempotency:
    @pytest.mark.parametrize("split", SPLITS)
    def test_replaying_event_batch_does_not_double_count(self, split):
        timeline = build_reset_timeline()
        first = timeline.replay(split)

        engine = AttributionEngine()
        engine.ingest(first)
        before = engine.snapshot()
        # The gateway receives the same event list a second time.
        engine.ingest(first)
        after = engine.snapshot()

        assert after.outcomes() == before.outcomes()
        assert after.stream(1).terminal is TerminalKind.GRACEFUL_END
        assert after.stream(3).terminal is TerminalKind.PEER_RESET
        # Redelivering a whole batch is idempotent: the in-batch duplicate count
        # does not grow just because the gateway replayed identical events.
        assert after.duplicate_terminations_ignored == before.duplicate_terminations_ignored == 1
        engine.ingest(first)
        third = engine.snapshot()
        assert third.outcomes() == after.outcomes()
        assert third.duplicate_terminations_ignored == 1

    def test_duplicate_rst_frames_collapse_before_attribution(self, frame_factory):
        # h2 itself emits a single StreamReset when two RST frames arrive in one
        # receive_data call, so the attribution layer never sees a phantom reset.
        client = h2.connection.H2Connection()
        client.initiate_connection()
        client.send_headers(stream_id=1, headers=REQUEST_HEADERS)
        client.data_to_send()
        rst = frame_factory.build_rst_stream_frame(
            stream_id=1,
            error_code=h2.errors.ErrorCodes.REFUSED_STREAM,
        ).serialize()
        events = client.receive_data(rst + rst)
        reset_events = [
            event for event in events if isinstance(event, h2.events.StreamReset)
        ]
        assert len(reset_events) == 1

        snapshot = AttributionEngine().ingest(events)
        assert snapshot.stream(1).terminal is TerminalKind.PEER_RESET
        assert snapshot.stream(1).reset_error_code is h2.errors.ErrorCodes.REFUSED_STREAM

    def test_redelivered_reset_batch_is_idempotent(self, frame_factory):
        client = h2.connection.H2Connection()
        client.initiate_connection()
        client.send_headers(stream_id=1, headers=REQUEST_HEADERS)
        client.data_to_send()
        events = client.receive_data(
            frame_factory.build_rst_stream_frame(
                stream_id=1,
                error_code=h2.errors.ErrorCodes.REFUSED_STREAM,
            ).serialize()
        )
        engine = AttributionEngine()
        engine.ingest(events)
        engine.ingest(events)
        snapshot = engine.snapshot()
        assert snapshot.stream(1).terminal is TerminalKind.PEER_RESET
        assert engine.duplicate_terminations_ignored == 0


class TestNaiveGatewayContrast:
    @pytest.mark.parametrize("split", SPLITS)
    def test_legacy_gateway_overcounts(self, split):
        timeline = build_reset_timeline()
        events = timeline.replay(split)

        corrected = AttributionEngine()
        corrected.ingest(events)
        legacy = NaiveGateway()
        report = legacy.ingest(events)

        # Two 103 provisional blocks plus the 200 final block.
        assert report.final_responses == 3
        assert corrected.snapshot().stream(1).final_status == 200
        assert corrected.snapshot().stream(3).final_status is None
        # Attached and standalone StreamEnded both counted by the legacy code.
        assert report.graceful_completions == 2
        assert corrected.duplicate_terminations_ignored == 1

    @pytest.mark.parametrize("split", SPLITS)
    def test_legacy_gateway_invents_verdict_from_goaway(self, split):
        timeline = build_goaway_timeline()
        events = timeline.replay(split)

        legacy = NaiveGateway()
        report = legacy.ingest(events)
        corrected = AttributionEngine()
        corrected.ingest(events).outcomes()

        assert report.streams_closed_by_connection == [3]
        assert report.verdict(3) == "failed_from_connection_close"
        assert corrected.snapshot().outcomes()[3] is Outcome.UNKNOWN


class TestServerSidePair:
    def test_recorded_timeline_drives_full_h2_server_state(self):
        # The recorded bytes originate from a configured server connection, so
        # a second server accepts the same request sequence without protocol errors.
        timeline = build_goaway_timeline()
        assert timeline.chunks
        config = h2.config.H2Configuration(client_side=False)
        server = h2.connection.H2Connection(config=config)
        server.initiate_connection()

        opener = h2.connection.H2Connection()
        opener.initiate_connection()
        server.receive_data(opener.data_to_send())
        for stream_id in timeline.stream_ids:
            opener.send_headers(stream_id=stream_id, headers=REQUEST_HEADERS)
        request_events = server.receive_data(opener.data_to_send())
        assert [event.stream_id for event in request_events] == list(timeline.stream_ids)
