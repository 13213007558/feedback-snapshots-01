"""
Regression coverage for offline PRIORITY recordings.

These tests model the offline HTTP/2 checker described in the feedback task:
chunked recordings with complete and damaged PRIORITY frames, per-stream
dependency state, frame-boundary recovery after a bad frame, independent
sessions and the 4,000-frame healthy throughput budget.
"""

from __future__ import annotations

import json
import random
import time
from pathlib import Path

import pytest

from hyperframe.exceptions import InvalidDataError, InvalidFrameError
from hyperframe.frame import (
    Frame,
    HeadersFrame,
    PingFrame,
    PriorityFrame,
)
from hyperframe.priority_audit import (
    INTEGRITY_COMPLETE,
    INTEGRITY_MALFORMED,
    INTEGRITY_TRUNCATED,
    PriorityChecker,
    PriorityRecordingReader,
    audit_recording,
    audit_sessions,
    main as priority_audit_main,
)

TEST_DIR = Path(__file__).parent
EXTERNAL_PRIORITY_NORMAL = (
    TEST_DIR / "http2-frame-test-case" / "priority" / "normal.json"
)


def priority_wire(
    stream_id: int,
    depends_on: int = 0,
    weight: int = 0,
    exclusive: bool = False,
) -> bytes:
    return PriorityFrame(
        stream_id,
        depends_on=depends_on,
        stream_weight=weight,
        exclusive=exclusive,
    ).serialize()


def ping_wire(opaque: bytes = b"01234567") -> bytes:
    return PingFrame(0, opaque_data=opaque).serialize()


def healthy_recording() -> bytes:
    # Mirrors the external "normal priority frame" fixture: header stream 9,
    # dependency 11, wire weight byte 7 (RFC weight 8), non-exclusive.
    return b"".join(
        [
            priority_wire(9, depends_on=11, weight=7),
            priority_wire(3, depends_on=1, weight=31, exclusive=True),
            priority_wire(7, depends_on=0, weight=0),
            ping_wire(b"ctrl0001"),
        ]
    )


def damaged_length_recording(declared_length: int, body: bytes, follow: bytes) -> bytes:
    header = (
        (declared_length >> 16) & 0xFF,
        (declared_length >> 8) & 0xFF,
        declared_length & 0xFF,
        0x02,  # PRIORITY
        0x00,  # no flags
        0x00, 0x00, 0x00, 0x09,  # stream id 9
    )
    return bytes(header) + body + follow


def run_checker_in_chunks(blob: bytes, chunk_size: int, session_id: str = "s"):
    checker = PriorityChecker(session_id=session_id)
    records = []
    for start in range(0, len(blob), chunk_size):
        records.extend(checker.feed(blob[start:start + chunk_size]))
    report = checker.finish()
    return report, records


class TestPriorityFrameContract:
    def test_complete_frame_matches_external_fixture(self):
        frame, length = Frame.parse_frame_header(
            memoryview(bytes.fromhex("000005020000000009"))
        )
        frame.parse_body(memoryview(b"\x00\x00\x00\x0b\x07"))

        assert length == 5
        assert isinstance(frame, PriorityFrame)
        assert frame.stream_id == 9
        assert frame.depends_on == 11
        assert frame.stream_weight == 7
        assert frame.exclusive is False
        assert frame.body_len == 5

        if EXTERNAL_PRIORITY_NORMAL.exists():
            fixture = json.loads(EXTERNAL_PRIORITY_NORMAL.read_text())
            assert fixture["frame"]["stream_identifier"] == frame.stream_id
            assert fixture["frame"]["frame_payload"]["stream_dependency"] == frame.depends_on
            assert fixture["frame"]["frame_payload"]["weight"] - 1 == frame.stream_weight
            assert (fixture["frame"]["frame_payload"]["exclusive"] or False) == frame.exclusive

    @pytest.mark.parametrize("body_length", [0, 1, 2, 3, 4])
    def test_short_body_raises_typed_error_without_half_update(self, body_length):
        frame = PriorityFrame(9)
        body = b"\x00" * body_length
        with pytest.raises(InvalidFrameError):
            frame.parse_body(memoryview(body))

        # The failed parse must not publish any dependency attributes.
        assert frame.depends_on == 0
        assert frame.stream_weight == 0
        assert frame.exclusive is False
        assert frame.body_len == 0

    @pytest.mark.parametrize("body_length", [6, 7, 8, 16])
    def test_oversized_body_raises_typed_error(self, body_length):
        frame = PriorityFrame(9)
        with pytest.raises(InvalidFrameError, match="5 byte body"):
            frame.parse_body(memoryview(b"\x00" * body_length))

        assert frame.depends_on == 0
        assert frame.stream_weight == 0
        assert frame.exclusive is False

    def test_zero_stream_is_rejected_at_header_construction(self):
        wire = bytes.fromhex("000005020000000000") + b"\x00\x00\x00\x00\x00"
        with pytest.raises(InvalidDataError):
            Frame.parse_frame_header(memoryview(wire[:9]), strict=True)

    def test_exclusive_bit_round_trips_and_masks(self):
        frame = PriorityFrame(1, depends_on=5, stream_weight=255, exclusive=True)
        wire = frame.serialize()
        assert wire[9:14] == b"\x80\x00\x00\x05\xff"

        parsed, _ = Frame.parse_frame_header(memoryview(wire[:9]))
        parsed.parse_body(memoryview(wire[9:]))
        assert parsed.exclusive is True
        assert parsed.depends_on == 5
        assert parsed.stream_weight == 255

        # A raw dependency word with the high bit set decodes to exclusive
        # plus the masked 31-bit dependency id.
        raw_wire = priority_wire(1, depends_on=0x80000005, weight=64)
        raw_frame, _ = Frame.parse_frame_header(memoryview(raw_wire[:9]))
        raw_frame.parse_body(memoryview(raw_wire[9:]))
        assert raw_frame.exclusive is True
        assert raw_frame.depends_on == 5
        assert raw_frame.stream_weight == 64


class TestCompleteRecordingsUpdateOnlyOwnStream:
    def test_complete_recording_updates_each_own_stream(self):
        report = audit_recording(healthy_recording(), session_id="complete")

        assert report.integrity == INTEGRITY_COMPLETE
        assert report.ok
        assert report.frame_count == 4
        assert report.priority_count == 3
        assert report.issues == []

        dependencies = report.dependencies
        assert set(dependencies) == {9, 3, 7}
        assert dependencies[9].depends_on == 11
        assert dependencies[9].stream_weight == 7
        assert dependencies[9].exclusive is False
        assert dependencies[9].rfc_weight == 8
        assert dependencies[3].depends_on == 1
        assert dependencies[3].exclusive is True
        assert dependencies[3].stream_weight == 31
        assert dependencies[7].depends_on == 0
        assert dependencies[7].exclusive is False

        # Dependency targets are parent ids, not state keys.
        assert {update.stream_id for update in report.updates} == {9, 3, 7}
        assert all(update.frame_kind == "PriorityFrame" for update in report.updates)

    def test_ping_after_priorities_is_attributed_to_stream_zero(self):
        blob = healthy_recording()
        report, records = run_checker_in_chunks(blob, chunk_size=16)
        pings = [record for record in records if isinstance(record.frame, PingFrame)]
        assert len(pings) == 1
        ping_record = pings[0]
        assert ping_record.frame.stream_id == 0
        assert ping_record.frame.opaque_data == b"ctrl0001"
        # PING starts after three 14-byte PRIORITY frames.
        assert ping_record.offset == 3 * (9 + 5)
        assert report.frame_type_counts[0x06] == 1


class TestDamagedRecordings:
    @pytest.mark.parametrize(
        ("declared_length", "body"),
        [
            (0, b""),
            (3, b"\x80\x00\x00"),
            (4, b"\x80\x00\x00\x0b"),
            (6, b"\x80\x00\x00\x01\xff\xaa"),
            (8, b"\x80\x00\x00\x01\xff\xaa\xaa\xaa"),
        ],
    )
    def test_damaged_priority_leaves_no_update_and_next_ping_stays_aligned(
        self, declared_length, body
    ):
        follow = ping_wire(b"afterbad")
        blob = damaged_length_recording(declared_length, body, follow)
        damaged_end = 9 + declared_length

        for chunk_size in (1, 2, 3, 4, 5, 7, 9, 13, 64, 10_000):
            report, records = run_checker_in_chunks(blob, chunk_size)

            assert report.priority_count == 0
            assert report.updates == []
            assert report.dependencies == {}
            assert report.integrity == INTEGRITY_MALFORMED
            assert len(report.issues) == 1
            issue = report.issues[0]
            assert issue.kind == "malformed_frame"
            assert issue.error_type == "InvalidFrameError"
            assert issue.offset == 0
            assert issue.declared_length == declared_length
            assert issue.frame_type == 0x02
            assert issue.stream_id == 9

            pings = [record for record in records if isinstance(record.frame, PingFrame)]
            assert len(pings) == 1
            assert pings[0].frame.stream_id == 0
            assert pings[0].frame.opaque_data == b"afterbad"
            assert pings[0].offset == damaged_end

    def test_damaged_priority_on_stream_zero_is_skipped_at_declared_boundary(self):
        # Header stream id 0 is rejected by PriorityFrame construction; the
        # walker must still skip the declared five-byte body and find the PING.
        bad = (
            b"\x00\x00\x05\x02\x00\x00\x00\x00\x00"
            + b"\x00\x00\x00\x00\x00"
            + ping_wire(b"zero-str")
        )
        report, records = run_checker_in_chunks(bad, chunk_size=3)
        assert report.dependencies == {}
        assert len(report.issues) == 1
        assert report.issues[0].error_type == "InvalidDataError"
        pings = [r for r in records if isinstance(r.frame, PingFrame)]
        assert len(pings) == 1
        assert pings[0].frame.stream_id == 0
        assert pings[0].frame.opaque_data == b"zero-str"
        assert pings[0].offset == 14

    def test_truncated_priority_body_at_eof_is_incomplete_without_update(self):
        truncated = priority_wire(11, depends_on=5, weight=10)[:-2]  # 3 of 5 body bytes
        reader = PriorityRecordingReader("trunc")
        records = []
        for start in range(0, len(truncated), 3):
            records.extend(reader.feed(truncated[start:start + 3]))

        # While bytes are still pending there is neither a record nor an issue.
        assert records == []
        assert reader.issues == []

        residue_issues = reader.finish()
        assert len(residue_issues) == 1
        issue = residue_issues[0]
        assert issue.kind == "truncated_body"
        assert issue.declared_length == 5
        assert issue.available_length == 3
        assert issue.offset == 0

        checker = PriorityChecker("trunc")
        for start in range(0, len(truncated), 1):
            checker.feed(truncated[start:start + 1])
        report = checker.finish()
        assert report.updates == []
        assert report.dependencies == {}
        assert report.integrity == INTEGRITY_TRUNCATED

    def test_truncated_header_at_eof_is_reported(self):
        reader = PriorityRecordingReader("header-trunc")
        reader.feed(priority_wire(1)[ :4])
        issues = reader.finish()
        assert len(issues) == 1
        assert issues[0].kind == "truncated_header"
        assert issues[0].available_length == 4

    def test_healthy_update_before_damage_is_retained_and_later_ping_aligns(self):
        blob = (
            priority_wire(1, depends_on=0, weight=5)
            + damaged_length_recording(4, b"\x80\x00\x00\x0b", ping_wire(b"tailping"))
        )
        report, records = run_checker_in_chunks(blob, chunk_size=5)

        # The complete priority that preceded the damage is still published.
        assert report.priority_count == 1
        assert report.dependencies[1].depends_on == 0
        assert report.dependencies[1].stream_weight == 5
        assert len(report.issues) == 1
        assert report.issues[0].offset == 14
        pings = [record for record in records if isinstance(record.frame, PingFrame)]
        assert len(pings) == 1
        assert pings[0].frame.stream_id == 0
        assert pings[0].frame.opaque_data == b"tailping"
        # Healthy PRIORITY (14) + damaged frame (9 + 4 = 13).
        assert pings[0].offset == 14 + 13

    def test_truncated_frame_after_known_boundary_reports_correct_offset(self):
        blob = priority_wire(2, depends_on=1, weight=9) + priority_wire(
            3, depends_on=2, weight=4
        )[:-2]
        report = audit_recording(blob, session_id="after-boundary")
        assert report.priority_count == 1
        assert report.dependencies[2].depends_on == 1
        assert report.integrity == INTEGRITY_TRUNCATED
        assert len(report.issues) == 1
        issue = report.issues[0]
        assert issue.kind == "truncated_body"
        assert issue.offset == 14
        assert issue.declared_length == 5
        assert issue.available_length == 3


class TestChunkSplitInvariance:
    @pytest.mark.parametrize("chunk_size", range(1, len(healthy_recording()) + 1))
    def test_every_fixed_split_gives_same_verdict(self, chunk_size):
        blob = healthy_recording()
        whole = audit_recording(blob, session_id="split")
        split_report, _ = run_checker_in_chunks(blob, chunk_size, session_id="split")

        assert split_report.frame_count == whole.frame_count
        assert split_report.priority_count == whole.priority_count
        assert split_report.integrity == whole.integrity
        assert {k: v.to_dict() for k, v in split_report.dependencies.items()} == {
            k: v.to_dict() for k, v in whole.dependencies.items()
        }
        assert [i.kind for i in split_report.issues] == [i.kind for i in whole.issues]

    def test_random_chunk_sequences_are_invariant(self):
        rng = random.Random(20261209)
        blob = damaged_length_recording(4, b"\x80\x00\x00\x0b", ping_wire(b"random!!"))
        expected = audit_recording(blob, session_id="rand")
        for _ in range(25):
            checker = PriorityChecker("rand")
            pos = 0
            while pos < len(blob):
                size = rng.randint(1, 17)
                checker.feed(blob[pos:pos + size])
                pos += size
            report = checker.finish()
            assert report.integrity == expected.integrity
            assert report.priority_count == 0
            assert report.dependencies == {}
            assert [i.kind for i in report.issues] == ["malformed_frame"]
            assert report.issues[0].error_type == "InvalidFrameError"
            ping_counts = report.frame_type_counts.get(0x06, 0)
            assert ping_counts == 1


class TestSessionIndependence:
    def test_independent_sessions_do_not_share_state(self):
        bad = damaged_length_recording(4, b"\x80\x00\x00\x0b", ping_wire(b"bad-sess"))
        good = healthy_recording()
        aggregate = audit_sessions({"damaged-connection": bad, "healthy-connection": good})

        assert aggregate.integrity == INTEGRITY_MALFORMED
        assert not aggregate.ok

        bad_report = aggregate.session("damaged-connection")
        good_report = aggregate.session("healthy-connection")
        assert bad_report.dependencies == {}
        assert len(bad_report.issues) == 1
        assert good_report.ok
        assert set(good_report.dependencies) == {9, 3, 7}

    def test_same_stream_and_payload_in_two_sessions_are_scoped(self):
        session_a = priority_wire(1, depends_on=3, weight=10) + ping_wire(b"samepl01")
        session_b = priority_wire(1, depends_on=7, weight=20, exclusive=True) + ping_wire(
            b"samepl01"
        )
        aggregate = audit_sessions({"a": session_a, "b": session_b})
        assert aggregate.ok
        update_a = aggregate.session("a").dependencies[1]
        update_b = aggregate.session("b").dependencies[1]
        assert (update_a.depends_on, update_a.stream_weight, update_a.exclusive) == (3, 10, False)
        assert (update_b.depends_on, update_b.stream_weight, update_b.exclusive) == (7, 20, True)


class TestHeadersPrioritySharing:
    def test_headers_priority_section_updates_own_stream(self):
        frame = HeadersFrame(
            4,
            data=b"\x82",
            flags=["PRIORITY"],
            depends_on=2,
            stream_weight=9,
            exclusive=True,
        )
        report = audit_recording(frame.serialize(), session_id="headers")
        assert report.priority_count == 1
        update = report.updates[0]
        assert update.frame_kind == "HeadersFrame"
        assert update.stream_id == 4
        assert (update.depends_on, update.stream_weight, update.exclusive) == (2, 9, True)
        assert report.dependencies[4].depends_on == 2

    def test_malformed_headers_priority_section_leaves_no_update(self):
        # HEADERS with PRIORITY flag but only four priority bytes available.
        wire = (
            b"\x00\x00\x04\x01\x20\x00\x00\x00\x04"  # len=4 type=HEADERS flags=PRIORITY stream=4
            + b"\x80\x00\x00\x02"
        )
        report = audit_recording(wire, session_id="bad-headers")
        assert report.priority_count == 0
        assert report.updates == []
        assert len(report.issues) == 1
        assert report.issues[0].error_type == "InvalidFrameError"

    def test_headers_priority_can_be_disabled(self):
        frame = HeadersFrame(
            4, data=b"\x82", flags=["PRIORITY"], depends_on=2, stream_weight=9
        )
        report = audit_recording(frame.serialize(), include_headers_priority=False)
        assert report.priority_count == 0
        assert report.frame_count == 1
        assert report.ok


class TestCli:
    def test_json_cli_reports_boundaries_state_and_errors(self, tmp_path, capsys):
        recording = tmp_path / "recording.bin"
        recording.write_bytes(
            damaged_length_recording(4, b"\x80\x00\x00\x0b", ping_wire(b"cli-test"))
        )
        exit_code = priority_audit_main([str(recording), "--json"])
        assert exit_code == 1
        payload = json.loads(capsys.readouterr().out)
        assert payload["integrity"] == INTEGRITY_MALFORMED
        assert payload["dependencies"] == {}
        issue = payload["issues"][0]
        assert issue["kind"] == "malformed_frame"
        assert issue["error_type"] == "InvalidFrameError"
        assert payload["frame_name_counts"].get("PingFrame") == 1

    def test_text_cli_emits_frame_and_issue_records(self, tmp_path, capsys):
        recording = tmp_path / "healthy.bin"
        recording.write_bytes(healthy_recording())
        exit_code = priority_audit_main([str(recording), "--chunk-size", "7"])
        assert exit_code == 0
        output = capsys.readouterr().out
        assert "FRAME #0 offset=0 type=PriorityFrame(0x02) stream=9 length=5" in output
        assert "PRIORITY" in output and "stream=9 depends_on=11 weight=7" in output
        assert "SUMMARY session=" in output and "integrity=complete" in output
        assert "DEPENDENCY stream=9 -> depends_on=11 weight=7 exclusive=0" in output


class TestThroughput:
    def test_4000_healthy_small_frames_stay_fast(self):
        frames = b"".join(
            priority_wire(
                stream_id=i + 1,
                depends_on=i % 100,
                weight=i % 256,
                exclusive=bool(i % 2),
            )
            for i in range(4000)
        )

        # Warm up imports/caches before measurement.
        audit_recording(frames)

        audit_times = []
        for _ in range(7):
            started = time.perf_counter()
            report = audit_recording(frames)
            audit_times.append(time.perf_counter() - started)
        assert report.frame_count == 4000
        assert report.priority_count == 4000
        assert report.ok
        # Generous absolute budget so the test is machine/load independent;
        # the strict <=10% overhead versus the pinned baseline is measured by
        # tests/bench_priority_recordings.py and the independent review probe.
        assert min(audit_times) < 2.0

        def minimal_parse_walk(blob: bytes) -> int:
            position = 0
            count = 0
            while position + 9 <= len(blob):
                frame, length = Frame.parse_frame_header(
                    memoryview(blob[position:position + 9])
                )
                frame.parse_body(memoryview(blob[position + 9:position + 9 + length]))
                position += 9 + length
                count += 1
            assert position == len(blob)
            return count

        raw_times = []
        for _ in range(7):
            started = time.perf_counter()
            count = minimal_parse_walk(frames)
            raw_times.append(time.perf_counter() - started)
        assert count == 4000
        # The auditor adds reassembly and state bookkeeping on top of the same
        # parse path; keep this a loose smoke guard against quadratic or
        # heavyweight regressions rather than a tight timing assertion.
        assert min(audit_times) < max(0.2, min(raw_times) * 10)
