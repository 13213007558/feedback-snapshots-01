"""Tests for privacy-preserving, reconciliation-oriented HPACK tracing."""
from __future__ import annotations

import json
import logging

from hpack import Decoder, Encoder, InvalidTableSizeError
from hpack.trace import TraceCollector, wire_fingerprint


def _encode_events(events, name):
    return [event for event in events if event["event"] == name]


def _assert_no_header_contents(events, raw_headers):
    blob = json.dumps(events, default=str)
    for name, value in raw_headers:
        name_b = name.encode() if isinstance(name, str) else name
        value_b = value.encode() if isinstance(value, str) else value
        name_s = name if isinstance(name, str) else name.decode()
        value_s = value if isinstance(value, str) else value.decode()
        assert name_s not in blob
        assert value_s not in blob
        assert name_b.hex() not in blob
        assert value_b.hex() not in blob


class TestTracePrivacy:
    def test_trace_contains_no_header_names_or_values(self):
        e = Encoder()
        t = TraceCollector()
        e.trace = t
        headers = [(":method", "GET"), ("x-secret-name", "x-secret-value")]
        e.encode(headers, huffman=False)

        _assert_no_header_contents(t.events, headers)

    def test_sensitive_field_trace_has_sizes_only(self):
        e = Encoder()
        t = TraceCollector()
        e.trace = t
        e.encode([("authorization", "Bearer very-secret", True)], huffman=False)

        field = _encode_events(t.events, "encoder.field")[0]
        assert field["sensitive"] is True
        assert field["wire_kind"] == "literal_never_indexed_name"
        assert field["added_entry_id"] is None
        _assert_no_header_contents(t.events, [(b"authorization", b"Bearer very-secret")])


class TestLogRedaction:
    def test_debug_logs_do_not_contain_header_contents(self, caplog):
        caplog.set_level(logging.DEBUG, logger="hpack")
        e = Encoder()
        wire = e.encode([("x-log-secret", "log-secret-value")], huffman=False)
        Decoder().decode(wire)

        assert "log-secret-value" not in caplog.text
        assert "x-log-secret" not in caplog.text


class TestEncoderTraceReconciliation:
    def test_indexed_hit_is_visible(self):
        e = Encoder()
        t = TraceCollector()
        e.trace = t
        e.encode([("x-key", "value")], huffman=False)
        t.clear()
        e.encode([("x-key", "value")], huffman=False)

        field = _encode_events(t.events, "encoder.field")[0]
        assert field["wire_kind"] == "indexed"
        assert field["index_space"] == "dynamic"
        assert field["entry_id"] == 1

    def test_added_entry_and_eviction_share_entry_ids(self):
        e = Encoder()
        e.header_table_size = 70
        t = TraceCollector()
        e.trace = t
        e.encode([("x-a", "1")], huffman=False)
        t.clear()
        e.encode([("x-b", "2")], huffman=False)

        field = _encode_events(t.events, "encoder.field")[0]
        assert field["added_entry_id"] == 2
        assert field["evicted"] == [[1, 36]]

    def test_configured_size_is_pending_until_block_emits_it(self):
        e = Encoder()
        t = TraceCollector()
        e.trace = t
        e.header_table_size = 70
        configured = _encode_events(t.events, "encoder.table_size_configured")[0]
        assert configured["source"] == "local"
        assert configured["wire_state"] == "pending"
        assert _encode_events(t.events, "encoder.table_size_update") == []

        e.encode([(":method", "GET")], huffman=False)
        emitted = _encode_events(t.events, "encoder.table_size_update")[0]
        assert emitted["wire_state"] == "emitted"
        assert emitted["block"] == 1


class TestDecoderTraceReconciliation:
    def test_received_size_update_is_distinct_from_local_configuration(self):
        e = Encoder()
        e.header_table_size = 70
        wire = e.encode([(":method", "GET")], huffman=False)

        d = Decoder()
        t = TraceCollector()
        d.trace = t
        d.decode(wire)

        assert _encode_events(t.events, "decoder.table_size_configured") == []
        update = _encode_events(t.events, "decoder.table_size_update")[0]
        assert update["wire_state"] == "received"
        assert update["accepted"] is True

    def test_local_decoder_configuration_is_marked_not_on_wire(self):
        d = Decoder()
        t = TraceCollector()
        d.trace = t
        d.header_table_size = 70

        configured = _encode_events(t.events, "decoder.table_size_configured")[0]
        assert configured["source"] == "local"
        assert configured["wire_state"] == "not_on_wire"
        assert _encode_events(t.events, "decoder.table_size_update") == []

    def test_rejected_size_update_is_recorded_before_error(self):
        d = Decoder()
        d.max_allowed_table_size = 64
        t = TraceCollector()
        d.trace = t
        try:
            d.decode(b"\x3f\x46\x82")
        except InvalidTableSizeError:
            pass
        else:
            raise AssertionError("expected InvalidTableSizeError")

        update = _encode_events(t.events, "decoder.table_size_update")[0]
        assert update["accepted"] is False
        assert update["requested"] == 101

    def test_decoder_block_fingerprint_matches_wire(self):
        e = Encoder()
        wire = e.encode([(":method", "GET")], huffman=False)
        d = Decoder()
        t = TraceCollector()
        d.trace = t
        d.decode(wire)

        block = _encode_events(t.events, "decoder.block")[0]
        assert block["wire_sha256"] == wire_fingerprint(wire)
        assert block["fields"] == 1


class TestSyntheticSequences:
    """Two runs with identical final size/occupancy but different interim steps."""

    @staticmethod
    def _execute(steps):
        e = Encoder()
        t = TraceCollector()
        e.trace = t
        wires = []
        for step in steps:
            if step[0] == "size":
                e.header_table_size = step[1]
            else:
                wires.append(e.encode(step[1], huffman=False))
        return e, t, wires

    @classmethod
    def _run_a(cls):
        return cls._execute([
            ("encode", [("x-a", "1"), ("x-b", "2"), ("x-c", "3")]),
            ("size", 70),
            ("encode", [("x-d", "4")]),
            ("size", 100),
            ("encode", [(":method", "GET")]),
            ("size", 70),
            ("encode", [("x-d", "4")]),
        ])

    @classmethod
    def _run_b(cls):
        return cls._execute([
            ("encode", [("x-a", "1"), ("x-b", "2"), ("x-c", "3")]),
            ("encode", [("x-d", "4")]),
            ("size", 36),
            ("encode", [("x-e", "5")]),
            ("size", 70),
            ("encode", [(":method", "GET")]),
            ("encode", [("x-d", "4")]),
        ])

    @staticmethod
    def _non_empty_evictions(events):
        return [
            (event["event"], event["block"], event["evicted"])
            for event in events
            if event["event"] in {"encoder.table_size_configured", "encoder.table_size_update", "encoder.field"}
            and event["evicted"]
        ]

    def test_final_state_is_identical(self):
        e_a, _, _ = self._run_a()
        e_b, _, _ = self._run_b()

        assert e_a.header_table_size == e_b.header_table_size == 70
        assert e_a.header_table._current_size == e_b.header_table._current_size == 36
        assert len(e_a.header_table.dynamic_entries) == len(e_b.header_table.dynamic_entries) == 1
        assert e_a._wire_table_size == e_b._wire_table_size == 70
        assert e_a.header_table.snapshot() == [(4, 36)]
        assert e_b.header_table.snapshot() == [(6, 36)]

    def test_eviction_history_differs_and_is_visible(self):
        e_a, t_a, _ = self._run_a()
        e_b, t_b, _ = self._run_b()

        assert self._non_empty_evictions(t_a.events) == [
            ("encoder.table_size_configured", None, [[1, 36], [2, 36]]),
            ("encoder.table_size_update", 2, [[1, 36], [2, 36]]),
            ("encoder.field", 2, [[3, 36]]),
        ]
        assert self._non_empty_evictions(t_b.events) == [
            ("encoder.table_size_configured", None, [[1, 36], [2, 36], [3, 36]]),
            ("encoder.table_size_update", 3, [[1, 36], [2, 36], [3, 36]]),
            ("encoder.field", 3, [[4, 36]]),
            ("encoder.field", 5, [[5, 36]]),
        ]
        assert e_a.header_table.snapshot() == [(4, 36)]
        assert e_b.header_table.snapshot() == [(6, 36)]

    def test_interim_sizes_and_blocks_are_recoverable(self):
        _, t_a, _ = self._run_a()
        _, t_b, _ = self._run_b()

        updates_a = [
            (event["block"], event["requested"], event["new_max"], event["wire_state"])
            for event in t_a.events
            if event["event"] == "encoder.table_size_update"
        ]
        updates_b = [
            (event["block"], event["requested"], event["new_max"], event["wire_state"])
            for event in t_b.events
            if event["event"] == "encoder.table_size_update"
        ]

        assert updates_a == [(2, 70, 70, "emitted"), (3, 100, 100, "emitted"), (4, 70, 70, "emitted")]
        assert updates_b == [(3, 36, 36, "emitted"), (4, 70, 70, "emitted")]

    def test_later_ordinary_field_is_reused_only_in_a(self):
        _, t_a, _ = self._run_a()
        _, t_b, _ = self._run_b()

        last_a = [event for event in t_a.events if event["event"] == "encoder.field"][-1]
        last_b = [event for event in t_b.events if event["event"] == "encoder.field"][-1]

        assert last_a["wire_kind"] == "indexed"
        assert last_a["entry_id"] == 4
        assert last_b["wire_kind"] == "literal_incremental_new_name"
        assert last_b["entry_id"] is None
        assert last_b["added_entry_id"] == 6

    def test_sequences_round_trip_through_a_traced_decoder(self):
        for encode_run in (self._run_a, self._run_b):
            e, encoder_trace, wires = encode_run()
            blocks = [
                event for event in encoder_trace.events
                if event["event"] == "encoder.block"
            ]

            d = Decoder()
            decoder_trace = TraceCollector()
            d.trace = decoder_trace
            for wire in wires:
                d.decode(wire, raw=True)

            received = [
                (event["block"], event["requested"], event["wire_state"])
                for event in decoder_trace.events
                if event["event"] == "decoder.table_size_update"
            ]
            expected = [
                (event["block"], event["requested"], "received")
                for event in encoder_trace.events
                if event["event"] == "encoder.table_size_update"
            ]
            assert received == expected
            assert d.header_table.snapshot() == e.header_table.snapshot()
            assert [event["wire_sha256"] for event in blocks] == [
                event["wire_sha256"] for event in decoder_trace.events
                if event["event"] == "decoder.block"
            ]
