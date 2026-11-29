"""Produce reconciliation-ready traces for two synthetic HPACK sequences.

Both sequences finish with the same maximum table size and occupancy, but they
misbehave differently because the table was shrunk at different steps. The
output contains no header names or values.

Run from the repository root:

    .venv/bin/python docs/source/incident/trace_two_sequences.py > trace.json
"""
from __future__ import annotations

import json
from collections.abc import Sequence

from hpack import Decoder, Encoder
from hpack.trace import TraceCollector

Steps = Sequence[tuple[str, object]]


def run(steps: Steps) -> dict[str, object]:
    encoder = Encoder()
    trace = TraceCollector()
    encoder.trace = trace
    wires: list[bytes] = []
    for kind, payload in steps:
        if kind == "size":
            encoder.header_table_size = int(payload)  # type: ignore[arg-type]
        else:
            wires.append(encoder.encode(payload, huffman=False))  # type: ignore[arg-type]

    decoder = Decoder()
    decoder_trace = TraceCollector()
    decoder.trace = decoder_trace
    for wire in wires:
        decoder.decode(wire, raw=True)

    return {
        "encoder_events": list(trace.events),
        "decoder_events": list(decoder_trace.events),
        "final": {
            "max_size": encoder.header_table_size,
            "current_size": encoder.header_table._current_size,
            "snapshot": encoder.header_table.snapshot(),
            "decoder_snapshot": decoder.header_table.snapshot(),
        },
    }


SEQUENCE_A: Steps = [
    ("encode", [("x-a", "1"), ("x-b", "2"), ("x-c", "3")]),
    ("size", 70),
    ("encode", [("x-d", "4")]),
    ("size", 100),
    ("encode", [(":method", "GET")]),
    ("size", 70),
    ("encode", [("x-d", "4")]),
]

SEQUENCE_B: Steps = [
    ("encode", [("x-a", "1"), ("x-b", "2"), ("x-c", "3")]),
    ("encode", [("x-d", "4")]),
    ("size", 36),
    ("encode", [("x-e", "5")]),
    ("size", 70),
    ("encode", [(":method", "GET")]),
    ("encode", [("x-d", "4")]),
]


def summarize(name: str, result: dict[str, object]) -> dict[str, object]:
    events = result["encoder_events"]
    assert isinstance(events, list)
    return {
        "name": name,
        "final": result["final"],
        "size_updates": [
            {
                "block": event["block"],
                "from": event["previous_max"],
                "to": event["new_max"],
                "wire_state": event["wire_state"],
                "evicted": event["evicted"],
            }
            for event in events
            if event["event"] == "encoder.table_size_update"
        ],
        "last_field": next(
            {
                "block": event["block"],
                "wire_kind": event["wire_kind"],
                "index": event["index"],
                "entry_id": event["entry_id"],
                "added_entry_id": event["added_entry_id"],
                "evicted": event["evicted"],
            }
            for event in reversed(events)
            if event["event"] == "encoder.field"
        ),
    }


def main() -> None:
    a = run(SEQUENCE_A)
    b = run(SEQUENCE_B)
    report = {
        "schema": "hpack.trace.v1",
        "sequences": [summarize("A", a), summarize("B", b)],
        "reconciliation": {
            "same_final_size": a["final"]["max_size"] == b["final"]["max_size"],
            "same_final_occupancy": a["final"]["current_size"] == b["final"]["current_size"],
            "same_entry_count": len(a["final"]["snapshot"]) == len(b["final"]["snapshot"]),  # type: ignore[arg-type]
            "different_entry_identity": a["final"]["snapshot"] != b["final"]["snapshot"],
            "a_reused_entry": summarize("A", a)["last_field"]["wire_kind"] == "indexed",
            "b_inserted_new_entry": summarize("B", b)["last_field"]["wire_kind"] != "indexed",
        },
        "traces": {"A": a, "B": b},
    }
    print(json.dumps(report, indent=2, sort_keys=True))


if __name__ == "__main__":
    main()
