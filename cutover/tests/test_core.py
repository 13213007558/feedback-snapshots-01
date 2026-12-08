"""Offline tests for identity, journals, chaos windows and collision logic."""

from __future__ import annotations

import json
from pathlib import Path

from cutover.chaos import ChaosPlan, ChaosWindow, ReceiptDropInjector
from cutover.model import (
    EVENT_ID_HEADER,
    AttemptRecord,
    BusinessEvent,
    acknowledged_event_ids,
    append_jsonl,
    atomic_write_json,
    event_id_from_message,
)
from cutover.reconcile import StreamIndex, sequence_collision_report
from cutover.router import AuthorityRouter, write_authority


def test_event_identity_prefers_header_then_body():
    headers = {EVENT_ID_HEADER: "EVT-1", "Nats-Msg-Id": "EVT-1"}
    assert event_id_from_message(headers, b'{"event_id": "BODY-1"}') == "EVT-1"
    assert event_id_from_message(None, b'{"event_id": "BODY-2"}') == "BODY-2"
    assert event_id_from_message({"x-other": "y"}, b"not-json") is None
    folded = event_id_from_message({EVENT_ID_HEADER.upper(): "EVT-3"}, None)
    assert folded == "EVT-3"


def test_business_event_headers_and_body_carry_id():
    event = BusinessEvent.new("exp1", "w2", 7, metric="latency")
    assert event.event_id == "exp1-w2-000007"
    headers = event.headers()
    assert headers[EVENT_ID_HEADER] == "exp1-w2-000007"
    assert headers["Nats-Msg-Id"] == "exp1-w2-000007"
    body = json.loads(event.body())
    assert body["event_id"] == "exp1-w2-000007"
    assert body["writer_id"] == "w2"
    assert body["business_seq"] == 7
    assert body["metric"] == "latency"


def test_ack_truth_unions_acked_attempts(tmp_path: Path):
    journal = tmp_path / "acks" / "w0.jsonl"
    append_jsonl(
        journal,
        AttemptRecord(
            event_id="E1",
            writer_id="w0",
            attempt=1,
            target_side="old",
            stream="S",
            subject="s",
            outcome="unknown",
            receipt_dropped=True,
        ),
    )
    append_jsonl(
        journal,
        AttemptRecord(
            event_id="E1",
            writer_id="w0",
            attempt=2,
            target_side="new",
            stream="S2",
            subject="s2",
            outcome="acked",
            seq=9,
            duplicate=True,
        ),
    )
    append_jsonl(
        journal,
        AttemptRecord(
            event_id="E2",
            writer_id="w0",
            attempt=1,
            target_side="old",
            stream="S",
            subject="s",
            outcome="failed",
            error="boom",
        ),
    )
    truth = acknowledged_event_ids([journal])
    assert set(truth) == {"E1"}
    assert truth["E1"]["duplicate"] is True
    assert truth["E1"]["target_side"] == "new"


def test_router_file_state_roundtrip(tmp_path: Path):
    state_path = tmp_path / "authority.json"
    router = AuthorityRouter(state_path)
    assert router.authority() == "old"
    write_authority(state_path, "new", "cutover", generation=2)
    assert router.read(force=True).authority == "new"
    assert router.read().generation == 2
    assert router.authority() == "new"
    write_authority(state_path, "old", "rollback", generation=3)
    assert router.read(force=True).authority == "old"


def test_chaos_window_matching_and_dedup_counts():
    window = ChaosWindow(name="w", center_ms=10_000, radius_ms=1_000, drops_per_writer=2, target_side="old")
    assert window.matches(10_500, "old")
    assert not window.matches(10_500, "new")
    assert not window.matches(12_000, "old")
    plan = ChaosPlan(enabled=True, windows=[window])
    injector = ReceiptDropInjector(plan, "w0")
    assert injector.should_drop(9_800, "old") is window
    assert injector.should_drop(9_900, "old") is window
    assert injector.should_drop(10_000, "old") is None  # quota exhausted
    disabled = ReceiptDropInjector(ChaosPlan(enabled=False, windows=[window]), "w0")
    assert disabled.should_drop(10_000, "old") is None


def test_chaos_plan_json_roundtrip(tmp_path: Path):
    path = tmp_path / "chaos.json"
    plan = ChaosPlan(enabled=True, windows=[ChaosWindow("a", 1, 2, 1, "old")])
    plan.write(path)
    loaded = ChaosPlan.load(path)
    assert loaded.enabled and loaded.windows[0].name == "a"
    assert loaded.windows[0].target_side == "old"


def _index(pairs: dict[int, str], logical: str, stream: str) -> StreamIndex:
    index = StreamIndex(logical_name=logical, side=logical, stream=stream)
    for seq, event_id in pairs.items():
        index.seq_to_event[seq] = event_id
        index.events.setdefault(event_id, []).append(
            __import__("cutover.reconcile", fromlist=["IndexedEvent"]).IndexedEvent(
                event_id=event_id, seq=seq, subject="s", data=b"{}", headers={}
            )
        )
    return index


def test_sequence_collisions_distinguish_same_numbers():
    mirror = _index({1: "OLD-SEED-1", 2: "OLD-SEED-2", 3: "OLD-SEED-3"}, "mirror", "MIR")
    new_auth = _index({1: "NEW-W0-1", 2: "NEW-W0-2", 3: "OLD-SEED-3", 4: "NEW-W1-9"}, "new", "NEW")
    report = sequence_collision_report(mirror, new_auth, min_required=2)
    assert report["ok"]
    assert report["sequence_collision_count"] == 2
    assert report["same_seq_same_event_count"] == 1
    seqs = {item["seq"] for item in report["collisions"]}
    assert seqs == {1, 2}
    first = report["collisions"][0]
    assert first["mirror_event_id"] != first["new_domain_event_id"]
    assert first["mirror_event_present"] and first["new_event_present"]


def test_sequence_collision_fails_when_too_few():
    mirror = _index({1: "A"}, "mirror", "M")
    new_auth = _index({1: "A"}, "new", "N")
    report = sequence_collision_report(mirror, new_auth, min_required=3)
    assert not report["ok"]
    assert report["sequence_collision_count"] == 0


def test_atomic_write_json(tmp_path: Path):
    target = tmp_path / "nested" / "v.json"
    atomic_write_json(target, {"a": 1})
    assert json.loads(target.read_text()) == {"a": 1}
    assert not (tmp_path / "nested" / "v.json.tmp").exists()
