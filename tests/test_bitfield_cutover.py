"""Tests for the FB-20261209-SS-T03 BITFIELD cutover package.

The semantic oracle and protocol/token logic are pure and run without Redis.
The integration tests exercise the atomic Lua applier and the boundary matrix
against the laboratory endpoints when ``LAB_OLD_HOST`` (or
``BITFIELD_CUTOVER_OLD_URL``) is present; otherwise they skip.
"""

from __future__ import annotations

import os
import sys
import threading
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from bitfield_cutover.boundary import build_cases, run_boundary_suite  # noqa: E402
from bitfield_cutover.protocol import BatchRequest, Op  # noqa: E402
from bitfield_cutover.schema import (  # noqa: E402
    BitPacker,
    evaluate_ops,
    parse_fmt,
    resolve_overflow,
    replay_device_sequence,
)
from bitfield_cutover.workload import STORM_IDS, make_load_envelope  # noqa: E402


# ---------------------------------------------------------------------------
# Pure BITFIELD semantics
# ---------------------------------------------------------------------------


def test_parse_fmt_ranges():
    assert parse_fmt("u8") == (False, 8)
    assert parse_fmt("i16") == (True, 16)
    assert parse_fmt("u9") == (False, 9)
    with pytest.raises(ValueError):
        parse_fmt("x8")
    with pytest.raises(ValueError):
        parse_fmt("u65")


@pytest.mark.parametrize(
    "current,argument,kind,fmt,policy,expected_reply,expected_stored",
    [
        (250, 10, "INCRBY", "u8", "WRAP", 4, 260),
        (250, 10, "INCRBY", "u8", "SAT", 255, 255),
        (250, 10, "INCRBY", "u8", "FAIL", None, 250),
        (127, 1, "INCRBY", "i8", "WRAP", -128, 128),
        (-120, -20, "INCRBY", "i8", "SAT", -128, -128),
        (-120, -20, "INCRBY", "i8", "FAIL", None, -120),
        (65530, 10, "INCRBY", "u16", "WRAP", 4, 65540),
        (0, -1, "INCRBY", "u8", "WRAP", 255, -1),
        (200, 300, "SET", "u8", "WRAP", 200, 300),
        (200, 300, "SET", "u8", "SAT", 200, 255),
        (200, 300, "SET", "u8", "FAIL", None, 200),
    ],
)
def test_overflow_resolution(
    current, argument, kind, fmt, policy, expected_reply, expected_stored
):
    outcome, reply, new_value = resolve_overflow(current, argument, kind, fmt, policy)
    assert reply == expected_reply
    assert new_value == expected_stored
    if policy == "FAIL" and (reply is None):
        assert outcome == "failed"


def test_boundary_matrix_oracle_matches_declared_replies():
    for case in build_cases():
        replies, raw = evaluate_ops(case.ops, b"")
        assert list(replies) == list(case.expected_reply), case.case_id
        packer = BitPacker(raw)
        for field, expected in case.expected_fields.items():
            fmt, offset = field.split("@")
            assert packer.read_field(fmt, int(offset)) == expected, case.case_id


def test_multi_op_batch_is_sequential_and_shared():
    envelope = BatchRequest(
        req_id="t-seq",
        device="d1",
        ops=(Op("INCRBY", "u8", 0, 250), Op("INCRBY", "u8", 0, 10)),
    )
    tokens = envelope.tokens()
    assert tokens[:4] == ["OVERFLOW", "WRAP", "INCRBY", "u8"]
    replies, raw = evaluate_ops(envelope.ops, b"")
    assert replies == [250, 4]
    assert raw == b"\x04"


def test_tokens_emit_overflow_only_on_policy_change():
    envelope = BatchRequest(
        req_id="t-tok",
        device="d1",
        overflow="WRAP",
        ops=(
            Op("INCRBY", "u8", 0, 1),
            Op("INCRBY", "u8", 0, 1, overflow="SAT"),
            Op("INCRBY", "u8", 0, 1, overflow="SAT"),
            Op("INCRBY", "i8", 8, -1, overflow="FAIL"),
        ),
    )
    tokens = envelope.tokens()
    assert tokens.count("OVERFLOW") == 3  # initial WRAP, SAT change, FAIL change
    assert tokens.index("SAT") < tokens.index("FAIL")


def test_replay_sequence_predicts_per_request_receipts():
    envelopes = [
        BatchRequest("r1", "d", (Op("INCRBY", "u8", 0, 250),)),
        BatchRequest("r2", "d", (Op("INCRBY", "u8", 0, 10),)),
    ]
    final_bytes, predicted = replay_device_sequence(envelopes)
    assert final_bytes == b"\x04"
    assert predicted == [[250], [4]]


def test_load_envelope_ids_unique_across_peer_threads():
    import random

    seen = set()
    for peer in range(3):
        for thread in range(8):
            rng = random.Random(peer * 1000 + thread)
            for seq in range(200):
                env = make_load_envelope(
                    "fstestexp", peer, thread, seq, "baseline", 0, rng
                )
                assert env.req_id not in seen
                seen.add(env.req_id)
                assert env.ops
                assert env.tokens()
    assert len(seen) == 4800
    assert len(STORM_IDS) == 12 and len(set(STORM_IDS)) == 12


def test_envelope_json_roundtrip():
    env = BatchRequest(
        "r-x", "dev-0001", (Op("SET", "i8", 32, -5, "SAT"),), phase="cutover_1"
    )
    restored = BatchRequest.from_json(env.to_json())
    assert restored == env


# ---------------------------------------------------------------------------
# Live Redis integration (laboratory fixtures)
# ---------------------------------------------------------------------------

LIVE_REDIS = bool(
    os.environ.get("LAB_OLD_HOST") or os.environ.get("BITFIELD_CUTOVER_OLD_URL")
)
live_only = pytest.mark.skipif(not LIVE_REDIS, reason="no Redis endpoint environment")


def _endpoint(side: str):
    from bitfield_cutover.store import Endpoint

    exp = f"pytest-{os.getpid()}-{threading.get_ident()}"
    url = os.environ.get(f"BITFIELD_CUTOVER_{side.upper()}_URL")
    return Endpoint(side, exp, url=url)


@live_only
def test_live_boundary_suite_passes_on_old():
    old = _endpoint("old")
    assert old.ping()
    result = run_boundary_suite(old, f"pt{os.getpid()}", "pytest", "bnd")
    assert result["all_pass"], [r for r in result["rows"] if not r["pass"]]


@live_only
def test_live_concurrent_same_req_applies_once():
    old = _endpoint("old")
    env = BatchRequest(
        req_id=f"conc-{os.getpid()}",
        device="pytest-conc",
        ops=(Op("INCRBY", "u16", 0, 7), Op("INCRBY", "u8", 16, 3)),
    )
    statuses: dict[str, int] = {}
    lock = threading.Lock()

    def call():
        outcome = old.apply_envelope(env)
        with lock:
            statuses[outcome["status"]] = statuses.get(outcome["status"], 0) + 1

    with ThreadPoolExecutor(max_workers=16) as pool:
        list(pool.map(lambda _: call(), range(64)))
    assert statuses.get("applied") == 1
    assert statuses.get("duplicate") == 63
    fields = old.bitfield_read(
        env.device_key("bfc", old.experiment), [("u16", 0), ("u8", 16)]
    )
    assert fields == [7, 3]
    receipt = old.stored_receipt(env.req_id)
    assert receipt["reply"] == [7, 3]


@live_only
def test_live_fence_rejects_then_gate_allows_other_end():
    old = _endpoint("old")
    env = BatchRequest(
        req_id=f"fence-{os.getpid()}",
        device="pytest-fence",
        ops=(Op("INCRBY", "u8", 0, 11),),
    )
    old.set_fence("test-gen")
    blocked = old.apply_envelope(env)
    assert blocked["status"] == "fenced"
    assert old.stored_receipt(env.req_id) is None
    old.client.delete(old.k("fence", "old"))
    applied = old.apply_envelope(env)
    assert applied["status"] == "applied"
    assert applied["receipt"]["reply"] == [11]
