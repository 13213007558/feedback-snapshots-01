"""Canonical W15 drill scenario: keys, business confirmations and tokens.

The environment shipped only the upstream Plyvel source tree, so the fault
scene described in SS-261208-W15 is materialised as a deterministic drill
case by ``build_case.py``.  The constants here are the single source of truth
shared by the builder, the independent scanner and the reconciler.

Business confirmation numbers (the writer-side ack ledger) are embedded in
the payloads as ``ack<N>`` so the three evidence channels can be joined
without trusting LevelDB internal sequence numbers or repair's salvage order.
"""

from __future__ import annotations

from pathlib import Path

PACKAGE_DIR = Path(__file__).resolve().parent
KIT_DIR = PACKAGE_DIR
RECOVERY_DIR = KIT_DIR.parent
CASE_DIR = RECOVERY_DIR / "case"

ORIGINAL_DIR = CASE_DIR / "original"
PRE_COPY_DIR = CASE_DIR / "copies" / "pre_compaction"
POST_COPY_DIR = CASE_DIR / "copies" / "post_compaction"
BUILD_DIR = CASE_DIR / "_build"
SEAL_DIR = CASE_DIR / "seals"
OUT_DIR = CASE_DIR / "out"
WORK_DIR = CASE_DIR / "work"
CONFIRMATIONS_PATH = CASE_DIR / "confirmations.jsonl"
RECIPE_PATH = CASE_DIR / "BUILD_RECIPE.json"

KEY_PRIMARY = b"biz:primary"          # contested same-name key (two txns)
KEY_DELETED = b"tmp:session:7"        # another key deleted by T1
KEY_HEALTHY = b"cfg:route"            # untouched healthy complete record

# Business confirmation ledger.  ``confirm_no`` is the writer-side monotonic
# acknowledgement sequence; physical commit order matches this interleaving:
#   T1: ack201 K update            T2: ack202 K update (latest)
#   T1: ack203 D delete            T2: ack204 H update
BASELINE_ACKS = [
    {"confirm_no": 100, "txn_id": "TX-BASE", "key": KEY_PRIMARY.decode(),
     "op": "put", "value": "PRIMARY-OLD-ack100", "phase": "old_generation"},
    {"confirm_no": 101, "txn_id": "TX-BASE", "key": KEY_DELETED.decode(),
     "op": "put", "value": "TEMP-LIVE-ack101", "phase": "old_generation"},
    {"confirm_no": 102, "txn_id": "TX-BASE", "key": KEY_HEALTHY.decode(),
     "op": "put", "value": "ROUTE-OLD-ack102", "phase": "old_generation"},
]

INCIDENT_ACKS = [
    {"confirm_no": 201, "txn_id": "TX-A", "txn_op": 1,
     "key": KEY_PRIMARY.decode(), "op": "put",
     "value": "PRIMARY-T1-ack201", "phase": "interleaved"},
    {"confirm_no": 202, "txn_id": "TX-B", "txn_op": 1,
     "key": KEY_PRIMARY.decode(), "op": "put",
     "value": "PRIMARY-T2-FINAL-ack202", "phase": "interleaved",
     "latest_for_key": True},
    {"confirm_no": 203, "txn_id": "TX-A", "txn_op": 2,
     "key": KEY_DELETED.decode(), "op": "delete",
     "value": None, "phase": "interleaved", "latest_for_key": True},
    {"confirm_no": 204, "txn_id": "TX-B", "txn_op": 2,
     "key": KEY_HEALTHY.decode(), "op": "put",
     "value": "ROUTE-NEW-ack204", "phase": "interleaved", "latest_for_key": True},
]

ALL_ACKS = BASELINE_ACKS + INCIDENT_ACKS

# Expected diagnostic verdicts (used by selftest and the report).
EXPECTED = {
    "post_repair_visible": {
        KEY_PRIMARY.decode(): "PRIMARY-OLD-ack100",   # old-generation trap
        KEY_DELETED.decode(): "TEMP-LIVE-ack101",      # deleted key resurrected
        KEY_HEALTHY.decode(): "ROUTE-NEW-ack204",      # complete record
    },
    "pre_reopen_visible": {
        KEY_PRIMARY.decode(): "PRIMARY-T2-FINAL-ack202",
        KEY_HEALTHY.decode(): "ROUTE-NEW-ack204",
    },
    "pre_repair_visible": {
        KEY_PRIMARY.decode(): "PRIMARY-T2-FINAL-ack202",
        KEY_HEALTHY.decode(): "ROUTE-NEW-ack204",
    },
    "business_truth": {
        KEY_PRIMARY.decode(): {"confirm_no": 202, "op": "put",
                               "value": "PRIMARY-T2-FINAL-ack202"},
        KEY_DELETED.decode(): {"confirm_no": 203, "op": "delete", "value": None},
        KEY_HEALTHY.decode(): {"confirm_no": 204, "op": "put",
                               "value": "ROUTE-NEW-ack204"},
    },
}

# Resource budget stated in the task: the independent checker must stream and
# stay well inside a 12 MiB working-memory ceiling (16 MiB envelope).
MEM_BUDGET_MIB = 12
MEM_ENVELOPE_MIB = 16


def value_bytes(ack: dict) -> bytes | None:
    return None if ack["value"] is None else ack["value"].encode("utf-8")
