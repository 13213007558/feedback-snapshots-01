# Copyright (C) Dnspython Contributors, see LICENSE for text of ISC license

"""Tests for the verified zone-transfer commit receipt layer.

These tests exercise the exact acceptance scenario of the zone mirror:

* a two-segment IXFR (serial 1 -> 2 -> 3) interrupted before the last
  segment must not publish any of the serials it merely saw;
* the next transfer on the same local zone completes normally and commits
  serial 3;
* an IXFR request answered with AXFR-style full data is recorded as a
  full fallback and is never counted as an applied incremental;
* an IXFR that is already at the current serial is a no-op credential;
* every result is evidenced both by the recording transaction double and
  by a fresh re-read of the committed zone.
"""

import json
import subprocess
import sys
from pathlib import Path

import dns.message
import dns.name
import dns.rdatatype
import dns.zone
import dns.xfr
import dns.zonemirror as zm

ORIGIN_TEXT = "example."
ORIGIN = dns.name.from_text(ORIGIN_TEXT)
REPO_ROOT = Path(__file__).resolve().parent.parent
EXAMPLE_SCRIPT = REPO_ROOT / "examples" / "zone_mirror_receipt.py"
EVIDENCE_JSON = REPO_ROOT / "artifacts" / "zone_mirror_receipts.json"


# --- Local zone fixtures -------------------------------------------------

V1_ZONE = """\
@ 3600 IN SOA ns1 hostmaster 1 7200 3600 1209600 300
@ 3600 IN NS ns1
ns1 3600 IN A 10.0.0.1
www 3600 IN A 10.0.0.10
db 3600 IN A 10.0.0.20
"""

V3_ZONE = """\
@ 3600 IN SOA ns1 hostmaster 3 7200 3600 1209600 300
@ 3600 IN NS ns1
ns1 3600 IN A 10.0.0.1
www 3600 IN A 10.0.0.11
api 3600 IN A 10.0.0.30
db 3600 IN A 10.0.0.21
web2 3600 IN A 10.0.0.40
"""

FALLBACK_ZONE = """\
@ 3600 IN SOA ns1 hostmaster 5 7200 3600 1209600 300
@ 3600 IN NS ns1
ns1 3600 IN A 10.0.0.1
www 3600 IN A 10.0.0.11
api 3600 IN A 10.0.0.30
db 3600 IN A 10.0.0.21
web2 3600 IN A 10.0.0.40
"""

# First message of a two-segment IXFR (1 -> 2 fully carried).  The opening
# SOA already announces the final serial 3, but the second segment is not
# in this message.
IXFR_TWO_SEG_PART1 = """\
id 1
opcode QUERY
rcode NOERROR
flags QR AA
;QUESTION
example. IN IXFR
;ANSWER
@ 3600 IN SOA ns1 hostmaster 3 7200 3600 1209600 300
@ 3600 IN SOA ns1 hostmaster 1 7200 3600 1209600 300
www 3600 IN A 10.0.0.10
@ 3600 IN SOA ns1 hostmaster 2 7200 3600 1209600 300
www 3600 IN A 10.0.0.11
api 3600 IN A 10.0.0.30
"""

# Second message carries segment 2 (2 -> 3) plus the closing SOA.
IXFR_TWO_SEG_PART2 = """\
id 2
opcode QUERY
rcode NOERROR
flags QR AA
;ANSWER
@ 3600 IN SOA ns1 hostmaster 2 7200 3600 1209600 300
db 3600 IN A 10.0.0.20
@ 3600 IN SOA ns1 hostmaster 3 7200 3600 1209600 300
db 3600 IN A 10.0.0.21
web2 3600 IN A 10.0.0.40
@ 3600 IN SOA ns1 hostmaster 3 7200 3600 1209600 300
"""

NOOP_IXFR = """\
id 3
opcode QUERY
rcode NOERROR
flags QR AA
;QUESTION
example. IN IXFR
;ANSWER
@ 3600 IN SOA ns1 hostmaster 3 7200 3600 1209600 300
"""

# An IXFR request answered with an AXFR-style full zone (serial 5).
IXFR_ANSWERED_FULL = """\
id 4
opcode QUERY
rcode NOERROR
flags QR AA
;QUESTION
example. IN IXFR
;ANSWER
@ 3600 IN SOA ns1 hostmaster 5 7200 3600 1209600 300
@ 3600 IN NS ns1
ns1 3600 IN A 10.0.0.1
www 3600 IN A 10.0.0.11
api 3600 IN A 10.0.0.30
db 3600 IN A 10.0.0.21
web2 3600 IN A 10.0.0.40
@ 3600 IN SOA ns1 hostmaster 5 7200 3600 1209600 300
"""

AXFR_FULL_V3 = """\
id 5
opcode QUERY
rcode NOERROR
flags QR AA
;QUESTION
example. IN AXFR
;ANSWER
@ 3600 IN SOA ns1 hostmaster 3 7200 3600 1209600 300
@ 3600 IN NS ns1
ns1 3600 IN A 10.0.0.1
www 3600 IN A 10.0.0.11
api 3600 IN A 10.0.0.30
db 3600 IN A 10.0.0.21
web2 3600 IN A 10.0.0.40
@ 3600 IN SOA ns1 hostmaster 3 7200 3600 1209600 300
"""


def make_zone(text: str = V1_ZONE, factory=dns.zone.Zone) -> dns.zone.Zone:
    return dns.zone.from_text(text, ORIGIN_TEXT, zone_factory=factory)


def parse_message(text: str) -> dns.message.Message:
    return dns.message.from_text(text, origin=ORIGIN, one_rr_per_rrset=True)


def interrupted_feed():
    """Yield segment 1, then simulate a drop before segment 2."""
    yield parse_message(IXFR_TWO_SEG_PART1)
    raise zm.TransferInterrupted("simulated TCP reset before the last segment")


def soa_serial_from_reader(zone: dns.zone.Zone) -> int:
    with zone.reader() as txn:
        soa = txn.get(ORIGIN, dns.rdatatype.SOA)
        assert soa is not None
        return soa[0].serial


def a_records(zone: dns.zone.Zone, owner: str) -> list[str]:
    with zone.reader() as txn:
        rdataset = txn.get(dns.name.from_text(owner, ORIGIN), dns.rdatatype.A)
        if rdataset is None:
            return []
        return [rdata.to_text() for rdata in rdataset]


# --- Sequence parsing ----------------------------------------------------


def test_parse_two_segment_ixfr_sequence():
    parsed = zm.parse_ixfr_serial_sequence([3, 1, 2, 2, 3, 3], requested_serial=1)
    assert parsed["structure"] == "ixfr_diff"
    assert parsed["complete"] is True
    assert parsed["newest_serial"] == 3
    assert parsed["segments"] == [
        {"base_serial": 1, "target_serial": 2},
        {"base_serial": 2, "target_serial": 3},
    ]


def test_parse_interrupted_sequence_is_partial_but_keeps_seen_pair():
    parsed = zm.parse_ixfr_serial_sequence([3, 1, 2], requested_serial=1)
    assert parsed["structure"] == "partial"
    assert parsed["complete"] is False
    assert parsed["newest_serial"] == 3
    assert parsed["segments"] == [{"base_serial": 1, "target_serial": 2}]


def test_parse_full_answer_and_up_to_date_and_three_segments():
    fallback = zm.parse_ixfr_serial_sequence([5, 5], requested_serial=1)
    assert fallback["structure"] == "full_answer"
    assert fallback["complete"] is True
    assert fallback["segments"] == []

    noop = zm.parse_ixfr_serial_sequence([3], requested_serial=3)
    assert noop["structure"] == "up_to_date"
    assert noop["complete"] is True

    three = zm.parse_ixfr_serial_sequence([4, 1, 2, 2, 3, 3, 4, 4], requested_serial=1)
    assert three["structure"] == "ixfr_diff"
    assert [s["target_serial"] for s in three["segments"]] == [2, 3, 4]

    assert zm.parse_ixfr_serial_sequence([])["structure"] == "empty"


# --- Scenario 1: interrupted two-segment transfer ------------------------


def test_interrupted_two_segment_transfer_does_not_publish_seen_serial():
    zone = make_zone()
    recorder = zm.RecordingTransactionManager(zone)

    receipt = zm.run_transfer(
        recorder,
        interrupted_feed(),
        rdtype=dns.rdatatype.IXFR,
        serial=1,
        receipt_id="receipt-interrupted",
        issued_at="2026-12-02T00:00:00+00:00",
    )

    # Credential classification.
    assert receipt.receipt_format == zm.RECEIPT_FORMAT
    assert receipt.outcome == zm.OUTCOME_INTERRUPTED
    assert receipt.answer_kind == zm.ANSWER_IXFR
    assert receipt.committed is False
    assert receipt.updated is False
    assert receipt.increment_applied is False
    assert receipt.segments == []
    assert receipt.error is not None
    assert receipt.error["type"] == "TransferInterrupted"

    # The opening SOA announced serial 3 and segment 1 showed serial 2, but
    # neither may be recorded as the published version.
    assert receipt.seen_serials == [3, 1, 2]
    assert 3 in receipt.seen_serials
    assert receipt.published_serial == 1

    # Transaction-double evidence: segment-1 operations were attempted on
    # the pending transaction, but the terminal action is rollback and no
    # commit was ever recorded.
    ops = [action["op"] for action in recorder.log.actions]
    assert ops[0] == "writer_open"
    assert ops[-1] == "rollback"
    assert "commit" not in ops
    assert receipt.transaction_terminal == "rollback"
    assert receipt.change_counts["commits"] == 0
    assert receipt.change_counts["rollbacks"] == 1
    assert any(
        action["op"] == "replace" and action.get("serial") == 2
        for action in recorder.log.actions
    )
    assert any(
        action["op"] == "delete_exact" and action.get("name") == "www.example."
        for action in recorder.log.actions
    )

    # Independent zone re-read evidence: readers still see the v1 zone.
    evidence = zm.zone_evidence(zone)
    assert evidence["serial"] == 1
    assert evidence["fingerprint_sha256"] == receipt.zone_after["fingerprint_sha256"]
    assert soa_serial_from_reader(zone) == 1
    assert a_records(zone, "www.example.") == ["10.0.0.10"]
    assert a_records(zone, "db.example.") == ["10.0.0.20"]
    assert a_records(zone, "api.example.") == []
    assert "api.example." not in receipt.zone_after["records"]
    assert (
        receipt.zone_before["fingerprint_sha256"]
        == (receipt.zone_after["fingerprint_sha256"])
    )

    # The credential is a verifiable, saveable JSON document.
    restored = zm.CommitReceipt.from_dict(json.loads(receipt.to_json()))
    assert restored.verify() is True
    assert restored.receipt_id == "receipt-interrupted"


# --- Scenario 2: the next transfer completes normally -------------------


def test_next_transfer_completes_two_segments_on_same_zone():
    zone = make_zone()

    # First attempt: interrupted before the last segment.
    recorder_a = zm.RecordingTransactionManager(zone)
    receipt_a = zm.run_transfer(
        recorder_a,
        interrupted_feed(),
        rdtype=dns.rdatatype.IXFR,
        serial=1,
    )
    assert receipt_a.outcome == zm.OUTCOME_INTERRUPTED
    assert soa_serial_from_reader(zone) == 1

    # Next attempt on the same local zone, full two-segment stream.
    recorder_b = zm.RecordingTransactionManager(zone)
    receipt_b = zm.run_transfer(
        recorder_b,
        [parse_message(IXFR_TWO_SEG_PART1), parse_message(IXFR_TWO_SEG_PART2)],
        rdtype=dns.rdatatype.IXFR,
        serial=1,
        receipt_id="receipt-completed",
    )

    assert receipt_b.outcome == zm.OUTCOME_COMMITTED
    assert receipt_b.answer_kind == zm.ANSWER_IXFR
    assert receipt_b.committed is True
    assert receipt_b.updated is True
    assert receipt_b.increment_applied is True
    assert receipt_b.seen_serials == [3, 1, 2, 2, 3, 3]
    assert receipt_b.segments == [
        {"base_serial": 1, "target_serial": 2},
        {"base_serial": 2, "target_serial": 3},
    ]
    assert receipt_b.published_serial == 3

    # Transaction evidence for the successful run.
    assert recorder_b.log.has_commit()
    assert receipt_b.transaction_terminal == "commit"
    assert receipt_b.change_counts["commits"] == 1
    assert receipt_b.change_counts["rollbacks"] == 0
    assert receipt_b.change_counts["delete_exact_rdatasets"] == 2
    soa_replace_serials = [
        action.get("serial")
        for action in recorder_b.log.actions
        if action["op"] == "replace" and action.get("rdtype") == "SOA"
    ]
    assert soa_replace_serials == [2, 3, 3]

    # Re-read zone evidence matches the expected v3 zone exactly.
    expected = make_zone(V3_ZONE)
    assert zone == expected
    assert (
        zm.zone_evidence(zone)["fingerprint_sha256"]
        == receipt_b.zone_after["fingerprint_sha256"]
    )
    assert soa_serial_from_reader(zone) == 3
    assert a_records(zone, "www.example.") == ["10.0.0.11"]
    assert a_records(zone, "api.example.") == ["10.0.0.30"]
    assert a_records(zone, "db.example.") == ["10.0.0.21"]
    assert a_records(zone, "web2.example.") == ["10.0.0.40"]
    assert a_records(zone, "ns1.example.") == ["10.0.0.1"]
    assert receipt_b.verify() is True


# --- Scenario 3: nothing to update ---------------------------------------


def test_noop_ixfr_when_zone_already_at_requested_serial():
    zone = make_zone(V3_ZONE)
    recorder = zm.RecordingTransactionManager(zone)

    # The real query helper discovers the current serial via a reader.
    query, serial = dns.xfr.make_query(zone, serial=0)
    assert query.question[0].rdtype == dns.rdatatype.IXFR
    assert serial == 3

    receipt = zm.run_transfer(
        recorder,
        [parse_message(NOOP_IXFR)],
        rdtype=query.question[0].rdtype,
        serial=serial,
    )

    assert receipt.outcome == zm.OUTCOME_NO_CHANGE
    assert receipt.answer_kind == zm.ANSWER_IXFR
    assert receipt.committed is False
    assert receipt.updated is False
    assert receipt.increment_applied is False
    assert receipt.seen_serials == [3]
    assert receipt.published_serial == 3
    assert receipt.transaction_terminal == "rollback"
    assert receipt.change_counts["add_rdatasets"] == 0
    assert receipt.change_counts["replace_rdatasets"] == 0
    assert receipt.change_counts["delete_exact_rdatasets"] == 0
    assert zone == make_zone(V3_ZONE)
    assert receipt.verify() is True


# --- Scenario 4: IXFR request answered with a full AXFR -------------------


def test_ixfr_request_answered_by_full_axfr_is_fallback_not_increment():
    zone = make_zone(V1_ZONE)
    recorder = zm.RecordingTransactionManager(zone)

    receipt = zm.run_transfer(
        recorder,
        [parse_message(IXFR_ANSWERED_FULL)],
        rdtype=dns.rdatatype.IXFR,
        serial=1,
        receipt_id="receipt-fallback",
    )

    assert receipt.outcome == zm.OUTCOME_COMMITTED
    assert receipt.answer_kind == zm.ANSWER_AXFR_FALLBACK
    # The decisive anti-misclaim invariant.
    assert receipt.increment_applied is False
    assert receipt.segments == []
    assert receipt.seen_serials == [5, 5]
    assert receipt.observed_sequence["structure"] == "full_answer"
    assert receipt.published_serial == 5
    assert receipt.committed is True
    assert receipt.updated is True

    # Transaction evidence shows the IXFR writer being rolled back and a
    # fresh replacement (full) transaction committing.  No exact deletes of
    # the original increment ever reached a transaction.
    action_trail = [
        (action["op"], action.get("txn_id"), action.get("replacement"))
        for action in recorder.log.actions
    ]
    assert ("writer_open", 1, False) in action_trail
    assert ("rollback", 1, False) in action_trail
    assert ("writer_open", 2, True) in action_trail
    assert ("commit", 2, True) in action_trail
    rollback_index = next(
        i for i, item in enumerate(action_trail) if item[0] == "rollback"
    )
    replacement_index = next(
        i
        for i, item in enumerate(action_trail)
        if item[0] == "writer_open" and item[2] is True
    )
    assert rollback_index < replacement_index
    assert receipt.change_counts["delete_exact_rdatasets"] == 0
    assert receipt.change_counts["add_rdatasets"] == 6
    assert receipt.change_counts["replace_rdatasets"] == 1
    assert receipt.change_counts["commits"] == 1
    assert receipt.change_counts["rollbacks"] == 1

    # The full answer is what the zone now serves.
    assert zone == make_zone(FALLBACK_ZONE)
    assert soa_serial_from_reader(zone) == 5
    assert a_records(zone, "www.example.") == ["10.0.0.11"]
    assert a_records(zone, "web2.example.") == ["10.0.0.40"]
    assert receipt.verify() is True


# --- Plain AXFR and the original entry point stay usable -----------------


def test_plain_axfr_receipt_and_raw_inbound_remain_usable():
    # One-call convenience entry with a plain AXFR answer into an empty zone.
    zone = dns.zone.Zone(ORIGIN_TEXT)
    receipt = zm.mirror_transfer(
        zone,
        [parse_message(AXFR_FULL_V3)],
        rdtype=dns.rdatatype.AXFR,
    )
    assert receipt.outcome == zm.OUTCOME_COMMITTED
    assert receipt.answer_kind == zm.ANSWER_AXFR
    assert receipt.requested_rdtype == "AXFR"
    assert receipt.published_serial == 3
    assert zone == make_zone(V3_ZONE)
    assert receipt.verify() is True

    # The original dns.xfr.Inbound entry point works unchanged with the same
    # two-segment IXFR messages.
    raw_zone = make_zone(V1_ZONE)
    message_part1 = parse_message(IXFR_TWO_SEG_PART1)
    message_part2 = parse_message(IXFR_TWO_SEG_PART2)
    with dns.xfr.Inbound(raw_zone, dns.rdatatype.IXFR, serial=1) as inbound:
        assert inbound.process_message(message_part1) is False
        assert inbound.process_message(message_part2) is True
    assert raw_zone == make_zone(V3_ZONE)


# --- Reader visibility boundary ------------------------------------------


def test_uncommitted_transaction_changes_are_invisible_to_readers():
    zone = make_zone(V1_ZONE)
    recorder = zm.RecordingTransactionManager(zone)
    transaction = recorder.writer(False)

    part1 = parse_message(IXFR_TWO_SEG_PART1)
    answers = list(part1.answer)
    # answers: [SOA 3 (opening), SOA 1, www-old A, SOA 2, www-new A, api A]
    transaction.delete_exact(answers[2].name, answers[2])
    transaction.replace(answers[3].name, answers[3])
    transaction.add(answers[4].name, answers[4])
    transaction.add(answers[5].name, answers[5])

    # A fresh reader over the committed zone still sees serial 1 and no api.
    evidence = zm.zone_evidence(zone)
    assert evidence["serial"] == 1
    assert "api.example." not in evidence["records"]
    assert a_records(zone, "www.example.") == ["10.0.0.10"]

    transaction.rollback()
    assert zm.zone_evidence(zone)["serial"] == 1
    assert a_records(zone, "api.example.") == []
    assert [action["op"] for action in recorder.log.actions][-1] == "rollback"


# --- The same guarantees hold for the versioned zone implementation ------


def test_interrupt_and_retry_work_with_versioned_zone():
    import dns.versioned

    zone = make_zone(V1_ZONE, factory=dns.versioned.Zone)

    recorder_a = zm.RecordingTransactionManager(zone)
    receipt_a = zm.run_transfer(
        recorder_a,
        interrupted_feed(),
        rdtype=dns.rdatatype.IXFR,
        serial=1,
    )
    assert receipt_a.outcome == zm.OUTCOME_INTERRUPTED
    assert receipt_a.published_serial == 1

    recorder_b = zm.RecordingTransactionManager(zone)
    receipt_b = zm.run_transfer(
        recorder_b,
        [parse_message(IXFR_TWO_SEG_PART1), parse_message(IXFR_TWO_SEG_PART2)],
        rdtype=dns.rdatatype.IXFR,
        serial=1,
    )
    assert receipt_b.outcome == zm.OUTCOME_COMMITTED
    assert receipt_b.published_serial == 3
    assert receipt_b.increment_applied is True
    assert zone == make_zone(V3_ZONE, factory=dns.versioned.Zone)
    assert a_records(zone, "api.example.") == ["10.0.0.30"]


# --- Saved credential artifact produced by the runnable sample -----------


def test_example_demo_script_runs_and_writes_reviewable_evidence(tmp_path):
    result = subprocess.run(
        [sys.executable, str(EXAMPLE_SCRIPT), str(tmp_path)],
        cwd=str(REPO_ROOT),
        capture_output=True,
        text=True,
        timeout=120,
    )
    assert result.returncode == 0, result.stderr + result.stdout
    assert "ALL_SCENARIO_CHECKS_PASSED" in result.stdout

    artifact = tmp_path / "zone_mirror_receipts.json"
    assert artifact.is_file()
    bundle = json.loads(artifact.read_text(encoding="utf-8"))
    receipts = bundle["receipts"]
    assert set(receipts) == {
        "A_interrupted_two_segment_ixfr",
        "B_retry_completes_two_segment_ixfr",
        "C_noop_ixfr_current",
        "D_ixfr_request_answered_with_full_axfr",
    }
    for name, data in receipts.items():
        receipt = zm.CommitReceipt.from_dict(data)
        assert receipt.verify() is True, name

    interrupted = zm.CommitReceipt.from_dict(receipts["A_interrupted_two_segment_ixfr"])
    assert interrupted.outcome == "interrupted"
    assert interrupted.published_serial == 1
    assert interrupted.seen_serials == [3, 1, 2]

    completed = zm.CommitReceipt.from_dict(
        receipts["B_retry_completes_two_segment_ixfr"]
    )
    assert completed.outcome == "committed"
    assert completed.published_serial == 3
    assert completed.increment_applied is True

    fallback = zm.CommitReceipt.from_dict(
        receipts["D_ixfr_request_answered_with_full_axfr"]
    )
    assert fallback.answer_kind == "axfr_fallback"
    assert fallback.increment_applied is False
