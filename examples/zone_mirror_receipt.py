#!/usr/bin/env python3
"""Offline demonstration of reviewable commit receipts for a DNS mirror.

This sample drives the real ``dns.xfr.Inbound`` transfer state machine
through ``dns.zonemirror`` using a small local zone and a recording
transaction double (``RecordingTransactionManager``).  It exercises the
acceptance scenario from the task:

A. A two-segment IXFR (serial 1 -> 2 -> 3) is interrupted before the last
   segment.  The serials seen in the opening SOAs are recorded, but the
   transaction is rolled back; the re-read zone stays at serial 1.
B. The next transfer on the same local zone delivers both segments in full
   and commits serial 3.
C. A further IXFR against serial 3 is a no-op credential.
D. An IXFR request is answered with AXFR-style full data; the receipt
   records an ``axfr_fallback`` and never claims the original increment
   was applied.

For every result the script prints transaction-double evidence (the
recorded commit/rollback action log) and independent zone evidence (a
fresh reader snapshot with serial, records and fingerprint).  The four
credentials are written as JSON to the output directory (default
``artifacts/`` next to the repository root) and their digests are
verified before the script exits successfully.

Usage::

    .venv/bin/python examples/zone_mirror_receipt.py [output_dir]

No network access or listening socket is required.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

_REPO_ROOT = Path(__file__).resolve().parent.parent
if str(_REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(_REPO_ROOT))

import dns.message  # noqa: E402
import dns.rdatatype  # noqa: E402
import dns.zone  # noqa: E402
import dns.xfr  # noqa: E402
import dns.zonemirror as zm  # noqa: E402

ORIGIN = "example."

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


def zone_from_text(text: str) -> dns.zone.Zone:
    return dns.zone.from_text(text, ORIGIN)


def message_from_text(text: str) -> dns.message.Message:
    return dns.message.from_text(
        text, origin=dns.name.from_text(ORIGIN), one_rr_per_rrset=True
    )


def interrupted_feed():
    """Yield the first segment, then fail before the last segment."""
    yield message_from_text(IXFR_TWO_SEG_PART1)
    raise zm.TransferInterrupted(
        "simulated connection reset before the second incremental segment"
    )


def run_scenarios() -> dict[str, zm.CommitReceipt]:
    # The shared mirror zone lives at serial 1 and carries scenarios A-C in
    # sequence, mirroring a real mirror's retry after a broken transfer.
    mirror_zone = zone_from_text(V1_ZONE)

    recorder_a = zm.RecordingTransactionManager(mirror_zone)
    receipt_a = zm.run_transfer(
        recorder_a,
        interrupted_feed(),
        rdtype=dns.rdatatype.IXFR,
        serial=1,
        receipt_id="demo-A-interrupted-two-segment-ixfr",
    )

    recorder_b = zm.RecordingTransactionManager(mirror_zone)
    receipt_b = zm.run_transfer(
        recorder_b,
        [
            message_from_text(IXFR_TWO_SEG_PART1),
            message_from_text(IXFR_TWO_SEG_PART2),
        ],
        rdtype=dns.rdatatype.IXFR,
        serial=1,
        receipt_id="demo-B-retry-completes-two-segment-ixfr",
    )

    query_c, serial_c = dns.xfr.make_query(mirror_zone, serial=0)
    recorder_c = zm.RecordingTransactionManager(mirror_zone)
    receipt_c = zm.run_transfer(
        recorder_c,
        [message_from_text(NOOP_IXFR)],
        rdtype=query_c.question[0].rdtype,
        serial=serial_c,
        receipt_id="demo-C-noop-ixfr-current-serial",
    )

    # Scenario D is an isolated sample: an IXFR request answered by a full
    # AXFR-style zone on a fresh local zone.
    fallback_zone = zone_from_text(V1_ZONE)
    query_d, serial_d = dns.xfr.make_query(fallback_zone, serial=0)
    recorder_d = zm.RecordingTransactionManager(fallback_zone)
    receipt_d = zm.run_transfer(
        recorder_d,
        [message_from_text(IXFR_ANSWERED_FULL)],
        rdtype=query_d.question[0].rdtype,
        serial=serial_d,
        receipt_id="demo-D-ixfr-request-answered-with-axfr",
    )

    return {
        "A_interrupted_two_segment_ixfr": receipt_a,
        "B_retry_completes_two_segment_ixfr": receipt_b,
        "C_noop_ixfr_current": receipt_c,
        "D_ixfr_request_answered_with_full_axfr": receipt_d,
    }


def check_acceptance_invariants(receipts: dict[str, zm.CommitReceipt]) -> None:
    """Assert the task's hard guarantees on every credential."""
    interrupted = receipts["A_interrupted_two_segment_ixfr"]
    completed = receipts["B_retry_completes_two_segment_ixfr"]
    noop = receipts["C_noop_ixfr_current"]
    fallback = receipts["D_ixfr_request_answered_with_full_axfr"]

    for receipt in receipts.values():
        if not receipt.verify():
            raise AssertionError(
                f"receipt digest verification failed: {receipt.receipt_id}"
            )

    # Interruption: seen serials (incl. the announced final 3) are not the
    # published version; nothing committed and readers still see serial 1.
    assert interrupted.outcome == zm.OUTCOME_INTERRUPTED
    assert interrupted.seen_serials == [3, 1, 2]
    assert interrupted.published_serial == 1
    assert interrupted.committed is False
    assert interrupted.updated is False
    assert interrupted.increment_applied is False
    assert interrupted.transaction_terminal == "rollback"
    assert interrupted.change_counts["commits"] == 0
    assert interrupted.zone_after["serial"] == 1
    assert "api.example." not in interrupted.zone_after["records"]

    # Normal retry: both segments applied and serial 3 published.
    assert completed.outcome == zm.OUTCOME_COMMITTED
    assert completed.answer_kind == zm.ANSWER_IXFR
    assert completed.increment_applied is True
    assert completed.seen_serials == [3, 1, 2, 2, 3, 3]
    assert completed.segments == [
        {"base_serial": 1, "target_serial": 2},
        {"base_serial": 2, "target_serial": 3},
    ]
    assert completed.published_serial == 3
    assert completed.transaction_terminal == "commit"
    assert completed.zone_after["records"]["www.example."]["A"] == ["10.0.0.11"]
    assert completed.zone_after["records"]["api.example."]["A"] == ["10.0.0.30"]

    # No-op: already at the current serial, zero mutations.
    assert noop.outcome == zm.OUTCOME_NO_CHANGE
    assert noop.published_serial == 3
    assert noop.updated is False
    assert noop.increment_applied is False
    assert noop.seen_serials == [3]
    assert noop.change_counts["add_rdatasets"] == 0
    assert noop.change_counts["delete_exact_rdatasets"] == 0

    # Full fallback: committed as a full replacement, never as the IXFR diff.
    assert fallback.outcome == zm.OUTCOME_COMMITTED
    assert fallback.answer_kind == zm.ANSWER_AXFR_FALLBACK
    assert fallback.increment_applied is False
    assert fallback.segments == []
    assert fallback.seen_serials == [5, 5]
    assert fallback.published_serial == 5
    assert fallback.change_counts["delete_exact_rdatasets"] == 0
    ops = [
        (a["op"], a.get("txn_id"), a.get("replacement"))
        for a in fallback.transaction_actions
    ]
    assert ("rollback", 1, False) in ops
    assert ("writer_open", 2, True) in ops
    assert ("commit", 2, True) in ops
    assert fallback.zone_after["records"]["web2.example."]["A"] == ["10.0.0.40"]


def main(argv: list[str] | None = None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    output_dir = Path(argv[0]) if argv else _REPO_ROOT / "artifacts"
    output_dir.mkdir(parents=True, exist_ok=True)

    receipts = run_scenarios()
    check_acceptance_invariants(receipts)

    titles = {
        "A_interrupted_two_segment_ixfr": (
            "Scenario A — two-segment IXFR interrupted before the last segment"
        ),
        "B_retry_completes_two_segment_ixfr": (
            "Scenario B — next transfer completes both segments on the same zone"
        ),
        "C_noop_ixfr_current": (
            "Scenario C — IXFR already at the current serial (nothing updated)"
        ),
        "D_ixfr_request_answered_with_full_axfr": (
            "Scenario D — IXFR request answered with a full AXFR-style zone"
        ),
    }
    reports = [
        zm.render_receipt_report(receipts[name], title=titles[name]) for name in titles
    ]
    report_text = "\n\n".join(reports)
    print(report_text)

    bundle = {
        "manifest": {
            "format": zm.RECEIPT_FORMAT,
            "generated_at": zm.utc_now_iso(),
            "dnspython_version": __import__("dns").__version__,
            "origin": ORIGIN,
            "scenarios": list(titles),
            "note": (
                "Each receipt's evidence_digest covers all receipt fields; "
                "verify with CommitReceipt.verify() or dns.zonemirror."
            ),
        },
        "receipts": {name: receipts[name].to_dict() for name in titles},
    }
    json_path = output_dir / "zone_mirror_receipts.json"
    report_path = output_dir / "zone_mirror_report.txt"
    json_path.write_text(
        json.dumps(bundle, ensure_ascii=False, indent=2) + "\n", encoding="utf-8"
    )
    report_path.write_text(report_text + "\n", encoding="utf-8")

    print(f"\nSaved credential bundle: {json_path}")
    print(f"Saved evidence report:  {report_path}")
    print("ALL_SCENARIO_CHECKS_PASSED")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
