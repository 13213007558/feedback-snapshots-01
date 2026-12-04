"""End-to-end verification entry point.

Runs the three acceptance scenarios through the real Flask test client in
both emission orders (public output first, then internal diagnostics, and
the reverse), inspects the actual response bytes and ticket JSONL bytes,
and records reviewable paths/stages.  Writes evidence under
``support_desk_evidence/`` and exits non-zero if any guarantee fails.

Usage:  .venv/bin/python -m support_desk.verify
"""

from __future__ import annotations

import hashlib
import json
import sys
from pathlib import Path
from typing import Any

from support_desk.app import create_app
from support_desk.redaction import public_bytes_are_clean
from support_desk.redaction import validate_public_envelope
from support_desk.sinks import EmissionOrder
from support_desk.scenarios import FAILURE_SCENARIOS
from support_desk.scenarios import LEAKY_TEXT_FRAGMENTS
from support_desk.scenarios import send_valid_form_followup
from support_desk.scenarios import send_valid_json_followup

EVIDENCE_DIR = Path(__file__).resolve().parent.parent / "support_desk_evidence"


def _chain_class_names(errors: list[BaseException]) -> list[str]:
    from support_desk.redaction import iter_exception_chain

    names: list[str] = []
    for error in errors:
        for chain_error in iter_exception_chain(error):
            names.append(type(chain_error).__name__)
    return names


def _finding(envelope: dict[str, Any], **match: str) -> dict[str, Any] | None:
    for finding in envelope["error"]["findings"]:
        if all(finding.get(key) == value for key, value in match.items()):
            return finding
    return None


def run_order(order: EmissionOrder, evidence_dir: Path) -> dict[str, Any]:
    evidence_dir.mkdir(parents=True, exist_ok=True)
    ticket_path = evidence_dir / f"tickets-{order.value}.jsonl"
    diag_path = evidence_dir / f"diagnostics-{order.value}.log"
    ticket_path.unlink(missing_ok=True)
    diag_path.unlink(missing_ok=True)

    app = create_app(ticket_path=ticket_path, emission_order=order)
    pipeline = app.extensions["support_pipeline"]
    client = app.test_client()

    expected_kinds = (
        ["public_ticket", "internal_diagnostic"]
        if order is EmissionOrder.PUBLIC_FIRST
        else ["internal_diagnostic", "public_ticket"]
    )

    scenario_reports: list[dict[str, Any]] = []
    checks: list[tuple[str, bool, str]] = []

    def record_check(name: str, ok: bool, detail: str = "") -> None:
        checks.append((name, bool(ok), detail))

    for index, scenario in enumerate(FAILURE_SCENARIOS):
        response = scenario.send(client)
        incident_id = response.headers.get("X-Support-Incident-Id", "")
        envelope = response.get_json()
        ticket_line = pipeline.tickets.raw_lines[index]
        diagnostic = pipeline.diagnostics.records[index]
        journal_kinds = pipeline.journal.kinds_for_incident(incident_id)

        client_bytes = response.data
        ticket_bytes = ticket_line.rstrip(b"\n")
        whitelist_violations = validate_public_envelope(envelope)
        client_leaks = public_bytes_are_clean(client_bytes, scenario.markers)
        ticket_leaks = public_bytes_are_clean(ticket_bytes, scenario.markers)
        fragment_leaks = [
            fragment
            for fragment in LEAKY_TEXT_FRAGMENTS
            if fragment.encode("utf-8") in client_bytes or fragment.encode("utf-8") in ticket_bytes
        ]
        chain_names = _chain_class_names(diagnostic.errors)
        trace_markers = [
            marker for marker in scenario.markers if marker in diagnostic.traceback_text
        ]

        expected_status = 500 if scenario.key == "response_validation" else 400
        record_check(
            f"{scenario.key}: HTTP {expected_status}",
            response.status_code == expected_status,
            f"got {response.status_code}",
        )
        record_check(
            f"{scenario.key}: stage={scenario.expected_stage}",
            envelope["error"]["stage"] == scenario.expected_stage,
            envelope["error"]["stage"],
        )
        record_check(
            f"{scenario.key}: media_type={scenario.expected_media_type}",
            envelope["error"]["media_type"] == scenario.expected_media_type,
            envelope["error"]["media_type"],
        )
        record_check(
            f"{scenario.key}: whitelist-only keys",
            not whitelist_violations,
            "; ".join(whitelist_violations),
        )
        record_check(
            f"{scenario.key}: no fictional marker in client bytes",
            not client_leaks,
            ",".join(client_leaks),
        )
        record_check(
            f"{scenario.key}: no fictional marker in ticket bytes",
            not ticket_leaks,
            ",".join(ticket_leaks),
        )
        record_check(
            f"{scenario.key}: no exception-text fragment in public bytes",
            not fragment_leaks,
            ",".join(fragment_leaks),
        )
        record_check(
            f"{scenario.key}: client bytes == ticket record bytes",
            client_bytes == ticket_bytes,
            f"client_sha={hashlib.sha256(client_bytes).hexdigest()[:16]} "
            f"ticket_sha={hashlib.sha256(ticket_bytes).hexdigest()[:16]}",
        )
        record_check(
            f"{scenario.key}: emission order {expected_kinds}",
            journal_kinds == expected_kinds,
            str(journal_kinds),
        )
        record_check(
            f"{scenario.key}: internal diagnostic retains raw exception chain",
            bool(chain_names),
            ",".join(chain_names),
        )
        record_check(
            f"{scenario.key}: internal traceback retains fictional values",
            len(trace_markers) >= 1,
            ",".join(trace_markers),
        )

        if scenario.key == "json_deserialization":
            record_check(
                "json: raw MediaTypeDeserializeError in internal chain",
                "MediaTypeDeserializeError" in chain_names,
                ",".join(chain_names),
            )
            finding = _finding(envelope, error_type="MediaTypeDeserializeError")
            record_check(
                "json: root schema pointer to JsonTicketInput",
                finding is not None
                and finding["schema_path"]
                == "/components/schemas/JsonTicketInput",
                finding["schema_path"] if finding else "missing",
            )
        elif scenario.key == "form_oneof_branch":
            pattern_finding = _finding(
                envelope, path="/contact_email", error_type="pattern"
            )
            record_check(
                "form: branch-local pattern finding",
                pattern_finding is not None
                and pattern_finding["branch"] == "oneOf/0"
                and pattern_finding["branch_title"] == "EmailIntake"
                and pattern_finding["schema_path"]
                == "/components/schemas/FormTicketInput/oneOf/0/properties/contact_email/pattern",
                json.dumps(pattern_finding, ensure_ascii=False)
                if pattern_finding
                else "missing",
            )
            oneof_finding = _finding(envelope, error_type="oneOf")
            record_check(
                "form: composition root oneOf finding",
                oneof_finding is not None
                and oneof_finding["schema_path"]
                == "/components/schemas/FormTicketInput/oneOf",
                oneof_finding["schema_path"] if oneof_finding else "missing",
            )
            # The raw nested jsonschema error must still carry the value
            # internally even though the public projection never reads it.
            raw_pattern_seen = False
            for diagnostic_error in diagnostic.errors:
                from support_desk.redaction import collect_jsonschema_errors

                for js_error in collect_jsonschema_errors([diagnostic_error]):
                    if getattr(js_error, "validator", None) == "pattern":
                        if scenario.markers[0] in str(getattr(js_error, "instance", "")):
                            raw_pattern_seen = True
            record_check(
                "form: raw nested pattern error retains input value internally",
                raw_pattern_seen,
                "jsonschema instance attribute",
            )
        elif scenario.key == "response_validation":
            type_finding = _finding(envelope, path="/risk_score", error_type="type")
            required_finding = _finding(
                envelope, path="/headline", error_type="required"
            )
            record_check(
                "response: risk_score type finding",
                type_finding is not None
                and type_finding["schema_path"]
                == "/components/schemas/InternalPreview/properties/risk_score/type",
                json.dumps(type_finding, ensure_ascii=False)
                if type_finding
                else "missing",
            )
            record_check(
                "response: headline required finding",
                required_finding is not None,
                json.dumps(required_finding, ensure_ascii=False)
                if required_finding
                else "missing",
            )
            record_check(
                "response: InvalidData in internal chain",
                "InvalidData" in chain_names,
                ",".join(chain_names),
            )

        scenario_reports.append(
            {
                "key": scenario.key,
                "title": scenario.title,
                "status_code": response.status_code,
                "incident_id": incident_id,
                "client_bytes": client_bytes.decode("utf-8"),
                "client_byte_length": len(client_bytes),
                "ticket_line": ticket_line.decode("utf-8"),
                "ticket_byte_length": len(ticket_line),
                "envelope": envelope,
                "journal_kinds": journal_kinds,
                "internal_chain_types": chain_names,
                "internal_trace_markers": trace_markers,
                "whitelist_violations": whitelist_violations,
                "client_marker_leaks": client_leaks,
                "ticket_marker_leaks": ticket_leaks,
                "fragment_leaks": fragment_leaks,
            }
        )

    # Ordinary follow-up requests must keep working per media type.
    valid_json = send_valid_json_followup(client)
    valid_form = send_valid_form_followup(client)
    record_check(
        "follow-up: valid JSON request handled as application/json",
        valid_json.status_code == 201
        and valid_json.get_json()["media_type"] == "application/json"
        and valid_json.get_json()["received_ref"] == "REF-OK-JSON-2026-01",
        f"{valid_json.status_code} {valid_json.get_json()}",
    )
    record_check(
        "follow-up: valid form request handled as urlencoded oneOf",
        valid_form.status_code == 201
        and valid_form.get_json()["media_type"]
        == "application/x-www-form-urlencoded"
        and valid_form.get_json()["received_ref"] == "REF-OK-FORM-2026-02",
        f"{valid_form.status_code} {valid_form.get_json()}",
    )
    record_check(
        "follow-up: no tickets emitted for successful requests",
        len(pipeline.tickets.records) == len(FAILURE_SCENARIOS),
        f"ticket count={len(pipeline.tickets.records)}",
    )

    # Internal diagnostic log (contains raw exceptions/values; internal only).
    diag_lines: list[str] = []
    for diagnostic in pipeline.diagnostics.records:
        diag_lines.append(
            f"==== {diagnostic.incident_id} stage={diagnostic.stage} "
            f"{diagnostic.method} {diagnostic.path} ===="
        )
        diag_lines.append(diagnostic.traceback_text)
    diag_path.write_text("\n".join(diag_lines), encoding="utf-8")

    passed = sum(1 for _, ok, _ in checks if ok)
    report = {
        "order": order.value,
        "ticket_file": str(ticket_path),
        "diagnostic_log": str(diag_path),
        "passed": passed,
        "failed": len(checks) - passed,
        "checks": [
            {"name": name, "ok": ok, "detail": detail}
            for name, ok, detail in checks
        ],
        "scenarios": scenario_reports,
        "followups": {
            "json_status": valid_json.status_code,
            "json_body": valid_json.get_json(),
            "form_status": valid_form.status_code,
            "form_body": valid_form.get_json(),
        },
    }
    return report


def _print_report(report: dict[str, Any]) -> None:
    print("\n" + "=" * 78)
    print(f"EMISSION ORDER: {report['order']}  "
          f"({report['passed']} checks passed, {report['failed']} failed)")
    print(f"ticket file: {report['ticket_file']}")
    print(f"diagnostic log (internal): {report['diagnostic_log']}")
    print("-" * 78)
    for scenario in report["scenarios"]:
        print(
            f"\n[{scenario['key']}] {scenario['title']} "
            f"-> HTTP {scenario['status_code']} "
            f"({scenario['client_byte_length']} public bytes)"
        )
        print("  client bytes :", scenario["client_bytes"])
        print("  ticket bytes :", scenario["ticket_line"])
        print("  stage/path  :",
              scenario["envelope"]["error"]["stage"],
              "|", scenario["envelope"]["error"]["media_type"],
              "| findings:",
              [(f["path"], f["error_type"], f["branch"])
               for f in scenario["envelope"]["error"]["findings"]])
        print("  order events:", scenario["journal_kinds"])
        print("  internal chain:", " -> ".join(scenario["internal_chain_types"]))
        print("  internal markers visible:", scenario["internal_trace_markers"])
        if scenario["client_marker_leaks"] or scenario["ticket_marker_leaks"]:
            print("  LEAKS:", scenario["client_marker_leaks"],
                  scenario["ticket_marker_leaks"])
    print("\n  follow-ups:", json.dumps(report["followups"], ensure_ascii=False))
    print("-" * 78)
    for check in report["checks"]:
        mark = "PASS" if check["ok"] else "FAIL"
        line = f"  [{mark}] {check['name']}"
        if not check["ok"] and check["detail"]:
            line += f"  -- {check['detail']}"
        print(line)


def main() -> int:
    EVIDENCE_DIR.mkdir(parents=True, exist_ok=True)
    reports = []
    for order in (EmissionOrder.PUBLIC_FIRST, EmissionOrder.DIAGNOSTIC_FIRST):
        report = run_order(order, EVIDENCE_DIR)
        reports.append(report)
        _print_report(report)

    (EVIDENCE_DIR / "verification-report.json").write_text(
        json.dumps(reports, ensure_ascii=False, indent=2), encoding="utf-8"
    )
    total_failed = sum(report["failed"] for report in reports)
    print("\n" + "#" * 78)
    if total_failed == 0:
        print("VERIFICATION OK: both emission orders pass all byte/path/stage checks.")
        print(f"Evidence written to {EVIDENCE_DIR}")
        return 0
    print(f"VERIFICATION FAILED: {total_failed} check(s) failed.")
    return 1


if __name__ == "__main__":
    sys.exit(main())
