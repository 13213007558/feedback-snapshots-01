# Copyright (c) The pyOpenSSL developers
# See LICENSE for details.
"""Demonstrate certificate/key rotation without touching the network.

Run with the repository virtualenv::

    .venv/bin/python examples/cert_rotation_demo.py

The script writes an audit JSON document containing material versions,
rotation decisions and the public certificates/fingerprints actually used.
Private keys are generated in memory and are never serialised.
"""

from __future__ import annotations

import argparse
import json
import os
import pathlib

from cert_rotation.scenarios import (
    report_fingerprint_map,
    run_rotation_scenario,
)


def _print_heading(text: str) -> None:
    print()
    print(f"=== {text} ===")


def main() -> pathlib.Path:
    parser = argparse.ArgumentParser()
    parser.add_argument(
        "--audit-path",
        default=None,
        help="Where to write the public audit JSON "
        "(defaults to $TMPDIR/cert_rotation_audit.json).",
    )
    args = parser.parse_args()

    report = run_rotation_scenario()
    fingerprints = report_fingerprint_map(report)

    _print_heading("Material versions (public data only)")
    for record in report.audit_versions:
        print(
            f"{record['common_name']}: serial={record['serial_number']} "
            f"sha256={record['sha256_fingerprint']}"
        )

    _print_heading("Rotation decisions")
    for decision in (report.rejected_rotation, report.accepted_rotation):
        event = decision.event
        status = "ACCEPTED" if event.accepted else "REJECTED"
        extra = (
            ""
            if event.accepted
            else f" stage={event.failure_stage} reason={event.reason}"
        )
        print(
            f"#{event.sequence} {status} cn={event.candidate_common_name} "
            f"approved_version_after={event.approved_version_after}{extra}"
        )

    _print_heading("Handshakes (what the client actually saw)")
    handshakes = (
        report.rejected_window_handshake,
        report.old_connection_handshake,
        report.new_connection_handshake,
        report.verify_failure_handshake,
        report.post_shutdown_handshake,
    )
    for handshake in handshakes:
        if handshake.succeeded:
            print(
                f"{handshake.label}: OK "
                f"protocol={handshake.negotiated_protocol} "
                f"client_saw={handshake.client_seen_sha256_fingerprint}"
            )
        else:
            print(
                f"{handshake.label}: FAILED "
                f"role={handshake.failure_role} "
                f"stage={handshake.failure_stage} "
                f"reason={handshake.failure_reason}"
            )

    _print_heading("Fingerprint cross check")
    for name, fingerprint in fingerprints.items():
        print(f"{name}: {fingerprint}")

    _print_heading("Old connection teardown")
    shutdown = report.old_connection_shutdown
    print(
        f"{shutdown.label}: completed={shutdown.completed} "
        f"steps={shutdown.steps}"
    )
    for entry in shutdown.log:
        print(f"  {entry}")

    audit = {
        "audit_versions": report.audit_versions,
        "rotation_ledger": report.ledger,
        "fingerprint_map": fingerprints,
        "handshakes": [handshake.as_dict() for handshake in handshakes],
        "old_connection_shutdown": report.old_connection_shutdown.as_dict(),
    }

    default_path = pathlib.Path(
        os.environ.get("TMPDIR", "/tmp")
    ) / "cert_rotation_audit.json"
    audit_path = (
        pathlib.Path(args.audit_path) if args.audit_path else default_path
    )
    audit_path.write_text(json.dumps(audit, indent=2, sort_keys=True))
    print()
    print(f"Audit document (public data only) written to {audit_path}")
    return audit_path


if __name__ == "__main__":
    main()
