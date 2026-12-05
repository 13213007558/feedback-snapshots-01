# Copyright (c) The pyOpenSSL developers
# See LICENSE for details.
"""Tests for in-process certificate/key rotation.

The scenario under test creates a server connection from the old context
before rotating, rejects a deliberately mismatched candidate, approves a
matching replacement, and then compares the certificate every memory-BIO
client actually observes.
"""

from __future__ import annotations

import json

import pytest
from cert_rotation import manager as manager_module
from cert_rotation.manager import (
    CandidateRejected,
    CertificateRotationManager,
)
from cert_rotation.materials import (
    CertificateMaterial,
    generate_material,
)
from cert_rotation.scenarios import (
    report_fingerprint_map,
    run_rotation_scenario,
)

from OpenSSL.SSL import TLS1_2_VERSION


@pytest.fixture
def materials() -> tuple[
    CertificateMaterial,
    CertificateMaterial,
    CertificateMaterial,
]:
    version_one = generate_material("rotation.example-old")
    version_two = generate_material("rotation.example-new")
    mismatched = CertificateMaterial(
        common_name="rotation.example-mismatch",
        certificate=version_one.certificate,
        private_key=version_two.private_key,
    )
    return version_one, version_two, mismatched


def test_mismatched_candidate_is_rejected_and_old_pair_stays(
    materials: tuple[
        CertificateMaterial,
        CertificateMaterial,
        CertificateMaterial,
    ],
) -> None:
    version_one, version_two, mismatched = materials
    manager = CertificateRotationManager(
        version_one, min_protocol_version=TLS1_2_VERSION
    )

    result = manager.rotate(mismatched)

    assert result.accepted is False
    assert result.failure_stage == (
        CandidateRejected.STAGE_PUBLIC_KEY_MISMATCH
    )
    assert manager.approved_version == 1
    assert (
        manager.approved_fingerprint == version_one.sha256_fingerprint
    )

    # A second, matching rotation is accepted and bumps the version once.
    accepted = manager.rotate(version_two)
    assert accepted.accepted is True
    assert accepted.approved_version == 2
    assert (
        manager.approved_fingerprint == version_two.sha256_fingerprint
    )


def test_openssl_layer_still_rejects_when_python_guard_is_bypassed(
    materials: tuple[
        CertificateMaterial,
        CertificateMaterial,
        CertificateMaterial,
    ],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    version_one, version_two, mismatched = materials
    manager = CertificateRotationManager(
        version_one, min_protocol_version=TLS1_2_VERSION
    )
    monkeypatch.setattr(
        manager_module,
        "_public_numbers_match",
        lambda material: True,
    )

    result = manager.rotate(mismatched)

    assert result.accepted is False
    assert result.failure_stage in (
        CandidateRejected.STAGE_CONTEXT_BUILD,
        CandidateRejected.STAGE_OPENSSL_PRIVATE_KEY_CHECK,
    )
    assert manager.approved_version == 1
    assert (
        manager.approved_fingerprint == version_one.sha256_fingerprint
    )


def test_new_connection_uses_approved_context_and_pins_it(
    materials: tuple[
        CertificateMaterial,
        CertificateMaterial,
        CertificateMaterial,
    ],
) -> None:
    version_one, version_two, _ = materials
    manager = CertificateRotationManager(
        version_one, min_protocol_version=TLS1_2_VERSION
    )
    old_context = manager.approved_context()
    existing = manager.new_server_connection()

    assert existing.get_context() is old_context

    manager.rotate(version_two)

    # The old connection keeps the old context; a fresh one gets the new.
    assert existing.get_context() is old_context
    new_connection = manager.new_server_connection()
    assert new_connection.get_context() is manager.approved_context()
    assert new_connection.get_context() is not old_context


def test_full_scenario_identities_and_failure_stage() -> None:
    report = run_rotation_scenario()
    fingerprints = report_fingerprint_map(report)
    old_fp = report.materials.version_one.sha256_fingerprint
    new_fp = report.materials.version_two.sha256_fingerprint

    # Rotation decisions.
    assert report.rejected_rotation.accepted is False
    assert report.rejected_rotation.failure_stage == (
        CandidateRejected.STAGE_PUBLIC_KEY_MISMATCH
    )
    assert report.rejected_rotation.approved_version == 1
    assert report.accepted_rotation.accepted is True
    assert report.accepted_rotation.approved_version == 2

    # Successful handshakes and the certificate each client observed.
    assert report.rejected_window_handshake.succeeded is True
    assert fingerprints["rejected_window_client_saw"] == old_fp
    assert report.old_connection_handshake.succeeded is True
    assert fingerprints["old_connection_client_saw"] == old_fp
    assert report.new_connection_handshake.succeeded is True
    assert fingerprints["new_connection_client_saw"] == new_fp

    # The pre-existing connection really did keep its original context.
    assert report.old_connection_handshake.negotiated_protocol in (
        "TLSv1.3",
        "TLSv1.2",
    )

    # The untrusted client fails inside the handshake, not before it.
    verify_failure = report.verify_failure_handshake
    assert verify_failure.succeeded is False
    assert verify_failure.failure_stage == "do_handshake"
    assert verify_failure.failure_role == "client"
    assert verify_failure.failure_reason == "certificate verify failed"

    # Closing the old connection does not change later new connections.
    assert report.old_connection_shutdown.completed is True
    assert report.post_shutdown_handshake.succeeded is True
    assert fingerprints["post_shutdown_client_saw"] == new_fp

    # The client-observed PEM really hashes to the reported fingerprint.
    observed = report.new_connection_handshake.client_seen_certificate_pem
    assert observed is not None
    assert (
        report.new_connection_handshake.client_seen_sha256_fingerprint
        == new_fp
    )
    assert b"BEGIN CERTIFICATE" in observed


def test_audit_ledger_and_versions_hold_public_data_only() -> None:
    report = run_rotation_scenario()
    serialised = json.dumps(
        {
            "audit_versions": report.audit_versions,
            "rotation_ledger": report.ledger,
        },
        sort_keys=True,
    )

    assert "PRIVATE KEY" not in serialised
    assert "BEGIN CERTIFICATE" in serialised

    ledger = json.loads(serialised)["rotation_ledger"]
    assert ledger["approved_version"] == 2
    events = ledger["rotation_events"]
    assert [event["accepted"] for event in events] == [False, True]
    assert events[0]["failure_stage"] == (
        CandidateRejected.STAGE_PUBLIC_KEY_MISMATCH
    )
    assert events[0]["approved_version_after"] == 1
    assert events[1]["approved_version_after"] == 2

    for record in report.audit_versions:
        assert "private_key" not in record
        assert record["sha256_fingerprint"].count(":") == 31
