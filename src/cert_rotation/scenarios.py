"""End-to-end rotation scenario used by both the demo and the tests.

Order of operations, deliberately:

1. create a server connection from the old (version 1) context *before* any
   rotation;
2. present a deliberately mismatched candidate and show the manager keeps
   serving version 1 to new connections;
3. present a matching version 2 candidate and approve it;
4. drive independent memory-BIO handshakes and compare the certificate each
   client actually saw against the approved fingerprints;
5. gracefully shut the old connection down and prove later new connections
   still present version 2.
"""

from __future__ import annotations

from dataclasses import dataclass, field

from OpenSSL.SSL import (
    TLS1_2_VERSION,
    TLS_METHOD,
    VERIFY_PEER,
    Connection,
    Context,
)

from .manager import CertificateRotationManager, RotationResult
from .materials import (
    CertificateMaterial,
    certificate_sha256_fingerprint,
    generate_material,
)
from .memory import (
    HandshakeOutcome,
    ShutdownOutcome,
    run_memory_handshake,
    shutdown_in_memory,
)


@dataclass
class ScenarioMaterials:
    version_one: CertificateMaterial
    version_two: CertificateMaterial
    mismatched: CertificateMaterial


@dataclass
class ScenarioReport:
    materials: ScenarioMaterials
    rejected_rotation: RotationResult
    accepted_rotation: RotationResult
    rejected_window_handshake: HandshakeOutcome
    old_connection_handshake: HandshakeOutcome
    new_connection_handshake: HandshakeOutcome
    verify_failure_handshake: HandshakeOutcome
    old_connection_shutdown: ShutdownOutcome
    post_shutdown_handshake: HandshakeOutcome
    ledger: dict[str, object]
    audit_versions: list[dict[str, object]] = field(default_factory=list)


def build_materials() -> ScenarioMaterials:
    """Return two matching pairs and one deliberately mismatched pair."""
    version_one = generate_material("rotation.example-old")
    version_two = generate_material("rotation.example-new")
    # Certificate from the old pair, private key from the new pair: the
    # public keys can never agree.
    mismatched = CertificateMaterial(
        common_name="rotation.example-mismatch",
        certificate=version_one.certificate,
        private_key=version_two.private_key,
    )
    return ScenarioMaterials(
        version_one=version_one,
        version_two=version_two,
        mismatched=mismatched,
    )


def _client_connection(*, trusted: bool = True) -> Connection:
    context = Context(TLS_METHOD)
    context.set_min_proto_version(TLS1_2_VERSION)
    if not trusted:
        # No trusted CA loaded: every self-signed server certificate fails
        # verification at the client during the handshake.
        context.set_verify(VERIFY_PEER, _reject_all)
    connection = Connection(context, None)
    connection.set_connect_state()
    return connection


def _reject_all(
    connection: object,
    certificate: object,
    error_number: int,
    depth: int,
    ok: int,
) -> bool:
    return False


def run_rotation_scenario() -> ScenarioReport:
    materials = build_materials()
    manager = CertificateRotationManager(
        materials.version_one,
        min_protocol_version=TLS1_2_VERSION,
    )

    # 1. An existing connection created from the old context, not yet
    #    handshaken, before any rotation is attempted.
    old_server = manager.new_server_connection()
    old_context = manager.approved_context()

    # 2a. Mismatched candidate is rejected; the approved version stays at 1.
    rejected = manager.rotate(materials.mismatched)
    rejected_server = manager.new_server_connection()
    rejected_client = _client_connection()
    rejected_window = run_memory_handshake(
        rejected_client,
        rejected_server,
        label="new-connection-after-rejected-rotation",
    )

    # 2b. A matching candidate is approved and becomes version 2.
    accepted = manager.rotate(materials.version_two)

    # 3a. The pre-existing old connection still finishes on the old context.
    old_client = _client_connection()
    old_handshake = run_memory_handshake(
        old_client, old_server, label="pre-existing-connection"
    )

    # 3b. A fresh connection after rotation uses the new context.
    new_server = manager.new_server_connection()
    new_client = _client_connection()
    new_handshake = run_memory_handshake(
        new_client, new_server, label="new-connection-after-rotation"
    )

    # 4. Negative control: an untrusted client must fail inside the
    #    handshake, exercising failure-stage reporting end to end.
    verify_server = manager.new_server_connection()
    verify_client = _client_connection(trusted=False)
    verify_failure = run_memory_handshake(
        verify_client,
        verify_server,
        label="client-rejects-untrusted-certificate",
    )

    # 5. Gracefully close the old connection; new connections keep v2.
    shutdown = shutdown_in_memory(
        old_client, old_server, label="graceful-old-connection-shutdown"
    )
    post_server = manager.new_server_connection()
    post_client = _client_connection()
    post_handshake = run_memory_handshake(
        post_client,
        post_server,
        label="new-connection-after-old-shutdown",
    )

    assert old_server.get_context() is old_context

    audit_versions = [
        materials.version_one.public_record(),
        materials.version_two.public_record(),
        materials.mismatched.public_record(),
    ]
    return ScenarioReport(
        materials=materials,
        rejected_rotation=rejected,
        accepted_rotation=accepted,
        rejected_window_handshake=rejected_window,
        old_connection_handshake=old_handshake,
        new_connection_handshake=new_handshake,
        verify_failure_handshake=verify_failure,
        old_connection_shutdown=shutdown,
        post_shutdown_handshake=post_handshake,
        ledger=manager.audit_ledger(),
        audit_versions=audit_versions,
    )


def report_fingerprint_map(
    report: ScenarioReport,
) -> dict[str, str | None]:
    """Map each observed handshake to the client-visible fingerprint."""
    return {
        "version_one_material": (
            report.materials.version_one.sha256_fingerprint
        ),
        "version_two_material": (
            report.materials.version_two.sha256_fingerprint
        ),
        "mismatched_candidate_cert": (
            certificate_sha256_fingerprint(
                report.materials.mismatched.certificate
            )
        ),
        "rejected_window_client_saw": (
            report.rejected_window_handshake.client_seen_sha256_fingerprint
        ),
        "old_connection_client_saw": (
            report.old_connection_handshake.client_seen_sha256_fingerprint
        ),
        "new_connection_client_saw": (
            report.new_connection_handshake.client_seen_sha256_fingerprint
        ),
        "post_shutdown_client_saw": (
            report.post_shutdown_handshake.client_seen_sha256_fingerprint
        ),
    }
