"""
Regression coverage for immutable handshake identity snapshots.

The scenario mirrors the handshake-binding requirement:

* one local connection double is returned to a pool and reused: its first
  handshake presents ``first-handshake.example`` plus an alias; the second
  handshake on the *same* connection object presents a different
  certificate (``second-handshake.example``);
* the two deferred verifications complete in reverse submission order;
* the tests check the identities actually extracted from the frozen
  certificates, the two genuine match results and the connection access
  counts;
* a control covers a first handshake that never completed: its missing
  evidence is handed to the upper layer, and a later certificate obtained
  when the connection is reused for another host can never be borrowed to
  settle the stale check.

Everything uses generated local certificates and plain doubles; no network
or pyOpenSSL installation is required.
"""

from __future__ import annotations

import threading
import types

from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone

import attr
import pytest
import service_identity

from cryptography import x509
from cryptography.hazmat.backends import default_backend
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509 import DNSName, load_pem_x509_certificate
from service_identity import (
    HandshakeIdentity,
    capture_handshake_identity,
    verify_handshake_identity,
)
from service_identity.cryptography import extract_patterns
from service_identity.exceptions import (
    CertificateError,
    DNSMismatch,
    VerificationError,
)
from service_identity.hazmat import DNS_ID, DNSPattern, ServiceMatch
from service_identity.pyopenssl import verify_hostname

from .certificates import PEM_CN_ONLY, PEM_DNS_ONLY


try:
    from OpenSSL.crypto import FILETYPE_PEM, load_certificate as load_x509
except ImportError:  # pragma: no cover - exercised in pyOpenSSL CI envs
    load_x509 = None  # type: ignore[assignment]


HOST_FIRST = "first-handshake.example"
HOST_SECOND = "second-handshake.example"
HOST_INCOMPLETE = "incomplete-handshake.example"
HOST_LATER = "later-host.example"
FIRST_ALIAS = "first-alias.example"


def make_certificate(
    dns_names: list[str], serial: int = 1
) -> x509.Certificate:
    """
    Build a self-signed certificate carrying *dns_names* as SANs.

    Real *cryptography* primitives are used so verification exercises the
    actual service-identity matching code instead of a mocked matcher.
    """
    private_key = ec.generate_private_key(ec.SECP256R1())
    subject = x509.Name(
        [x509.NameAttribute(x509.NameOID.COMMON_NAME, dns_names[0])]
    )
    now = datetime.now(tz=timezone.utc)
    return (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(subject)
        .public_key(private_key.public_key())
        .serial_number(serial)
        .not_valid_before(now - timedelta(days=1))
        .not_valid_after(now + timedelta(days=3650))
        .add_extension(
            x509.SubjectAlternativeName([DNSName(name) for name in dns_names]),
            critical=False,
        )
        .sign(private_key, hashes.SHA256())
    )


CERT_FIRST = make_certificate([HOST_FIRST, FIRST_ALIAS], serial=101)
CERT_SECOND = make_certificate([HOST_SECOND], serial=102)
CERT_LATER_SHARED = make_certificate([HOST_INCOMPLETE, HOST_LATER], serial=202)
CERT_NO_SAN = load_pem_x509_certificate(PEM_CN_ONLY, default_backend())


class FakeX509:
    """
    Minimal stand-in for ``OpenSSL.crypto.X509``.

    Only the ``to_cryptography()`` conversion used by
    :mod:`service_identity.pyopenssl` is implemented.  Conversion calls
    are counted to prove the captured certificate is normalized exactly
    once at handshake time.
    """

    def __init__(self, certificate: x509.Certificate) -> None:
        self._certificate = certificate
        self.to_cryptography_calls = 0

    def to_cryptography(self) -> x509.Certificate:
        self.to_cryptography_calls += 1
        return self._certificate


class ReusableConnection:
    """
    Local double of a pooled pyOpenSSL connection.

    ``begin_handshake`` models a (re)handshake completing and installing a
    peer certificate.  ``get_peer_certificate`` is the only touch point
    of the identity layer and every call is counted.  Before the first
    handshake completes the peer certificate is ``None``.
    """

    def __init__(self) -> None:
        self._peer_certificate: FakeX509 | None = None
        self.get_peer_certificate_calls = 0
        self.completed_handshakes: list[str] = []

    def begin_handshake(self, certificate: FakeX509, label: str) -> None:
        self.completed_handshakes.append(label)
        self._peer_certificate = certificate

    def get_peer_certificate(self) -> FakeX509 | None:
        self.get_peer_certificate_calls += 1
        return self._peer_certificate


def extracted_dns_names(certificate: x509.Certificate) -> list[str]:
    """Return the DNS SAN identities actually extracted from *certificate*."""
    return [
        pattern.pattern.decode("ascii")
        for pattern in extract_patterns(certificate)
        if isinstance(pattern, DNSPattern)
    ]


def settle_deferred(
    records: list[tuple[str, HandshakeIdentity | None]],
) -> dict[str, object]:
    """
    Model the ingress/upper-layer dispatch of deferred verification.

    A record without a captured handshake identity is handed to the
    upper layer (``capture_handshake_identity`` returned ``None``); only
    records carrying a frozen identity run the real matching.  This
    helper never touches a connection.
    """
    outcomes: dict[str, object] = {}
    for request_id, identity in records:
        if identity is None:
            outcomes[request_id] = "no-handshake-evidence"
        else:
            outcomes[request_id] = identity.verify()
    return outcomes


class TestReusedConnectionReverseOrder:
    """
    Reuse + different certificate + out-of-order deferred verification.
    """

    def test_reverse_order_checks_keep_their_handshake_certificates(self):
        connection = ReusableConnection()
        first_wrapper = FakeX509(CERT_FIRST)
        second_wrapper = FakeX509(CERT_SECOND)

        # First handshake completes; freeze its identity before pool return.
        connection.begin_handshake(first_wrapper, "handshake-1")
        first_identity = capture_handshake_identity(connection, HOST_FIRST)

        # The connection is reused for a second handshake presenting a
        # different certificate; freeze that identity too.
        connection.begin_handshake(second_wrapper, "handshake-2")
        second_identity = capture_handshake_identity(connection, HOST_SECOND)

        assert first_identity is not None
        assert second_identity is not None

        # One connection certificate read per capture ...
        assert connection.get_peer_certificate_calls == 2
        # ... and each pyOpenSSL-like certificate is converted once.
        assert first_wrapper.to_cryptography_calls == 1
        assert second_wrapper.to_cryptography_calls == 1

        # The snapshots hold the exact certificates actually obtained and
        # the hostnames selected at their respective handshakes.
        assert first_identity.certificate is CERT_FIRST
        assert second_identity.certificate is CERT_SECOND
        assert first_identity.hostname == HOST_FIRST
        assert second_identity.hostname == HOST_SECOND

        # The identities extracted from the frozen certificates are the
        # real SANs of the two distinct certificates.
        assert extracted_dns_names(first_identity.certificate) == [
            HOST_FIRST,
            FIRST_ALIAS,
        ]
        assert extracted_dns_names(second_identity.certificate) == [
            HOST_SECOND
        ]

        # Deferred verification, arranged so the second check returns
        # before the first one.
        completion_order: list[str] = []
        second_finished = threading.Event()

        def verify_first() -> list[ServiceMatch]:
            assert second_finished.wait(timeout=10)
            matches = verify_handshake_identity(first_identity)
            completion_order.append("first")
            return matches

        def verify_second() -> list[ServiceMatch]:
            matches = verify_handshake_identity(second_identity)
            completion_order.append("second")
            second_finished.set()
            return matches

        with ThreadPoolExecutor(max_workers=2) as executor:
            first_future = executor.submit(verify_first)
            second_future = executor.submit(verify_second)
            first_matches = first_future.result(timeout=15)
            second_matches = second_future.result(timeout=15)

        assert completion_order == ["second", "first"]

        # The two genuine match results are bound to their own handshake:
        # exact ServiceMatch values produced by the real matcher.
        assert first_matches == [
            ServiceMatch(
                service_id=DNS_ID(HOST_FIRST),
                cert_pattern=DNSPattern.from_bytes(HOST_FIRST.encode("ascii")),
            )
        ]
        assert second_matches == [
            ServiceMatch(
                service_id=DNS_ID(HOST_SECOND),
                cert_pattern=DNSPattern.from_bytes(
                    HOST_SECOND.encode("ascii")
                ),
            )
        ]

        # Deferred verification did not read the reused connection at all.
        assert connection.get_peer_certificate_calls == 2
        assert first_wrapper.to_cryptography_calls == 1
        assert second_wrapper.to_cryptography_calls == 1

        # Cross-binding probes: each frozen identity fails against the
        # other handshake's hostname with the real DNS mismatch error.
        with pytest.raises(VerificationError) as first_cross:
            HandshakeIdentity(
                hostname=HOST_SECOND, certificate=CERT_FIRST
            ).verify()
        assert first_cross.value.errors == [DNSMismatch(DNS_ID(HOST_SECOND))]

        with pytest.raises(VerificationError) as second_cross:
            HandshakeIdentity(
                hostname=HOST_FIRST, certificate=CERT_SECOND
            ).verify()
        assert second_cross.value.errors == [DNSMismatch(DNS_ID(HOST_FIRST))]

        # The original immediate entry is retained, but called after reuse
        # it dynamically reads the current (second) certificate and thus
        # mis-evaluates the first handshake's hostname.
        with pytest.raises(VerificationError) as late_read:
            verify_hostname(connection, HOST_FIRST)
        assert late_read.value.errors == [DNSMismatch(DNS_ID(HOST_FIRST))]
        assert connection.get_peer_certificate_calls == 3
        assert second_wrapper.to_cryptography_calls == 2


class TestIncompleteHandshakeControl:
    """
    Control: a first handshake that never completed has no evidence.

    The later reuse to another host must not supply its certificate to the
    stale first verification.  ``capture_handshake_identity`` returns
    ``None`` and the upper layer handles the record; the deferred path has
    nothing certificate-related to read.
    """

    def test_missing_evidence_is_handed_to_upper_layer(self):
        connection = ReusableConnection()

        # First handshake never completed: no peer certificate available.
        first_identity = capture_handshake_identity(
            connection, HOST_INCOMPLETE
        )
        assert first_identity is None
        assert connection.get_peer_certificate_calls == 1

        # The ingress hands the evidence-less check to the upper layer.
        outcomes = settle_deferred([("request-a", first_identity)])
        assert outcomes == {"request-a": "no-handshake-evidence"}

        # Later the same connection completes a handshake to another host.
        later_wrapper = FakeX509(CERT_LATER_SHARED)
        connection.begin_handshake(later_wrapper, "handshake-later")
        later_identity = capture_handshake_identity(connection, HOST_LATER)

        assert later_identity is not None
        assert connection.get_peer_certificate_calls == 2

        outcomes.update(settle_deferred([("request-b", later_identity)]))

        # The later handshake settles with the real match for its host and
        # its extracted identities are the later certificate's SANs.
        later_matches = outcomes["request-b"]
        assert isinstance(later_matches, list)
        assert [match.cert_pattern.pattern for match in later_matches] == [
            HOST_LATER.encode("ascii")
        ]
        assert extracted_dns_names(later_identity.certificate) == [
            HOST_INCOMPLETE,
            HOST_LATER,
        ]

        # The incomplete first handshake stays evidence-free and deferred
        # verification added no connection accesses.
        assert outcomes["request-a"] == "no-handshake-evidence"
        assert connection.get_peer_certificate_calls == 2
        assert later_wrapper.to_cryptography_calls == 1

    def test_later_matching_certificate_cannot_backfill_stale_check(self):
        connection = ReusableConnection()

        # Incomplete first handshake targeting HOST_INCOMPLETE.
        assert capture_handshake_identity(connection, HOST_INCOMPLETE) is None
        assert connection.get_peer_certificate_calls == 1

        # Reuse for another host; the later certificate is a shared-SAN
        # certificate that also covers the first host name.  A lazy late
        # read would therefore *succeed* for the stale request -- the
        # borrowing this binding must make impossible.
        later_wrapper = FakeX509(CERT_LATER_SHARED)
        connection.begin_handshake(later_wrapper, "handshake-later")
        later_identity = capture_handshake_identity(connection, HOST_LATER)
        assert later_identity is not None
        assert connection.get_peer_certificate_calls == 2

        # The later certificate genuinely matches the stale host too, so the
        # control is discriminating rather than relying on a name mismatch.
        borrowed_binding = HandshakeIdentity(
            hostname=HOST_INCOMPLETE,
            certificate=CERT_LATER_SHARED,
        )
        assert borrowed_binding.verify()

        # The delivered flow has no frozen identity for the incomplete
        # handshake: its settlement remains with the upper layer and no
        # result is derived from the reused connection.
        assert settle_deferred([("stale-request", None)]) == {
            "stale-request": "no-handshake-evidence"
        }
        assert connection.get_peer_certificate_calls == 2

        # The retained immediate entry has no handshake memory: invoked
        # late it reads the current later certificate and returns success
        # for the stale host, which is exactly why deferred checks must use
        # the frozen snapshot instead.
        assert verify_hostname(connection, HOST_INCOMPLETE) is None
        assert connection.get_peer_certificate_calls == 3
        assert later_wrapper.to_cryptography_calls == 2


class TestHandshakeIdentityContract:
    """API contract and parity with the existing immediate entry points."""

    def test_identity_is_immutable(self):
        identity = HandshakeIdentity(
            hostname=HOST_FIRST, certificate=CERT_FIRST
        )
        with pytest.raises(attr.exceptions.FrozenInstanceError):
            identity.hostname = HOST_SECOND  # type: ignore[misc]
        with pytest.raises(attr.exceptions.FrozenInstanceError):
            identity.certificate = CERT_SECOND  # type: ignore[misc]

    def test_capture_accepts_plain_cryptography_certificate(self):
        connection = types.SimpleNamespace(
            get_peer_certificate=lambda: CERT_FIRST
        )
        identity = capture_handshake_identity(connection, HOST_FIRST)
        assert isinstance(identity, HandshakeIdentity)
        assert identity.certificate is CERT_FIRST
        assert [match.cert_pattern.pattern for match in identity.verify()] == [
            HOST_FIRST.encode("ascii")
        ]

    def test_capture_returns_none_without_peer_certificate(self):
        connection = types.SimpleNamespace(get_peer_certificate=lambda: None)
        assert capture_handshake_identity(connection, HOST_FIRST) is None

    @pytest.mark.skipif(
        load_x509 is None, reason="pyOpenSSL is not installed"
    )
    def test_capture_normalizes_real_pyopenssl_x509(self):
        openssl_certificate = load_x509(FILETYPE_PEM, PEM_DNS_ONLY)
        connection = types.SimpleNamespace(
            get_peer_certificate=lambda: openssl_certificate
        )

        identity = capture_handshake_identity(connection, "twistedmatrix.com")

        assert identity is not None
        assert isinstance(identity.certificate, x509.Certificate)
        assert extracted_dns_names(identity.certificate) == [
            "www.twistedmatrix.com",
            "twistedmatrix.com",
        ]
        assert identity.verify()

    def test_verify_mismatch_reports_real_dns_mismatch(self):
        identity = HandshakeIdentity(
            hostname="does-not-match.example", certificate=CERT_FIRST
        )
        with pytest.raises(VerificationError) as exc_info:
            verify_handshake_identity(identity)
        assert exc_info.value.errors == [
            DNSMismatch(DNS_ID("does-not-match.example"))
        ]

    def test_verify_certificate_without_san_raises_certificate_error(self):
        identity = HandshakeIdentity(
            hostname="example.com", certificate=CERT_NO_SAN
        )
        with pytest.raises(CertificateError, match="subjectAltName"):
            identity.verify()

    def test_public_api_is_exported_from_package(self):
        assert service_identity.HandshakeIdentity is HandshakeIdentity
        assert (
            service_identity.capture_handshake_identity
            is capture_handshake_identity
        )
        assert (
            service_identity.verify_handshake_identity
            is verify_handshake_identity
        )
        assert {
            "HandshakeIdentity",
            "capture_handshake_identity",
            "verify_handshake_identity",
        } <= set(service_identity.__all__)
