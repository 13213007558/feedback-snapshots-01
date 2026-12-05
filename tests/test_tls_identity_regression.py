# Copyright (C) The pyOpenSSL developers
# See LICENSE for details.
"""
Regression checks for the three identities a TLS endpoint can observe.

An accepting endpoint that only inspects the offline certificate chain can
mistakenly conclude that TLS setup and application-level authorization have
also succeeded.  These checks keep those decisions separate:

* the chain built offline from the leaf and intermediate,
* the certificate the handshake actually selected, and
* the identity and extended key usage the application is prepared to use.

All certificates are short-lived and generated in-process, so the checks can
run without network access or a system trust store.

Run these checks with ``--tls-evidence PATH`` to also write a JSON record of
each decision and when the upper layer may use the certificate.  The record
contains:

* ``chain.verified_offline``: the chain built from the presented leaf and
  intermediate, checked without any handshake.
* ``handshake.client_peer`` / ``handshake.server_local``: the certificates
  each endpoint actually held after the memory handshake, including their PEM
  and SHA-256 fingerprints.
* ``application.eku_ok``: whether the certificate received by the client
  satisfies the usage the application requires.
* ``upper_layer_may_use_certificate_at``: the point at which the upper layer
  is allowed to use the certificate, or ``null`` when it is not.
"""

from __future__ import annotations

import datetime
import json
import pathlib
import typing

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

from OpenSSL import SSL, crypto

from .conftest import TLS_EVIDENCE_OPTION

SERVICE_NAME = "api.example.test"
DEFAULT_NAME = "default.example.test"
CLIENT_ONLY_NAME = "client-only.example.test"
REQUESTED_SERVER_NAME = b"api.example.test"
SERVER_AUTH = ExtendedKeyUsageOID.SERVER_AUTH
CLIENT_AUTH = ExtendedKeyUsageOID.CLIENT_AUTH
UTC = datetime.timezone.utc


def _now() -> datetime.datetime:
    return datetime.datetime.now(UTC).replace(microsecond=0)


def _name_common_name(name: x509.Name) -> str:
    value = name.get_attributes_for_oid(NameOID.COMMON_NAME)[0].value
    assert isinstance(value, str)
    return value


def _common_name(cert: x509.Certificate) -> str:
    return _name_common_name(cert.subject)


def _fingerprint(cert: x509.Certificate) -> str:
    return cert.fingerprint(hashes.SHA256()).hex().upper()


def _extended_key_usage(cert: x509.Certificate) -> list[str]:
    try:
        eku = cert.extensions.get_extension_for_class(
            x509.ExtendedKeyUsage
        ).value
    except x509.ExtensionNotFound:
        return []
    return [oid.dotted_string for oid in eku]


class CertificateIdentity(typing.TypedDict):
    subject: str
    serial: int
    sha256: str
    eku: list[str]
    pem: str
    not_before: str
    not_after: str


def _identity(cert: x509.Certificate) -> CertificateIdentity:
    """
    Describe the parts of a certificate an application would make a
    decision from.
    """
    return {
        "subject": _common_name(cert),
        "serial": cert.serial_number,
        "sha256": _fingerprint(cert),
        "eku": _extended_key_usage(cert),
        "pem": cert.public_bytes(serialization.Encoding.PEM).decode("ascii"),
        "not_before": cert.not_valid_before_utc.isoformat(),
        "not_after": cert.not_valid_after_utc.isoformat(),
    }


def _maybe_identity(
    cert: x509.Certificate | None,
) -> CertificateIdentity | None:
    if cert is None:
        return None
    return _identity(cert)


def _build_certificate(
    subject: x509.Name,
    public_key: ec.EllipticCurvePublicKey,
    issuer: x509.Name,
    issuer_key: ec.EllipticCurvePrivateKey,
    *,
    serial: int,
    ca: bool,
    not_before: datetime.datetime,
    not_after: datetime.datetime,
    eku: list[x509.ObjectIdentifier] | None = None,
) -> x509.Certificate:
    builder = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer)
        .public_key(public_key)
        .serial_number(serial)
        .not_valid_before(not_before)
        .not_valid_after(not_after)
        .add_extension(
            x509.BasicConstraints(ca=ca, path_length=None), critical=True
        )
        .add_extension(
            x509.KeyUsage(
                digital_signature=not ca,
                content_commitment=False,
                key_encipherment=False,
                data_encipherment=False,
                key_agreement=False,
                key_cert_sign=ca,
                crl_sign=ca,
                encipher_only=False,
                decipher_only=False,
            ),
            critical=True,
        )
    )
    if eku is not None:
        builder = builder.add_extension(
            x509.ExtendedKeyUsage(eku), critical=False
        )
    if not ca:
        builder = builder.add_extension(
            x509.SubjectAlternativeName(
                [x509.DNSName(_name_common_name(subject))]
            ),
            critical=False,
        )
    return builder.sign(issuer_key, hashes.SHA256())


class ShortLivedPKI(typing.NamedTuple):
    """
    A throw-away CA, intermediate, and three leaves from that intermediate.
    """

    ca: x509.Certificate
    intermediate: x509.Certificate

    server_leaf: x509.Certificate
    server_key: ec.EllipticCurvePrivateKey

    default_leaf: x509.Certificate
    default_key: ec.EllipticCurvePrivateKey

    client_only_leaf: x509.Certificate
    client_only_key: ec.EllipticCurvePrivateKey


def _make_short_lived_pki() -> ShortLivedPKI:
    """
    Build a fresh PKI whose certificates expire shortly after the run.

    Nothing is written to disk: the same certificate objects are used for the
    offline check and for the memory handshakes.
    """
    now = _now()
    not_before = now - datetime.timedelta(minutes=5)
    not_after = now + datetime.timedelta(minutes=5)

    ca_key = ec.generate_private_key(ec.SECP256R1())
    ca_name = x509.Name(
        [x509.NameAttribute(NameOID.COMMON_NAME, "Short Lived Root")]
    )
    ca = _build_certificate(
        ca_name,
        ca_key.public_key(),
        ca_name,
        ca_key,
        serial=1,
        ca=True,
        not_before=not_before,
        not_after=not_after,
    )

    intermediate_key = ec.generate_private_key(ec.SECP256R1())
    intermediate_name = x509.Name(
        [x509.NameAttribute(NameOID.COMMON_NAME, "Short Lived Issuer")]
    )
    intermediate = _build_certificate(
        intermediate_name,
        intermediate_key.public_key(),
        ca_name,
        ca_key,
        serial=2,
        ca=True,
        not_before=not_before,
        not_after=not_after,
    )

    def leaf(
        name: str,
        serial: int,
        eku: list[x509.ObjectIdentifier],
    ) -> tuple[x509.Certificate, ec.EllipticCurvePrivateKey]:
        leaf_key = ec.generate_private_key(ec.SECP256R1())
        return (
            _build_certificate(
                x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, name)]),
                leaf_key.public_key(),
                intermediate_name,
                intermediate_key,
                serial=serial,
                ca=False,
                not_before=not_before,
                not_after=not_after,
                eku=eku,
            ),
            leaf_key,
        )

    server_leaf, server_key = leaf(SERVICE_NAME, 10, [SERVER_AUTH])
    default_leaf, default_key = leaf(DEFAULT_NAME, 11, [SERVER_AUTH])
    client_only_leaf, client_only_key = leaf(
        CLIENT_ONLY_NAME, 12, [CLIENT_AUTH]
    )

    return ShortLivedPKI(
        ca=ca,
        intermediate=intermediate,
        server_leaf=server_leaf,
        server_key=server_key,
        default_leaf=default_leaf,
        default_key=default_key,
        client_only_leaf=client_only_leaf,
        client_only_key=client_only_key,
    )


class ChainEvidence(typing.TypedDict):
    trusted_anchor: CertificateIdentity
    presented_leaf: CertificateIdentity
    presented_intermediate: CertificateIdentity
    built_chain: list[CertificateIdentity]
    verified: bool


def _chain_evidence(
    pki: ShortLivedPKI, leaf: x509.Certificate
) -> ChainEvidence:
    """
    Build and verify a chain using only the supplied leaf and intermediate.

    Only the root is trusted.  This does not touch a socket, the handshake,
    the client, or the leaf's extended key usage.
    """
    store = crypto.X509Store()
    store.add_cert(crypto.X509.from_cryptography(pki.ca))
    context = crypto.X509StoreContext(
        store,
        crypto.X509.from_cryptography(leaf),
        chain=[crypto.X509.from_cryptography(pki.intermediate)],
    )
    context.verify_certificate()
    built = context.get_verified_chain()
    return {
        "trusted_anchor": _identity(pki.ca),
        "presented_leaf": _identity(leaf),
        "presented_intermediate": _identity(pki.intermediate),
        "built_chain": [_identity(cert.to_cryptography()) for cert in built],
        "verified": True,
    }


def _drive_memory_handshake(
    client: SSL.Connection, server: SSL.Connection, rounds: int = 64
) -> list[str]:
    """
    Pump bytes between two memory-BIO connections and return any TLS errors.
    """
    errors: list[str] = []
    for _ in range(rounds):
        progressed = False
        for source, destination in ((client, server), (server, client)):
            try:
                source.do_handshake()
            except SSL.WantReadError:
                pass
            except SSL.Error as error:
                errors.append(str(error))
            try:
                data = source.bio_read(2**16)
            except SSL.WantReadError:
                continue
            except SSL.Error as error:
                errors.append(str(error))
                continue
            if data:
                destination.bio_write(data)
                progressed = True
        if not progressed:
            break
    return errors


def _allow_usage_mismatch(
    connection: SSL.Connection,
    cert: crypto.X509,
    error_number: int,
    depth: int,
    ok: int,
) -> bool:
    """
    Let the handshake finish when the only OpenSSL objection is key usage.

    Every other verification error still aborts the handshake.  This models an
    upper layer that wants to inspect the peer itself instead of accepting
    OpenSSL's usage decision on its behalf.
    """
    return (
        bool(ok)
        or error_number == SSL.X509VerificationCodes.ERR_INVALID_PURPOSE
    )


class HandshakeEvidence(typing.TypedDict):
    requested_name: str | None
    sni_seen: list[str | None]
    tls_errors: list[str]
    client_protocol: str
    server_protocol: str
    client_peer: CertificateIdentity | None
    server_local: CertificateIdentity | None
    client_verified_chain: list[CertificateIdentity]


def _handshake_evidence(
    pki: ShortLivedPKI,
    *,
    leaf: x509.Certificate,
    leaf_key: ec.EllipticCurvePrivateKey,
    requested_name: bytes | None,
) -> HandshakeEvidence:
    """
    Run an in-memory handshake and record what both sides actually selected.

    The server starts with a default leaf and, when an SNI callback is used,
    switches to another leaf for the requested name.  Chain verification is
    required; only an extended-key-usage mismatch is deferred to the
    application.
    """
    server_context = SSL.Context(SSL.TLS_METHOD)
    server_context.set_min_proto_version(SSL.TLS1_2_VERSION)
    server_context.use_certificate(leaf)
    server_context.use_privatekey(leaf_key)
    server_context.add_extra_chain_cert(pki.intermediate)

    offered_names: list[bytes | None] = []
    route: dict[bytes, x509.Certificate] = (
        {requested_name: pki.server_leaf} if requested_name is not None else {}
    )
    route_keys: dict[bytes, ec.EllipticCurvePrivateKey] = (
        {requested_name: pki.server_key} if requested_name is not None else {}
    )

    if requested_name is not None:

        def select_certificate(connection: SSL.Connection) -> None:
            name = connection.get_servername()
            offered_names.append(name)
            if name in route:
                connection.use_certificate(route[name])
                connection.use_privatekey(route_keys[name])

        server_context.set_tlsext_servername_callback(select_certificate)

    client_context = SSL.Context(SSL.TLS_METHOD)
    client_context.set_min_proto_version(SSL.TLS1_2_VERSION)
    client_context.set_verify(SSL.VERIFY_PEER, _allow_usage_mismatch)
    store = client_context.get_cert_store()
    assert store is not None
    store.add_cert(crypto.X509.from_cryptography(pki.ca))

    server = SSL.Connection(server_context, None)
    server.set_accept_state()
    client = SSL.Connection(client_context, None)
    client.set_connect_state()
    if requested_name is not None:
        client.set_tlsext_host_name(requested_name)

    errors = _drive_memory_handshake(client, server)

    client_peer = client.get_peer_certificate(as_cryptography=True)
    server_local = server.get_certificate(as_cryptography=True)
    client_chain = client.get_verified_chain(as_cryptography=True) or []

    return {
        "requested_name": (
            requested_name.decode("ascii") if requested_name else None
        ),
        "sni_seen": [
            name.decode("ascii") if name is not None else None
            for name in offered_names
        ],
        "tls_errors": errors,
        "client_protocol": client.get_protocol_version_name(),
        "server_protocol": server.get_protocol_version_name(),
        "client_peer": _maybe_identity(client_peer),
        "server_local": _maybe_identity(server_local),
        "client_verified_chain": [
            _identity(certificate) for certificate in client_chain
        ],
    }


class ApplicationIdentity(typing.TypedDict):
    expected_name: str
    required_eku: str
    presented_name: str
    presented_san: list[str]
    name_ok: bool
    eku_ok: bool


def _application_identity(
    cert: x509.Certificate, expected_name: str, required_eku: str
) -> ApplicationIdentity:
    """
    Record the identity the upper layer is prepared to authorize.

    This deliberately reads the peer certificate independently of the offline
    chain and the handshake.  It reports the usage it requires and whether the
    presented certificate satisfies it.
    """
    usage = _extended_key_usage(cert)
    try:
        san = cert.extensions.get_extension_for_class(
            x509.SubjectAlternativeName
        ).value.get_values_for_type(x509.DNSName)
    except x509.ExtensionNotFound:
        san = []
    return {
        "expected_name": expected_name,
        "required_eku": required_eku,
        "presented_name": _common_name(cert),
        "presented_san": san,
        "name_ok": expected_name in san,
        "eku_ok": required_eku in usage,
    }


# ---------------------------------------------------------------------------
# Offline check
# ---------------------------------------------------------------------------


def test_offline_chain_verifies_without_handshake_or_application() -> None:
    """
    The offline chain check succeeds using only the leaf and intermediate.

    This test must not depend on an SNI selection having happened or on the
    leaf carrying a server-authentication extended key usage.
    """
    pki = _make_short_lived_pki()
    evidence = _chain_evidence(pki, pki.server_leaf)

    assert evidence["verified"] is True
    assert [cert["subject"] for cert in evidence["built_chain"]] == [
        SERVICE_NAME,
        "Short Lived Issuer",
        "Short Lived Root",
    ]
    assert evidence["presented_leaf"]["eku"] == [SERVER_AUTH.dotted_string]
    assert _now() < datetime.datetime.fromisoformat(
        evidence["presented_leaf"]["not_after"]
    )


def test_offline_chain_rejects_leaf_without_trusted_anchor() -> None:
    """
    A chain that does not reach the trusted root fails.

    Proves the offline check is actually performing verification, not merely
    describing the supplied certificates.
    """
    pki = _make_short_lived_pki()
    store = crypto.X509Store()
    context = crypto.X509StoreContext(
        store,
        crypto.X509.from_cryptography(pki.server_leaf),
        chain=[crypto.X509.from_cryptography(pki.intermediate)],
    )

    with pytest.raises(crypto.X509StoreContextError):
        context.verify_certificate()


# ---------------------------------------------------------------------------
# Handshake-selected certificate
# ---------------------------------------------------------------------------


def test_handshake_report_both_sides_selected_non_default_leaf() -> None:
    """
    With SNI, the handshake selects a leaf that was not the server default.

    Both endpoints must report the selected leaf, and the default leaf must
    not appear in what either side ended up with.
    """
    pki = _make_short_lived_pki()
    evidence = _handshake_evidence(
        pki,
        leaf=pki.default_leaf,
        leaf_key=pki.default_key,
        requested_name=REQUESTED_SERVER_NAME,
    )

    assert evidence["tls_errors"] == []
    assert evidence["sni_seen"] == [SERVICE_NAME]

    client_peer = evidence["client_peer"]
    server_local = evidence["server_local"]
    assert client_peer is not None
    assert server_local is not None
    assert client_peer["subject"] == SERVICE_NAME
    assert server_local["subject"] == SERVICE_NAME
    assert client_peer["sha256"] == server_local["sha256"]
    assert client_peer["subject"] != DEFAULT_NAME
    assert server_local["subject"] != DEFAULT_NAME


def test_handshake_report_verified_chain_is_built_from_selected_leaf() -> None:
    """
    The handshake's verified chain starts at the leaf it selected.

    This makes the distinction visible: trusting the offline chain does not
    establish which leaf the handshake served.
    """
    pki = _make_short_lived_pki()
    evidence = _handshake_evidence(
        pki,
        leaf=pki.default_leaf,
        leaf_key=pki.default_key,
        requested_name=REQUESTED_SERVER_NAME,
    )

    assert evidence["tls_errors"] == []
    assert [cert["subject"] for cert in evidence["client_verified_chain"]] == [
        SERVICE_NAME,
        "Short Lived Issuer",
        "Short Lived Root",
    ]

    client_peer = evidence["client_peer"]
    assert client_peer is not None
    assert (
        client_peer["sha256"] == evidence["client_verified_chain"][0]["sha256"]
    )


# ---------------------------------------------------------------------------
# Application identity and usage
# ---------------------------------------------------------------------------


def test_application_accepts_selected_leaf_for_requested_identity() -> None:
    """
    After the handshake, the application can authorize the selected leaf.
    """
    pki = _make_short_lived_pki()
    evidence = _handshake_evidence(
        pki,
        leaf=pki.default_leaf,
        leaf_key=pki.default_key,
        requested_name=REQUESTED_SERVER_NAME,
    )

    decision = _application_identity(
        pki.server_leaf, SERVICE_NAME, SERVER_AUTH.dotted_string
    )

    client_peer = evidence["client_peer"]
    assert client_peer is not None
    assert client_peer["subject"] == SERVICE_NAME
    assert decision == {
        "expected_name": SERVICE_NAME,
        "required_eku": SERVER_AUTH.dotted_string,
        "presented_name": SERVICE_NAME,
        "presented_san": [SERVICE_NAME],
        "name_ok": True,
        "eku_ok": True,
    }


def test_application_rejects_valid_chain_without_server_auth() -> None:
    """
    Chain verification and application authorization are independent.

    The leaf's chain verifies, and the handshake itself completes because the
    client's verify callback accepts OpenSSL's result.  Yet the application
    must reject the leaf because its extended key usage does not include
    server authentication.  Both endpoints' actual certificates and the
    usage decision are recorded as delivery evidence.
    """
    pki = _make_short_lived_pki()

    chain = _chain_evidence(pki, pki.client_only_leaf)
    assert chain["verified"] is True
    assert [cert["subject"] for cert in chain["built_chain"]] == [
        CLIENT_ONLY_NAME,
        "Short Lived Issuer",
        "Short Lived Root",
    ]

    handshake = _handshake_evidence(
        pki,
        leaf=pki.client_only_leaf,
        leaf_key=pki.client_only_key,
        requested_name=None,
    )
    assert handshake["tls_errors"] == []

    client_peer = handshake["client_peer"]
    server_local = handshake["server_local"]
    assert client_peer is not None
    assert server_local is not None
    assert client_peer["subject"] == CLIENT_ONLY_NAME
    assert server_local["subject"] == CLIENT_ONLY_NAME
    assert client_peer["sha256"] == server_local["sha256"]
    assert client_peer["eku"] == [CLIENT_AUTH.dotted_string]

    decision = _application_identity(
        pki.client_only_leaf, CLIENT_ONLY_NAME, SERVER_AUTH.dotted_string
    )
    assert decision["name_ok"] is True
    assert decision["eku_ok"] is False

    assert chain["verified"] is True
    assert client_peer["sha256"] == server_local["sha256"]
    assert decision["eku_ok"] is False


def build_delivery_evidence() -> dict[str, typing.Any]:
    """
    Produce one JSON-serializable record for each decision point.

    ``upper_layer_may_use_certificate_at`` is intentionally empty when the
    application identity check fails: the handshake completing is not evidence
    that the upper layer may use the certificate.
    """
    pki = _make_short_lived_pki()

    chain = _chain_evidence(pki, pki.client_only_leaf)
    handshake = _handshake_evidence(
        pki,
        leaf=pki.client_only_leaf,
        leaf_key=pki.client_only_key,
        requested_name=None,
    )
    client_peer = handshake["client_peer"]
    assert client_peer is not None

    received_peer = x509.load_pem_x509_certificate(
        client_peer["pem"].encode("ascii")
    )
    application = _application_identity(
        received_peer, CLIENT_ONLY_NAME, SERVER_AUTH.dotted_string
    )

    accepted = (
        chain["verified"]
        and handshake["tls_errors"] == []
        and application["name_ok"]
        and application["eku_ok"]
    )

    return {
        "chain": {
            "verified_offline": chain["verified"],
            "built_chain": [cert["subject"] for cert in chain["built_chain"]],
            "checked_without_handshake": True,
        },
        "handshake": {
            "completed": not handshake["tls_errors"],
            "protocol": handshake["client_protocol"],
            "client_peer": handshake["client_peer"],
            "server_local": handshake["server_local"],
            "client_verified_chain": [
                cert["subject"] for cert in handshake["client_verified_chain"]
            ],
        },
        "application": application,
        "upper_layer_may_use_certificate": accepted,
        "upper_layer_may_use_certificate_at": (
            "after_application_identity_check" if accepted else None
        ),
    }


@pytest.fixture
def tls_evidence(request: pytest.FixtureRequest) -> pathlib.Path | None:
    path = request.config.getoption(TLS_EVIDENCE_OPTION)
    return pathlib.Path(path) if path is not None else None


def test_delivery_evidence_records_where_handshake_stops(
    tls_evidence: pathlib.Path | None,
) -> None:
    """
    The emitted evidence separates chain, handshake, and application checks.

    Only the application check may authorize the upper layer, and it does so
    only after the presented certificate satisfies the required usage.
    """
    evidence = build_delivery_evidence()

    assert evidence["chain"]["verified_offline"] is True
    assert evidence["handshake"]["completed"] is True
    assert evidence["application"]["name_ok"] is True
    assert evidence["application"]["eku_ok"] is False
    assert evidence["upper_layer_may_use_certificate"] is False
    assert evidence["upper_layer_may_use_certificate_at"] is None

    if tls_evidence is not None:
        tls_evidence.write_text(json.dumps(evidence, indent=2) + "\n")


def test_handshake_still_fails_when_chain_is_not_trusted() -> None:
    """
    Deferring usage to the application does not disable chain verification.

    The same permissive-for-usage callback must still abort on an untrusted
    chain, so the handshake check remains an independent gate.
    """
    pki = _make_short_lived_pki()

    server_context = SSL.Context(SSL.TLS_METHOD)
    server_context.set_min_proto_version(SSL.TLS1_2_VERSION)
    server_context.use_certificate(pki.server_leaf)
    server_context.use_privatekey(pki.server_key)
    server_context.add_extra_chain_cert(pki.intermediate)

    client_context = SSL.Context(SSL.TLS_METHOD)
    client_context.set_min_proto_version(SSL.TLS1_2_VERSION)
    client_context.set_verify(SSL.VERIFY_PEER, _allow_usage_mismatch)

    server = SSL.Connection(server_context, None)
    server.set_accept_state()
    client = SSL.Connection(client_context, None)
    client.set_connect_state()

    errors = _drive_memory_handshake(client, server)

    assert errors != []
    assert client.get_peer_certificate() is None
