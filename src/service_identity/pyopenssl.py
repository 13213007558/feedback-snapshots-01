"""
`pyOpenSSL <https://github.com/pyca/pyopenssl>`_-specific code.
"""

from __future__ import annotations

import contextlib
import warnings

from collections.abc import Sequence

import attr

from cryptography.x509 import Certificate

from .cryptography import extract_patterns as _cryptography_extract_patterns
from .cryptography import match_certificate_hostname
from .hazmat import (
    DNS_ID,
    CertificatePattern,
    IPAddress_ID,
    ServiceMatch,
    verify_service_identity,
)


with contextlib.suppress(ImportError):
    # We only use it for docstrings -- `if TYPE_CHECKING`` does not work.
    from OpenSSL.crypto import X509
    from OpenSSL.SSL import Connection


__all__ = [
    "HandshakeIdentity",
    "capture_handshake_identity",
    "extract_ids",
    "extract_patterns",
    "verify_handshake_identity",
    "verify_hostname",
    "verify_ip_address",
]


@attr.s(slots=True, frozen=True)
class HandshakeIdentity:
    """
    Immutable identity evidence bound to one particular handshake.

    A handshake identity pairs the certificate **actually obtained** from
    the connection during the handshake with the **hostname selected at
    that time**.  The certificate is normalized to a
    :class:`cryptography.x509.Certificate` when the identity is captured
    and the resulting value is frozen.  Verifying it later therefore
    never reads the connection again: even after the connection has been
    returned to a pool and reused for a later request that presents a
    different certificate, the deferred check still evaluates this
    handshake's own evidence.

    Capture one with :func:`capture_handshake_identity` immediately after
    the handshake completes; instances can also be constructed directly
    from a *cryptography* certificate and the selected hostname.

    Attributes:
        hostname: The hostname selected for this handshake.

        certificate: The peer certificate presented by this handshake,
            as an immutable *cryptography* certificate.

    .. versionadded:: 26.2.0
    """

    hostname: str = attr.ib()
    certificate: Certificate = attr.ib()

    def verify(self) -> list[ServiceMatch]:
        """
        Verify the frozen certificate against the frozen hostname.

        The matching runs entirely on this object's captured data and
        returns the :class:`~service_identity.hazmat.ServiceMatch` objects
        that were found.  It raises :class:`service_identity.VerificationError`
        or :class:`service_identity.CertificateError` on failure, exactly
        like :func:`verify_hostname`.
        """
        return match_certificate_hostname(self.certificate, self.hostname)


def capture_handshake_identity(
    connection: Connection, hostname: str
) -> HandshakeIdentity | None:
    r"""
    Freeze the identity of *connection*'s current handshake for *hostname*.

    Call this immediately after the handshake completes and before the
    connection is returned to a connection pool or otherwise reused.  The
    peer certificate is read exactly once and bound together with
    *hostname* in an immutable :class:`HandshakeIdentity`; verification
    can then be deferred via :meth:`HandshakeIdentity.verify` or
    :func:`verify_handshake_identity` without accessing *connection*
    again.

    If the connection has no peer certificate at capture time -- for
    example because the handshake did not complete -- `None` is returned.
    No handshake evidence exists in that case, so the caller must hand
    the situation to the upper layer (for example by using the immediate
    :func:`verify_hostname` entry point while the connection is still
    current, or by applying its own retry / failure policy).

    Args:
        connection: A pyOpenSSL connection, or any connection-like object
            exposing ``get_peer_certificate()``.  A pyOpenSSL ``X509``
            certificate is converted to a *cryptography* certificate; a
            *cryptography* certificate is stored as-is.

        hostname: The hostname selected for this handshake.

    Returns:
        An immutable handshake identity, or `None` when the connection
        provides no peer certificate.

    .. versionadded:: 26.2.0
    """
    peer_certificate = connection.get_peer_certificate()
    if peer_certificate is None:
        return None

    to_cryptography = getattr(peer_certificate, "to_cryptography", None)
    if callable(to_cryptography):
        peer_certificate = to_cryptography()

    return HandshakeIdentity(
        hostname=hostname,
        certificate=peer_certificate,
    )


def verify_handshake_identity(
    handshake_identity: HandshakeIdentity,
) -> list[ServiceMatch]:
    r"""
    Verify a frozen :class:`HandshakeIdentity` and return its matches.

    This is the deferred counterpart of :func:`verify_hostname`: it only
    reads the captured certificate and hostname, so it is safe to call
    after the originating connection has been pooled and reused.

    Args:
        handshake_identity: The immutable identity captured at handshake
            time.

    Raises:
        service_identity.VerificationError:
            If the captured certificate is not valid for the captured
            hostname.

        service_identity.CertificateError:
            If the captured certificate contains invalid / unexpected
            data. This includes the case where the certificate contains
            no ``subjectAltName``\ s.

    .. versionadded:: 26.2.0
    """
    return handshake_identity.verify()


def verify_hostname(connection: Connection, hostname: str) -> None:
    r"""
    Verify whether the certificate of *connection* is valid for *hostname*.

    Args:
        connection: A pyOpenSSL connection object.

        hostname: The hostname that *connection* should be connected to.

    Raises:
        service_identity.VerificationError:
            If *connection* does not provide a certificate that is valid for
            *hostname*.

        service_identity.CertificateError:
            If certificate provided by *connection* contains invalid /
            unexpected data. This includes the case where the certificate
            contains no ``subjectAltName``\ s.

    .. versionchanged:: 24.1.0
        :exc:`~service_identity.CertificateError` is raised if the certificate
        contains no ``subjectAltName``\ s instead of
        :exc:`~service_identity.VerificationError`.
    """
    verify_service_identity(
        cert_patterns=extract_patterns(
            connection.get_peer_certificate()  # type:ignore[arg-type]
        ),
        obligatory_ids=[DNS_ID(hostname)],
        optional_ids=[],
    )


def verify_ip_address(connection: Connection, ip_address: str) -> None:
    r"""
    Verify whether the certificate of *connection* is valid for *ip_address*.

    Args:
        connection: A pyOpenSSL connection object.

        ip_address:
            The IP address that *connection* should be connected to. Can be an
            IPv4 or IPv6 address.

    Raises:
        service_identity.VerificationError:
            If *connection* does not provide a certificate that is valid for
            *ip_address*.

        service_identity.CertificateError:
            If the certificate chain of *connection* contains a certificate
            that contains invalid/unexpected data.

    .. versionadded:: 18.1.0

    .. versionchanged:: 24.1.0
        :exc:`~service_identity.CertificateError` is raised if the certificate
        contains no ``subjectAltName``\ s instead of
        :exc:`~service_identity.VerificationError`.
    """
    verify_service_identity(
        cert_patterns=extract_patterns(
            connection.get_peer_certificate()  # type:ignore[arg-type]
        ),
        obligatory_ids=[IPAddress_ID(ip_address)],
        optional_ids=[],
    )


def extract_patterns(cert: X509) -> Sequence[CertificatePattern]:
    """
    Extract all valid ID patterns from a certificate for service verification.

    Args:
        cert: The certificate to be dissected.

    Returns:
        List of IDs.

    .. versionchanged:: 23.1.0
       ``commonName`` is not used as a fallback anymore.
    """
    return _cryptography_extract_patterns(cert.to_cryptography())


def extract_ids(cert: X509) -> Sequence[CertificatePattern]:
    """
    Deprecated and never public API.  Use :func:`extract_patterns` instead.

    .. deprecated:: 23.1.0
    """
    warnings.warn(
        category=DeprecationWarning,
        message="`extract_ids()` is deprecated, please use `extract_patterns()`.",
        stacklevel=2,
    )
    return extract_patterns(cert)
