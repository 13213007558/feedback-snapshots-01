"""Atomic certificate/key rotation for pyOpenSSL server contexts.

A rotation manager owns the currently approved :class:`OpenSSL.SSL.Context`.
New connections are always created from that context.  A candidate pair is
fully validated on a throw-away context before it becomes the approved one,
so a rejected rotation leaves the previously approved selection usable for
new connections.  Connections created before a rotation pin their own
context and therefore finish their own handshake with the old material.
"""

from __future__ import annotations

import threading
from dataclasses import dataclass
from datetime import datetime, timezone

from cryptography.hazmat.primitives.asymmetric.rsa import (
    RSAPrivateKey,
    RSAPublicKey,
)

from OpenSSL.SSL import (
    TLS_METHOD,
    Connection,
    Context,
)
from OpenSSL.SSL import (
    Error as SSLError,
)

from .materials import CertificateMaterial


class RotationRejected(Exception):
    """Base class for candidate pairs that fail pre-rotation validation."""


class CandidateRejected(RotationRejected):
    """A candidate certificate/key pair could not be validated.

    :param stage: Where validation failed, one of :data:`STAGES`.
    :param reason: Human readable, key-free failure description.
    """

    STAGE_PUBLIC_KEY_MISMATCH = "public_key_match"
    STAGE_OPENSSL_PRIVATE_KEY_CHECK = "openssl_private_key_check"
    STAGE_CONTEXT_BUILD = "context_build"

    def __init__(self, stage: str, reason: str) -> None:
        super().__init__(f"candidate rejected at {stage}: {reason}")
        self.stage = stage
        self.reason = reason


@dataclass(frozen=True)
class RotationEvent:
    """A single, audit-friendly rotation decision."""

    sequence: int
    timestamp: str
    accepted: bool
    candidate_common_name: str
    candidate_sha256_fingerprint: str
    failure_stage: str | None
    reason: str | None
    approved_version_after: int


@dataclass(frozen=True)
class RotationResult:
    """Outcome of a :meth:`CertificateRotationManager.rotate` call."""

    accepted: bool
    failure_stage: str | None
    reason: str | None
    approved_version: int
    event: RotationEvent


@dataclass
class _ApprovedVersion:
    version: int
    material: CertificateMaterial
    context: Context
    installed_at: str


def _public_numbers_match(
    material: CertificateMaterial,
) -> bool:
    """Compare the certificate public key against the private key."""
    certificate_public = material.certificate.public_key()
    if not isinstance(certificate_public, RSAPublicKey):
        return False
    if not isinstance(material.private_key, RSAPrivateKey):
        return False
    return (
        certificate_public.public_numbers()
        == material.private_key.public_key().public_numbers()
    )


class CertificateRotationManager:
    """Serve new connections from the latest validated certificate pair.

    The manager is thread safe: :meth:`rotate` and
    :meth:`new_server_connection` take a short lock so a rotation either
    fully happens or does not happen at all from the point of view of a
    connection factory.
    """

    def __init__(
        self,
        initial: CertificateMaterial,
        *,
        method: int = TLS_METHOD,
        min_protocol_version: int | None = None,
    ) -> None:
        self._lock = threading.Lock()
        self._method = method
        self._min_protocol_version = min_protocol_version
        self._sequence = 0
        self._events: list[RotationEvent] = []
        context = self._build_context(initial)
        self._approved = _ApprovedVersion(
            version=1,
            material=initial,
            context=context,
            installed_at=_utc_now(),
        )

    @property
    def approved_version(self) -> int:
        with self._lock:
            return self._approved.version

    @property
    def approved_fingerprint(self) -> str:
        with self._lock:
            return self._approved.material.sha256_fingerprint

    @property
    def approved_material(self) -> CertificateMaterial:
        with self._lock:
            return self._approved.material

    def approved_context(self) -> Context:
        """Return the context that new connections must use."""
        with self._lock:
            return self._approved.context

    def new_server_connection(self) -> Connection:
        """Create an accept-state connection from the approved context.

        No socket is supplied, so the connection is driven through memory
        BIOs by the caller.
        """
        with self._lock:
            context = self._approved.context
        connection = Connection(context, None)
        connection.set_accept_state()
        return connection

    def rotate(self, candidate: CertificateMaterial) -> RotationResult:
        """Validate ``candidate`` and, if valid, make it the approved pair.

        On failure the currently approved pair is untouched and stays
        available to new connections.
        """
        with self._lock:
            self._sequence += 1
            sequence = self._sequence
            try:
                context = self._validate_candidate(candidate)
            except CandidateRejected as rejected:
                event = RotationEvent(
                    sequence=sequence,
                    timestamp=_utc_now(),
                    accepted=False,
                    candidate_common_name=candidate.common_name,
                    candidate_sha256_fingerprint=candidate.sha256_fingerprint,
                    failure_stage=rejected.stage,
                    reason=rejected.reason,
                    approved_version_after=self._approved.version,
                )
                self._events.append(event)
                return RotationResult(
                    accepted=False,
                    failure_stage=rejected.stage,
                    reason=rejected.reason,
                    approved_version=self._approved.version,
                    event=event,
                )

            new_version = self._approved.version + 1
            self._approved = _ApprovedVersion(
                version=new_version,
                material=candidate,
                context=context,
                installed_at=_utc_now(),
            )
            event = RotationEvent(
                sequence=sequence,
                timestamp=_utc_now(),
                accepted=True,
                candidate_common_name=candidate.common_name,
                candidate_sha256_fingerprint=candidate.sha256_fingerprint,
                failure_stage=None,
                reason=None,
                approved_version_after=new_version,
            )
            self._events.append(event)
            return RotationResult(
                accepted=True,
                failure_stage=None,
                reason=None,
                approved_version=new_version,
                event=event,
            )

    def audit_ledger(self) -> dict[str, object]:
        """Render versions and rotation decisions without private keys."""
        with self._lock:
            approved = self._approved
            events = list(self._events)
            return {
                "approved_version": approved.version,
                "approved_sha256_fingerprint": (
                    approved.material.sha256_fingerprint
                ),
                "installed_at": approved.installed_at,
                "rotation_events": [
                    {
                        "sequence": event.sequence,
                        "timestamp": event.timestamp,
                        "accepted": event.accepted,
                        "candidate_common_name": event.candidate_common_name,
                        "candidate_sha256_fingerprint": (
                            event.candidate_sha256_fingerprint
                        ),
                        "failure_stage": event.failure_stage,
                        "reason": event.reason,
                        "approved_version_after": event.approved_version_after,
                    }
                    for event in events
                ],
            }

    def _validate_candidate(
        self, candidate: CertificateMaterial
    ) -> Context:
        """Run the two-layer check on a throw-away context."""
        if not _public_numbers_match(candidate):
            raise CandidateRejected(
                CandidateRejected.STAGE_PUBLIC_KEY_MISMATCH,
                "certificate public key does not match the private key",
            )

        try:
            context = self._build_context(candidate)
        except CandidateRejected:
            raise
        except SSLError as exc:
            raise CandidateRejected(
                CandidateRejected.STAGE_CONTEXT_BUILD,
                _openssl_reason(exc),
            ) from exc

        try:
            context.check_privatekey()
        except SSLError as exc:
            raise CandidateRejected(
                CandidateRejected.STAGE_OPENSSL_PRIVATE_KEY_CHECK,
                _openssl_reason(exc),
            ) from exc
        return context

    def _build_context(self, material: CertificateMaterial) -> Context:
        """Build and check a fresh context for the given material."""
        try:
            context = Context(self._method)
            if self._min_protocol_version is not None:
                context.set_min_proto_version(
                    self._min_protocol_version
                )
            context.use_certificate(material.certificate)
            context.use_privatekey(material.private_key)
        except SSLError as exc:
            raise CandidateRejected(
                CandidateRejected.STAGE_CONTEXT_BUILD,
                _openssl_reason(exc),
            ) from exc
        return context


def _openssl_reason(error: SSLError) -> str:
    if error.args and isinstance(error.args[0], list) and error.args[0]:
        first = error.args[0][0]
        if isinstance(first, tuple) and len(first) >= 3:
            return str(first[2])
    return str(error)


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()
