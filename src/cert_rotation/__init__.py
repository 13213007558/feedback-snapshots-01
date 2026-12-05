"""Certificate and private key rotation helpers on top of pyOpenSSL.

The package implements an
:class:`~cert_rotation.manager.CertificateRotationManager` that keeps an
approved :class:`OpenSSL.SSL.Context` and rotates the certificate/key pair
only after a candidate has been validated.  Existing
:class:`OpenSSL.SSL.Connection` objects keep the context they were created
with, so rotation affects new connections only.
"""

from .manager import (
    CandidateRejected,
    CertificateRotationManager,
    RotationEvent,
    RotationRejected,
    RotationResult,
)
from .memory import (
    HandshakeOutcome,
    ShutdownOutcome,
    run_memory_handshake,
    shutdown_in_memory,
)

__all__ = [
    "CandidateRejected",
    "CertificateRotationManager",
    "RotationEvent",
    "RotationRejected",
    "RotationResult",
    "HandshakeOutcome",
    "ShutdownOutcome",
    "run_memory_handshake",
    "shutdown_in_memory",
]
