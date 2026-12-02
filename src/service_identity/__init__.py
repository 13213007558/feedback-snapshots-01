"""
Verify service identities.
"""

from . import cryptography, hazmat, pyopenssl
from .exceptions import (
    CertificateError,
    SubjectAltNameWarning,
    VerificationError,
)
from .pyopenssl import (
    HandshakeIdentity,
    capture_handshake_identity,
    verify_handshake_identity,
)


__title__ = "service-identity"

__author__ = "Hynek Schlawack"

__license__ = "MIT"
__copyright__ = "Copyright (c) 2014 " + __author__


__all__ = [
    "CertificateError",
    "HandshakeIdentity",
    "SubjectAltNameWarning",
    "VerificationError",
    "capture_handshake_identity",
    "cryptography",
    "hazmat",
    "pyopenssl",
    "verify_handshake_identity",
]


def __getattr__(name: str) -> str:
    if name != "__version__":
        msg = f"module {__name__} has no attribute {name}"
        raise AttributeError(msg)

    from importlib.metadata import version  # noqa: PLC0415

    return version("service-identity")
