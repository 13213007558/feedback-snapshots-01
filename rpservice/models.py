"""Data persisted (or held between ceremony steps) by the relying party."""

from dataclasses import dataclass, field
from typing import Optional

from webauthn.helpers.cose import COSEAlgorithmIdentifier


@dataclass(frozen=True)
class PendingCeremony:
    """State held between issuing options and receiving the response.

    The challenge proves the response belongs to this ceremony; ``algs`` is the
    snapshot of algorithms that were advertised when options were generated so
    that policy changes mid-ceremony can be detected rather than silently
    grandfathered.
    """

    challenge: bytes
    ceremony: str
    algs: tuple[COSEAlgorithmIdentifier, ...]


@dataclass
class CredentialRecord:
    """A registered credential and the algorithm evidence captured at sign-up.

    ``public_key`` is the CBOR-encoded COSE public key returned by py_webauthn
    and ``alg`` is the COSE algorithm identifier decoded out of that same key.
    The two are stored together so an assertion can only ever be verified with
    the algorithm the authenticator committed to at registration.
    """

    credential_id: bytes
    user_id: bytes
    user_name: str
    public_key: bytes
    alg: COSEAlgorithmIdentifier
    sign_count: int = 0
    aaguid: str = ""
    fmt: str = ""
    revoked: bool = False
    usage_count: int = 0


@dataclass(frozen=True)
class UsageRecord:
    """One authentication attempt, linking presented material to registration."""

    credential_id: bytes
    outcome: str
    registration_alg: Optional[COSEAlgorithmIdentifier]
    asserted_alg: Optional[COSEAlgorithmIdentifier]
    sign_count_before: int
    sign_count_after: Optional[int]
    detail: str = ""


@dataclass
class RegistrationResult:
    """Return type for a registration attempt."""

    outcome: str
    credential: Optional[CredentialRecord] = None
    detail: str = ""
    usage: Optional[UsageRecord] = field(default=None)


@dataclass
class AuthenticationResult:
    """Return type for an authentication attempt."""

    outcome: str
    usage: UsageRecord
    credential: Optional[CredentialRecord] = None
