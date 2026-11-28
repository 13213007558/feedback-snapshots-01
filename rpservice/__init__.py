"""Relying-party service layered on top of py_webauthn.

The service ties the algorithm evidence captured at registration to the
material presented on every later authentication, enforces a mutable
registration policy that can phase a credential algorithm out, and only ever
persists a credential once the whole registration ceremony has succeeded.
"""

from .enums import (
    AuthenticationOutcome,
    RegistrationOutcome,
)
from .models import CredentialRecord, PendingCeremony, UsageRecord
from .policy import RegistrationPolicy
from .repository import InMemoryCredentialRepository
from .service import PasskeyService

__all__ = [
    "AuthenticationOutcome",
    "RegistrationOutcome",
    "CredentialRecord",
    "PendingCeremony",
    "UsageRecord",
    "RegistrationPolicy",
    "InMemoryCredentialRepository",
    "PasskeyService",
]
