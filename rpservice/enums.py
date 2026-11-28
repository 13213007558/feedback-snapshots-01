"""Outcome classifications returned by the relying-party service.

The values are stable strings so callers (HTTP layer, audit log, tests) can
branch on them without importing library internals.
"""

from enum import Enum


class RegistrationOutcome(str, Enum):
    """Result of a full registration (options issuance + response check)."""

    REGISTERED = "registered"
    REJECTED_POLICY_ALGORITHM = "rejected_policy_algorithm"
    REJECTED_ALGORITHM_MISMATCH = "rejected_algorithm_mismatch"
    REJECTED_CHALLENGE = "rejected_challenge"
    REJECTED_VERIFICATION = "rejected_verification"
    REJECTED_DUPLICATE = "rejected_duplicate"


class AuthenticationOutcome(str, Enum):
    """Result of an authentication attempt for a known or unknown credential."""

    AUTHENTICATED = "authenticated"
    REJECTED_UNKNOWN_CREDENTIAL = "rejected_unknown_credential"
    REJECTED_ALGORITHM_MISMATCH = "rejected_algorithm_mismatch"
    REJECTED_CHALLENGE = "rejected_challenge"
    REJECTED_VERIFICATION = "rejected_verification"
