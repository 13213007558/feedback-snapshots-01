from dataclasses import dataclass
from typing import Dict, List, Literal, Optional

from webauthn import (
    generate_authentication_options,
    verify_authentication_response,
    options_to_json,
    base64url_to_bytes,
)
from webauthn.helpers.parse_authentication_credential_json import (
    parse_authentication_credential_json,
)
from webauthn.helpers.structs import (
    PublicKeyCredentialDescriptor,
    UserVerificationRequirement,
)

################
#
# Example of wiring issuance options, the local credential registry, and login
# verification to a single source of truth, so that a credential revoked
# mid-ceremony (options already issued, response arrives after revocation)
# produces a stable result.
#
# Scenario: an employee has two registered credentials. One is lost and an
# admin revokes it. The other must keep working, a login completed before the
# revocation stays valid, and any new attempt with the revoked credential is
# deterministically denied.
#
################

RP_ID = "localhost"
ORIGIN = "http://localhost:5000"


@dataclass
class StoredCredential:
    """A credential registered locally for a user."""

    id: bytes
    public_key: bytes
    sign_count: int
    revoked: bool = False


class CredentialRegistry:
    """The local record of registered credentials.

    Both option issuance and login verification read from this registry, so a
    revocation takes effect everywhere at once.
    """

    def __init__(self) -> None:
        self._credentials: Dict[bytes, StoredCredential] = {}

    def register(self, credential: StoredCredential) -> None:
        self._credentials[credential.id] = credential

    def revoke(self, credential_id: bytes) -> None:
        self._credentials[credential_id].revoked = True

    def active_descriptors(self) -> List[PublicKeyCredentialDescriptor]:
        return [
            PublicKeyCredentialDescriptor(id=cred.id)
            for cred in self._credentials.values()
            if not cred.revoked
        ]

    def find_active(self, credential_id: bytes) -> Optional[StoredCredential]:
        cred = self._credentials.get(credential_id)
        if cred is None or cred.revoked:
            return None
        return cred


@dataclass
class LoginOutcome:
    """The stable result of a login attempt, whether it succeeds or not."""

    status: Literal["authenticated", "denied"]
    reason: str
    session_id: Optional[str] = None


class SessionStore:
    """Sessions created by completed logins. A later revocation of some other
    credential does not invalidate sessions that already completed."""

    def __init__(self) -> None:
        self._sessions: Dict[str, str] = {}
        self._next_id = 0

    def create(self, credential_id: bytes) -> str:
        self._next_id += 1
        session_id = f"session-{self._next_id}"
        self._sessions[session_id] = credential_id.hex()
        return session_id

    def is_valid(self, session_id: str) -> bool:
        return session_id in self._sessions


registry = CredentialRegistry()
sessions = SessionStore()

# The employee's two registered credentials
credential_laptop = StoredCredential(
    id=base64url_to_bytes("ZoIKP1JQvKdrYj1bTUPJ2eTUsbLeFkv-X5xJQNr4k6s"),
    public_key=base64url_to_bytes(
        "pAEDAzkBACBZAQDfV20epzvQP-HtcdDpX-cGzdOxy73WQEvsU7Dnr9UWJophEfpngouvgnRLXaEUn_d8HGkp_HIx8rrpkx4BVs6X_B6ZjhLlezjIdJbLbVeb92BaEsmNn1HW2N9Xj2QM8cH-yx28_vCjf82ahQ9gyAr552Bn96G22n8jqFRQKdVpO-f-bvpvaP3IQ9F5LCX7CUaxptgbog1SFO6FI6ob5SlVVB00lVXsaYg8cIDZxCkkENkGiFPgwEaZ7995SCbiyCpUJbMqToLMgojPkAhWeyktu7TlK6UBWdJMHc3FPAIs0lH_2_2hKS-mGI1uZAFVAfW1X-mzKL0czUm2P1UlUox7IUMBAAE"
    ),
    sign_count=0,
)
credential_phone = StoredCredential(
    id=base64url_to_bytes("LG5YAVN0cmFjay1rZXktMDAy"),
    public_key=b"placeholder-public-key-for-phone",
    sign_count=0,
)
registry.register(credential_laptop)
registry.register(credential_phone)


def begin_login(challenge: bytes) -> str:
    """Issue authentication options from the registry's active credentials."""
    options = generate_authentication_options(
        rp_id=RP_ID,
        challenge=challenge,
        allow_credentials=registry.active_descriptors(),
        user_verification=UserVerificationRequirement.REQUIRED,
    )
    return options_to_json(options)


def complete_login(credential_json: str, challenge: bytes) -> LoginOutcome:
    """Verify a login attempt against the registry as it is *right now*.

    The credential is re-checked at verification time, so a credential revoked
    after options were issued is denied deterministically, no matter how
    well-formed its response is.
    """
    credential = parse_authentication_credential_json(credential_json)
    stored = registry.find_active(credential.raw_id)
    if stored is None:
        return LoginOutcome(status="denied", reason="credential_revoked_or_unknown")

    verification = verify_authentication_response(
        credential=credential,
        expected_challenge=challenge,
        expected_rp_id=RP_ID,
        expected_origin=ORIGIN,
        credential_public_key=stored.public_key,
        credential_current_sign_count=stored.sign_count,
        require_user_verification=True,
    )
    stored.sign_count = verification.new_sign_count
    return LoginOutcome(
        status="authenticated",
        reason="ok",
        session_id=sessions.create(stored.id),
    )


################
#
# Acceptance walkthrough
#
################

# A normal test response payload for the laptop credential
laptop_response = """{
    "id": "ZoIKP1JQvKdrYj1bTUPJ2eTUsbLeFkv-X5xJQNr4k6s",
    "rawId": "ZoIKP1JQvKdrYj1bTUPJ2eTUsbLeFkv-X5xJQNr4k6s",
    "response": {
        "authenticatorData": "SZYN5YgOjGh0NBcPZHZgW4_krrmihjLHmVzzuoMdl2MFAAAAAQ",
        "clientDataJSON": "eyJ0eXBlIjoid2ViYXV0aG4uZ2V0IiwiY2hhbGxlbmdlIjoiaVBtQWkxUHAxWEw2b0FncTNQV1p0WlBuWmExekZVRG9HYmFRMF9LdlZHMWxGMnMzUnRfM280dVN6Y2N5MHRtY1RJcFRUVDRCVTFULUk0bWFhdm5kalEiLCJvcmlnaW4iOiJodHRwOi8vbG9jYWxob3N0OjUwMDAiLCJjcm9zc09yaWdpbiI6ZmFsc2V9",
        "signature": "iOHKX3erU5_OYP_r_9HLZ-CexCE4bQRrxM8WmuoKTDdhAnZSeTP0sjECjvjfeS8MJzN1ArmvV0H0C3yy_FdRFfcpUPZzdZ7bBcmPh1XPdxRwY747OrIzcTLTFQUPdn1U-izCZtP_78VGw9pCpdMsv4CUzZdJbEcRtQuRS03qUjqDaovoJhOqEBmxJn9Wu8tBi_Qx7A33RbYjlfyLm_EDqimzDZhyietyop6XUcpKarKqVH0M6mMrM5zTjp8xf3W7odFCadXEJg-ERZqFM0-9Uup6kJNLbr6C5J4NDYmSm3HCSA6lp2iEiMPKU8Ii7QZ61kybXLxsX4w4Dm3fOLjmDw",
        "userHandle": "T1RWa1l6VXdPRFV0WW1NNVlTMDBOVEkxTFRnd056Z3RabVZpWVdZNFpEVm1ZMk5p"
    },
    "type": "public-key",
    "authenticatorAttachment": "cross-platform",
    "clientExtensionResults": {}
}"""

challenge = base64url_to_bytes(
    "iPmAi1Pp1XL6oAgq3PWZtZPnZa1zFUDoGbaQ0_KvVG1lF2s3Rt_3o4uSzccy0tmcTIpTTT4BU1T-I4maavndjQ"
)

# 1. Options are issued while both credentials are active
print("\n[Authentication Options - Both credentials allowed]")
print(begin_login(challenge))

# 2. The employee logs in with the laptop credential; a session is established
login_before_revocation = complete_login(laptop_response, challenge)
print("\n[Login before revocation - laptop]")
print(login_before_revocation)
assert login_before_revocation.status == "authenticated"

# 3. The phone is lost; the admin revokes that credential
registry.revoke(credential_phone.id)

# 4. Newly issued options only offer the remaining credential
print("\n[Authentication Options - After revocation]")
print(begin_login(challenge))

# 5. A new attempt arrives for the revoked phone credential. Even though the
# response is well-formed, the registry no longer lists it as active, so the
# outcome is a stable denial.
phone_response = laptop_response.replace(
    "ZoIKP1JQvKdrYj1bTUPJ2eTUsbLeFkv-X5xJQNr4k6s",
    "LG5YAVN0cmFjay1rZXktMDAy",
)
login_after_revocation = complete_login(phone_response, challenge)
print("\n[Login after revocation - revoked phone]")
print(login_after_revocation)
assert login_after_revocation.status == "denied"
assert login_after_revocation.reason == "credential_revoked_or_unknown"
assert login_after_revocation.session_id is None

# 6. The session from the completed login is untouched by the revocation, and
# is clearly distinct from the denied new attempt
print("\n[Existing session vs new attempt]")
print(f"completed login session still valid: {sessions.is_valid(login_before_revocation.session_id)}")
print(f"new attempt produced a session: {login_after_revocation.session_id is not None}")
assert sessions.is_valid(login_before_revocation.session_id)
