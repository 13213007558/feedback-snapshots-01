"""A runnable commit contract for WebAuthn registration ceremonies.

`verify_registration_response()` proves that an authenticator produced a valid attestation.
It does not make a credential usable: the RP still owns challenge state and credential
persistence. This module keeps those phases explicit so a second browser tab, a failed
database write, or a retried request cannot turn one registration into two credentials.

The reference implementation is in-memory. A production `RegistrationStore` must provide
the same atomicity with a transaction and a unique constraint on `credential_id`:

1. A challenge starts in `issued`.
2. A successful verification moves it to `verified_pending_commit`. At this point the
   verified public-key material may be held with the challenge, but it is not a credential
   and cannot be used for authentication.
3. Committing persists the credential and moves the challenge to `committed` in one
   transaction. Repeating the same response is idempotent; a different response cannot
   reuse the challenge.
4. `CredentialStoreUnavailable` means no durable write happened. `CommitOutcomeUnknown`
   means the write may have happened but the application did not receive an acknowledgement;
   callers must retry and reconcile against the store instead of inserting blindly.
"""
import hashlib
import threading
from dataclasses import dataclass, replace
from enum import Enum
from typing import Any, Callable, Dict, List, Optional, Protocol, Union

from webauthn.authentication.verify_authentication_response import (
    VerifiedAuthentication,
    verify_authentication_response,
)
from webauthn.helpers import (
    bytes_to_base64url,
    byteslike_to_bytes,
    parse_authentication_credential_json,
    parse_registration_credential_json,
)
from webauthn.helpers.cose import COSEAlgorithmIdentifier
from webauthn.helpers.exceptions import (
    InvalidRegistrationResponse,
    WebAuthnException,
)
from webauthn.helpers.structs import (
    AttestationConveyancePreference,
    AttestationFormat,
    AuthenticationCredential,
    AuthenticatorSelectionCriteria,
    CredentialDeviceType,
    PublicKeyCredentialCreationOptions,
    PublicKeyCredentialDescriptor,
    PublicKeyCredentialHint,
    PublicKeyCredentialType,
    RegistrationCredential,
)
from webauthn.registration.generate_registration_options import (
    default_supported_pub_key_algs,
    generate_registration_options,
)
from webauthn.registration.verify_registration_response import (
    VerifiedRegistration,
    verify_registration_response,
)


class RegistrationCommitError(WebAuthnException):
    """Base class for registration commit contract failures."""


class UnknownRegistrationChallenge(RegistrationCommitError):
    """The supplied challenge was never issued by this application."""


class RegistrationChallengeConflict(RegistrationCommitError):
    """The challenge is already bound to a different registration response."""


class RegistrationNotVerified(RegistrationCommitError):
    """A credential cannot be committed before verification succeeds."""


class RegistrationCredentialConflict(RegistrationCommitError):
    """A credential ID is already stored with different registration material."""


class UnknownRegisteredCredential(RegistrationCommitError):
    """Authentication tried to use a credential that was never committed."""


class CredentialNotUsable(RegistrationCommitError):
    """A credential row exists, but its challenge did not reach the committed state."""


class CredentialStoreUnavailable(RegistrationCommitError):
    """The store failed before making a durable change. Retrying is safe."""


class CommitOutcomeUnknown(RegistrationCommitError):
    """The store may have committed, but the application did not get an acknowledgement."""


class RegistrationChallengeState(str, Enum):
    ISSUED = "issued"
    VERIFIED_PENDING_COMMIT = "verified_pending_commit"
    COMMITTED = "committed"


class RegistrationCommitStatus(str, Enum):
    VERIFIED_PENDING_COMMIT = "verified_pending_commit"
    STORAGE_UNAVAILABLE = "storage_unavailable"
    COMMITTED = "committed"
    ALREADY_COMMITTED = "already_committed"
    COMMIT_UNCONFIRMED = "commit_unconfirmed"


@dataclass(frozen=True)
class RegistrationChallenge:
    """Durable challenge state, including the policy that was issued with it."""

    challenge: bytes
    user_id: bytes
    rp_id: str
    origin: Union[str, List[str]]
    require_user_presence: bool = True
    require_user_verification: bool = False
    state: RegistrationChallengeState = RegistrationChallengeState.ISSUED
    verified: Optional[VerifiedRegistration] = None
    response_fingerprint: Optional[str] = None
    credential_id: Optional[bytes] = None


@dataclass(frozen=True)
class RegisteredCredential:
    """A credential that has been durably committed and can be used for authentication."""

    credential_id: bytes
    user_id: bytes
    credential_public_key: bytes
    sign_count: int
    aaguid: str
    fmt: AttestationFormat
    credential_type: PublicKeyCredentialType
    user_verified: bool
    credential_device_type: CredentialDeviceType
    credential_backed_up: bool
    registration_challenge: bytes
    response_fingerprint: str

    @classmethod
    def from_verified(
        cls,
        *,
        verified: VerifiedRegistration,
        user_id: bytes,
        registration_challenge: bytes,
        response_fingerprint: str,
    ) -> "RegisteredCredential":
        return cls(
            credential_id=bytes(verified.credential_id),
            user_id=bytes(user_id),
            credential_public_key=bytes(verified.credential_public_key),
            sign_count=verified.sign_count,
            aaguid=verified.aaguid,
            fmt=verified.fmt,
            credential_type=verified.credential_type,
            user_verified=verified.user_verified,
            credential_device_type=verified.credential_device_type,
            credential_backed_up=verified.credential_backed_up,
            registration_challenge=bytes(registration_challenge),
            response_fingerprint=response_fingerprint,
        )

    @property
    def credential_id_b64(self) -> str:
        return bytes_to_base64url(self.credential_id)

    def as_dict(self) -> Dict[str, Any]:
        """Readable credential material for logs, admin views, and assertions."""
        return {
            "credential_id": self.credential_id_b64,
            "user_id": bytes_to_base64url(self.user_id),
            "credential_public_key": bytes_to_base64url(self.credential_public_key),
            "sign_count": self.sign_count,
            "aaguid": self.aaguid,
            "fmt": _enum_value(self.fmt),
            "credential_type": _enum_value(self.credential_type),
            "user_verified": self.user_verified,
            "credential_device_type": _enum_value(self.credential_device_type),
            "credential_backed_up": self.credential_backed_up,
            "registration_challenge": bytes_to_base64url(self.registration_challenge),
            "response_fingerprint": self.response_fingerprint,
            "usable_for_authentication": True,
        }


@dataclass(frozen=True)
class RegistrationOutcome:
    """The observable result of verification or commit, including the true challenge state."""

    status: RegistrationCommitStatus
    challenge: bytes
    challenge_state: RegistrationChallengeState
    verified: Optional[VerifiedRegistration] = None
    credential: Optional[RegisteredCredential] = None
    detail: Optional[str] = None

    @property
    def usable_for_authentication(self) -> bool:
        # Base this on observable state, not merely on whether the application received an
        # acknowledgement. A commit that was persisted before the response was lost is usable.
        return (
            self.credential is not None
            and self.challenge_state == RegistrationChallengeState.COMMITTED
        )

    @property
    def requires_commit(self) -> bool:
        return self.status == RegistrationCommitStatus.VERIFIED_PENDING_COMMIT

    @property
    def retryable(self) -> bool:
        return self.status in (
            RegistrationCommitStatus.STORAGE_UNAVAILABLE,
            RegistrationCommitStatus.COMMIT_UNCONFIRMED,
        )

    @property
    def credential_id_b64(self) -> Optional[str]:
        return None if self.credential is None else self.credential.credential_id_b64

    def as_dict(self) -> Dict[str, Any]:
        return {
            "status": self.status.value,
            "challenge": bytes_to_base64url(self.challenge),
            "challenge_state": self.challenge_state.value,
            "credential": None if self.credential is None else self.credential.as_dict(),
            "detail": self.detail,
        }


class RegistrationStore(Protocol):
    """Persistence contract used by `RegistrationCommitService`.

    Implementations must make `commit_verified()` atomic. In a SQL-backed store this means
    one transaction that inserts the credential if absent and updates the challenge from
    `verified_pending_commit` to `committed`. The credential ID (or another unique key that
    covers user + credential) must have a unique constraint.
    """

    def create_challenge(self, challenge: RegistrationChallenge) -> None:
        ...

    def get_challenge(self, challenge: bytes) -> Optional[RegistrationChallenge]:
        ...

    def mark_verified(
        self,
        challenge: bytes,
        *,
        verified: VerifiedRegistration,
        response_fingerprint: str,
    ) -> RegistrationChallenge:
        ...

    def commit_verified(
        self,
        challenge: bytes,
        *,
        credential: RegisteredCredential,
    ) -> RegistrationCommitStatus:
        ...

    def get_credential(self, credential_id: bytes) -> Optional[RegisteredCredential]:
        ...

    def list_credentials(self, user_id: Optional[bytes] = None) -> List[RegisteredCredential]:
        ...

    def update_sign_count(self, credential_id: bytes, new_sign_count: int) -> None:
        ...


class InMemoryRegistrationStore:
    """Reference store for tests and single-process integrations.

    `before_commit` runs inside the store lock before any durable change and can raise
    `CredentialStoreUnavailable`. `after_commit` runs after both the challenge and credential
    are committed but before the call returns and can raise `CommitOutcomeUnknown` to model
    a lost application response.
    """

    def __init__(
        self,
        *,
        before_commit: Optional[Callable[[RegisteredCredential], None]] = None,
        after_commit: Optional[Callable[[RegisteredCredential], None]] = None,
    ) -> None:
        self._challenges: Dict[bytes, RegistrationChallenge] = {}
        self._credentials: Dict[bytes, RegisteredCredential] = {}
        self._lock = threading.RLock()
        self._before_commit = before_commit
        self._after_commit = after_commit

    def create_challenge(self, challenge: RegistrationChallenge) -> None:
        with self._lock:
            challenge_bytes = byteslike_to_bytes(challenge.challenge)
            if challenge_bytes in self._challenges:
                raise RegistrationChallengeConflict("Challenge has already been issued")
            self._challenges[challenge_bytes] = replace(
                challenge,
                challenge=challenge_bytes,
                user_id=bytes(challenge.user_id),
                origin=(
                    challenge.origin
                    if isinstance(challenge.origin, str)
                    else list(challenge.origin)
                ),
            )

    def get_challenge(self, challenge: bytes) -> Optional[RegistrationChallenge]:
        with self._lock:
            return self._challenges.get(byteslike_to_bytes(challenge))

    def mark_verified(
        self,
        challenge: bytes,
        *,
        verified: VerifiedRegistration,
        response_fingerprint: str,
    ) -> RegistrationChallenge:
        challenge_bytes = byteslike_to_bytes(challenge)
        with self._lock:
            record = self._challenges.get(challenge_bytes)
            if record is None:
                raise UnknownRegistrationChallenge("Challenge was not issued")
            if record.response_fingerprint is not None:
                if record.response_fingerprint != response_fingerprint:
                    raise RegistrationChallengeConflict(
                        "Challenge is bound to a different registration response"
                    )
                return record
            if record.state != RegistrationChallengeState.ISSUED:
                raise RegistrationChallengeConflict(
                    f"Challenge cannot move from {record.state.value} to verification"
                )
            updated = replace(
                record,
                state=RegistrationChallengeState.VERIFIED_PENDING_COMMIT,
                verified=verified,
                response_fingerprint=response_fingerprint,
            )
            self._challenges[challenge_bytes] = updated
            return updated

    def commit_verified(
        self,
        challenge: bytes,
        *,
        credential: RegisteredCredential,
    ) -> RegistrationCommitStatus:
        challenge_bytes = byteslike_to_bytes(challenge)
        credential_id = bytes(credential.credential_id)

        with self._lock:
            record = self._challenges.get(challenge_bytes)
            if record is None:
                raise UnknownRegistrationChallenge("Challenge was not issued")

            existing = self._credentials.get(credential_id)
            if existing is not None:
                if (
                    existing.user_id != credential.user_id
                    or existing.registration_challenge != challenge_bytes
                    or existing.response_fingerprint != credential.response_fingerprint
                ):
                    raise RegistrationCredentialConflict(
                        "Credential ID is already bound to different registration material"
                    )
                if record.state not in (
                    RegistrationChallengeState.VERIFIED_PENDING_COMMIT,
                    RegistrationChallengeState.COMMITTED,
                ):
                    raise RegistrationNotVerified(
                        "Credential exists, but its challenge never passed verification"
                    )
                self._challenges[challenge_bytes] = replace(
                    record,
                    state=RegistrationChallengeState.COMMITTED,
                    credential_id=credential_id,
                )
                return RegistrationCommitStatus.ALREADY_COMMITTED

            if record.state == RegistrationChallengeState.COMMITTED:
                raise RegistrationCredentialConflict(
                    "Challenge is committed, but its credential is missing"
                )
            if record.state != RegistrationChallengeState.VERIFIED_PENDING_COMMIT:
                raise RegistrationNotVerified(
                    "Challenge must be verified before its credential can be committed"
                )
            if record.response_fingerprint != credential.response_fingerprint:
                raise RegistrationChallengeConflict(
                    "Challenge is bound to a different registration response"
                )

            if self._before_commit is not None:
                self._before_commit(credential)

            self._credentials[credential_id] = credential
            self._challenges[challenge_bytes] = replace(
                record,
                state=RegistrationChallengeState.COMMITTED,
                credential_id=credential_id,
            )

            if self._after_commit is not None:
                self._after_commit(credential)

            return RegistrationCommitStatus.COMMITTED

    def get_credential(self, credential_id: bytes) -> Optional[RegisteredCredential]:
        with self._lock:
            return self._credentials.get(byteslike_to_bytes(credential_id))

    def list_credentials(self, user_id: Optional[bytes] = None) -> List[RegisteredCredential]:
        with self._lock:
            if user_id is None:
                return list(self._credentials.values())
            user_id_bytes = byteslike_to_bytes(user_id)
            return [
                credential
                for credential in self._credentials.values()
                if credential.user_id == user_id_bytes
            ]

    def update_sign_count(self, credential_id: bytes, new_sign_count: int) -> None:
        credential_id_bytes = byteslike_to_bytes(credential_id)
        with self._lock:
            existing = self._credentials.get(credential_id_bytes)
            if existing is None:
                raise UnknownRegisteredCredential("Credential is not committed")
            if new_sign_count > existing.sign_count:
                self._credentials[credential_id_bytes] = replace(
                    existing, sign_count=new_sign_count
                )


def _enum_value(value: Any) -> Any:
    return value.value if isinstance(value, Enum) else value


def _coerce_registration_credential(
    credential: Union[str, Dict[str, Any], RegistrationCredential],
) -> RegistrationCredential:
    if isinstance(credential, (str, dict)):
        return parse_registration_credential_json(credential)
    return credential


def _coerce_authentication_credential(
    credential: Union[str, Dict[str, Any], AuthenticationCredential],
) -> AuthenticationCredential:
    if isinstance(credential, (str, dict)):
        return parse_authentication_credential_json(credential)
    return credential


def registration_response_fingerprint(
    credential: Union[str, Dict[str, Any], RegistrationCredential],
) -> str:
    """Stable identity for the exact response delivered to the backend."""
    parsed = _coerce_registration_credential(credential)
    digest = hashlib.sha256()
    digest.update(byteslike_to_bytes(parsed.raw_id))
    digest.update(b"\x01")
    digest.update(byteslike_to_bytes(parsed.response.attestation_object))
    digest.update(b"\x01")
    digest.update(byteslike_to_bytes(parsed.response.client_data_json))
    return digest.hexdigest()


def _assert_registration_credential_shape(credential: RegistrationCredential) -> None:
    if bytes_to_base64url(credential.raw_id) != credential.id:
        raise InvalidRegistrationResponse("id and raw_id were not equivalent")
    if credential.type != PublicKeyCredentialType.PUBLIC_KEY:
        raise InvalidRegistrationResponse(
            f'Unexpected credential type "{credential.type}", expected "public-key"'
        )


class RegistrationCommitService:
    """Verify against a stored challenge, then commit the resulting credential idempotently."""

    def __init__(self, store: RegistrationStore) -> None:
        self._store = store

    @property
    def store(self) -> RegistrationStore:
        return self._store

    def begin_registration(
        self,
        *,
        rp_id: str,
        rp_name: str,
        user_id: bytes,
        user_name: str,
        origin: Union[str, List[str]],
        user_display_name: Optional[str] = None,
        challenge: Optional[bytes] = None,
        require_user_presence: bool = True,
        require_user_verification: bool = False,
        timeout: int = 60000,
        attestation: AttestationConveyancePreference = AttestationConveyancePreference.NONE,
        authenticator_selection: Optional[AuthenticatorSelectionCriteria] = None,
        exclude_credentials: Optional[List[PublicKeyCredentialDescriptor]] = None,
        hints: Optional[List[PublicKeyCredentialHint]] = None,
    ) -> PublicKeyCredentialCreationOptions:
        options = generate_registration_options(
            rp_id=rp_id,
            rp_name=rp_name,
            user_id=user_id,
            user_name=user_name,
            user_display_name=user_display_name,
            challenge=challenge,
            timeout=timeout,
            attestation=attestation,
            authenticator_selection=authenticator_selection,
            exclude_credentials=exclude_credentials,
            hints=hints,
        )
        self._store.create_challenge(
            RegistrationChallenge(
                challenge=options.challenge,
                user_id=options.user.id,
                rp_id=rp_id,
                origin=origin,
                require_user_presence=require_user_presence,
                require_user_verification=require_user_verification,
            )
        )
        return options

    def verify_registration(
        self,
        *,
        credential: Union[str, Dict[str, Any], RegistrationCredential],
        challenge: bytes,
        supported_pub_key_algs: List[COSEAlgorithmIdentifier] = default_supported_pub_key_algs,
    ) -> RegistrationOutcome:
        """Verify a response and bind its exact fingerprint to the challenge.

        This method never writes to the credential store. A successful result is
        `VERIFIED_PENDING_COMMIT`; the challenge must still be committed.
        """
        challenge_bytes = byteslike_to_bytes(challenge)
        record = self._store.get_challenge(challenge_bytes)
        if record is None:
            raise UnknownRegistrationChallenge("Registration challenge was not issued")

        parsed = _coerce_registration_credential(credential)
        _assert_registration_credential_shape(parsed)
        fingerprint = registration_response_fingerprint(parsed)

        if record.state == RegistrationChallengeState.COMMITTED:
            if record.response_fingerprint != fingerprint:
                raise RegistrationChallengeConflict(
                    "Completed challenge cannot be reused by another response"
                )
            stored = self._credential_for(record.credential_id)
            if stored is None:
                raise RegistrationCredentialConflict(
                    "Challenge is committed, but its credential is missing"
                )
            return RegistrationOutcome(
                status=RegistrationCommitStatus.ALREADY_COMMITTED,
                challenge=challenge_bytes,
                challenge_state=record.state,
                verified=record.verified,
                credential=stored,
                detail="Registration was already committed; no new credential was created",
            )

        if record.state == RegistrationChallengeState.VERIFIED_PENDING_COMMIT:
            if record.response_fingerprint != fingerprint:
                raise RegistrationChallengeConflict(
                    "Verified challenge is bound to a different response"
                )
            return RegistrationOutcome(
                status=RegistrationCommitStatus.VERIFIED_PENDING_COMMIT,
                challenge=challenge_bytes,
                challenge_state=record.state,
                verified=record.verified,
                detail="Verification succeeded; credential is not committed yet",
            )

        verified = verify_registration_response(
            credential=parsed,
            expected_challenge=challenge_bytes,
            expected_rp_id=record.rp_id,
            expected_origin=record.origin,
            require_user_presence=record.require_user_presence,
            require_user_verification=record.require_user_verification,
            supported_pub_key_algs=supported_pub_key_algs,
        )

        try:
            updated = self._store.mark_verified(
                challenge_bytes,
                verified=verified,
                response_fingerprint=fingerprint,
            )
        except CredentialStoreUnavailable as exc:
            current = self._store.get_challenge(challenge_bytes)
            return RegistrationOutcome(
                status=RegistrationCommitStatus.STORAGE_UNAVAILABLE,
                challenge=challenge_bytes,
                challenge_state=RegistrationChallengeState.ISSUED
                if current is None
                else current.state,
                verified=verified,
                detail=str(exc) or "Verification succeeded, but its state could not be stored",
            )
        except CommitOutcomeUnknown as exc:
            current = self._store.get_challenge(challenge_bytes)
            state = RegistrationChallengeState.ISSUED if current is None else current.state
            return RegistrationOutcome(
                status=RegistrationCommitStatus.COMMIT_UNCONFIRMED
                if state != RegistrationChallengeState.ISSUED
                else RegistrationCommitStatus.STORAGE_UNAVAILABLE,
                challenge=challenge_bytes,
                challenge_state=state,
                verified=verified,
                detail=str(exc) or "Verification outcome is unknown; retry to reconcile",
            )

        return RegistrationOutcome(
            status=RegistrationCommitStatus.VERIFIED_PENDING_COMMIT,
            challenge=challenge_bytes,
            challenge_state=updated.state,
            verified=verified,
            detail="Verification succeeded; credential is not committed yet",
        )

    def commit_registration(self, *, challenge: bytes) -> RegistrationOutcome:
        """Commit previously verified material with idempotent, retry-safe semantics."""
        challenge_bytes = byteslike_to_bytes(challenge)
        record = self._store.get_challenge(challenge_bytes)
        if record is None:
            raise UnknownRegistrationChallenge("Registration challenge was not issued")

        if record.state == RegistrationChallengeState.ISSUED:
            raise RegistrationNotVerified(
                "Registration challenge has not passed verification"
            )

        if record.state == RegistrationChallengeState.COMMITTED:
            stored = self._credential_for(record.credential_id)
            if stored is None:
                raise RegistrationCredentialConflict(
                    "Challenge is committed, but its credential is missing"
                )
            return RegistrationOutcome(
                status=RegistrationCommitStatus.ALREADY_COMMITTED,
                challenge=challenge_bytes,
                challenge_state=record.state,
                verified=record.verified,
                credential=stored,
                detail="Registration was already committed; no new credential was created",
            )

        if record.verified is None or record.response_fingerprint is None:
            raise RegistrationNotVerified("Challenge has no verified registration material")

        credential = RegisteredCredential.from_verified(
            verified=record.verified,
            user_id=record.user_id,
            registration_challenge=challenge_bytes,
            response_fingerprint=record.response_fingerprint,
        )

        try:
            status = self._store.commit_verified(challenge_bytes, credential=credential)
        except CredentialStoreUnavailable as exc:
            current = self._store.get_challenge(challenge_bytes)
            return RegistrationOutcome(
                status=RegistrationCommitStatus.STORAGE_UNAVAILABLE,
                challenge=challenge_bytes,
                challenge_state=(
                    record.state if current is None else current.state
                ),
                verified=record.verified,
                detail=str(exc) or "Credential store is temporarily unavailable",
            )
        except CommitOutcomeUnknown as exc:
            current = self._store.get_challenge(challenge_bytes)
            stored = self._store.get_credential(credential.credential_id)
            return RegistrationOutcome(
                status=RegistrationCommitStatus.COMMIT_UNCONFIRMED,
                challenge=challenge_bytes,
                challenge_state=(
                    record.state if current is None else current.state
                ),
                verified=record.verified,
                credential=stored,
                detail=str(exc) or "Commit outcome is unknown; retry to reconcile",
            )

        stored = self._store.get_credential(credential.credential_id)
        if stored is None:
            raise RegistrationCredentialConflict(
                "Store reported a commit, but the credential is not readable"
            )
        current = self._store.get_challenge(challenge_bytes)
        if current is None or current.state != RegistrationChallengeState.COMMITTED:
            raise RegistrationCredentialConflict(
                "Store reported a commit, but the challenge is not committed"
            )
        if status == RegistrationCommitStatus.ALREADY_COMMITTED:
            detail = "Registration was already committed; no new credential was created"
        else:
            detail = "Credential committed and is available for authentication"
        return RegistrationOutcome(
            status=status,
            challenge=challenge_bytes,
            challenge_state=current.state,
            verified=record.verified,
            credential=stored,
            detail=detail,
        )

    def submit_registration(
        self,
        *,
        credential: Union[str, Dict[str, Any], RegistrationCredential],
        challenge: bytes,
        supported_pub_key_algs: List[COSEAlgorithmIdentifier] = default_supported_pub_key_algs,
    ) -> RegistrationOutcome:
        """Convenience flow: verify, then commit. Safe to call again with the same response."""
        outcome = self.verify_registration(
            credential=credential,
            challenge=challenge,
            supported_pub_key_algs=supported_pub_key_algs,
        )
        if outcome.status == RegistrationCommitStatus.VERIFIED_PENDING_COMMIT:
            return self.commit_registration(challenge=challenge)
        return outcome

    def _credential_for(
        self, credential_id: Optional[bytes]
    ) -> Optional[RegisteredCredential]:
        return None if credential_id is None else self._store.get_credential(credential_id)

    def challenge_state(self, *, challenge: bytes) -> RegistrationChallengeState:
        challenge_bytes = byteslike_to_bytes(challenge)
        record = self._store.get_challenge(challenge_bytes)
        if record is None:
            raise UnknownRegistrationChallenge("Registration challenge was not issued")
        return record.state

    def list_credentials(self, *, user_id: Optional[bytes] = None) -> List[RegisteredCredential]:
        return self._store.list_credentials(user_id)


def authenticate_registered_credential(
    *,
    store: RegistrationStore,
    credential: Union[str, Dict[str, Any], AuthenticationCredential],
    expected_challenge: bytes,
    expected_rp_id: str,
    expected_origin: Union[str, List[str]],
    require_user_verification: bool = False,
) -> VerifiedAuthentication:
    """Authenticate only after both the credential row and its challenge are committed."""
    parsed = _coerce_authentication_credential(credential)
    credential_id = byteslike_to_bytes(parsed.raw_id)
    stored = store.get_credential(credential_id)
    if stored is None:
        raise UnknownRegisteredCredential(
            "Credential is not in the committed credential store"
        )

    challenge_record = store.get_challenge(stored.registration_challenge)
    if (
        challenge_record is None
        or challenge_record.state != RegistrationChallengeState.COMMITTED
        or challenge_record.credential_id != credential_id
    ):
        raise CredentialNotUsable(
            "Credential row exists, but its registration challenge is not committed"
        )

    verification = verify_authentication_response(
        credential=parsed,
        expected_challenge=byteslike_to_bytes(expected_challenge),
        expected_rp_id=expected_rp_id,
        expected_origin=expected_origin,
        credential_public_key=stored.credential_public_key,
        credential_current_sign_count=stored.sign_count,
        require_user_verification=require_user_verification,
    )
    store.update_sign_count(credential_id, verification.new_sign_count)
    return verification
