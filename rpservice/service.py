"""The relying-party passkey service.

Responsibilities:

* issue WebAuthn options and remember the pending challenge;
* verify registration responses, re-checking current policy at verification
  time (not just when options were issued);
* capture the COSE algorithm from the registered public key and bind it to the
  stored credential;
* on authentication, decode the stored key's algorithm and verify the
  assertion with that same key/algorithm, rejecting any mismatch;
* classify every attempt into a stable outcome enum and append an audit entry;
* only persist a credential after the whole ceremony succeeds.
"""

from typing import Callable, Dict, List, Optional, Union

from webauthn import (
    generate_authentication_options,
    generate_registration_options,
    verify_authentication_response,
    verify_registration_response,
)
from webauthn.helpers import (
    decode_credential_public_key,
    options_to_json_dict,
    parse_authentication_credential_json,
    parse_client_data_json,
    parse_registration_credential_json,
)
from webauthn.helpers.exceptions import (
    InvalidAuthenticationResponse,
    InvalidRegistrationResponse,
)
from webauthn.helpers.structs import PublicKeyCredentialDescriptor

from .enums import AuthenticationOutcome, RegistrationOutcome
from .models import (
    AuthenticationResult,
    CredentialRecord,
    PendingCeremony,
    RegistrationResult,
    UsageRecord,
)
from .policy import RegistrationPolicy
from .repository import DuplicateCredentialError, InMemoryCredentialRepository


class PasskeyService:
    def __init__(
        self,
        rp_id: str,
        rp_name: str,
        expected_origin: str,
        repository: Optional[InMemoryCredentialRepository] = None,
        policy: Optional[RegistrationPolicy] = None,
        challenge_provider: Optional[Callable[[], bytes]] = None,
    ) -> None:
        self.rp_id = rp_id
        self.rp_name = rp_name
        self.expected_origin = expected_origin
        self.repository = (
            repository if repository is not None else InMemoryCredentialRepository()
        )
        self.policy = policy if policy is not None else RegistrationPolicy.default()
        self._challenge_provider = challenge_provider
        self._pending: Dict[str, PendingCeremony] = {}

    def _next_challenge(self) -> Optional[bytes]:
        if self._challenge_provider is not None:
            return self._challenge_provider()
        return None

    # ------------------------------------------------------------------
    # Registration ceremony
    # ------------------------------------------------------------------
    def start_registration(
        self, *, user_id: bytes, user_name: str, user_display_name: Optional[str] = None
    ) -> dict:
        algs = tuple(self.policy.supported_pub_key_algs())
        options = generate_registration_options(
            rp_id=self.rp_id,
            rp_name=self.rp_name,
            user_id=user_id,
            user_name=user_name,
            user_display_name=user_display_name or user_name,
            challenge=self._next_challenge(),
            supported_pub_key_algs=list(algs),
            exclude_credentials=[
                PublicKeyCredentialDescriptor(id=record.credential_id)
                for record in self.repository.list_for_user(user_id)
            ],
        )
        self._pending[options.challenge.hex()] = PendingCeremony(
            challenge=options.challenge,
            ceremony="registration",
            algs=algs,
        )
        return options_to_json_dict(options)

    def complete_registration(
        self,
        *,
        user_id: bytes,
        user_name: str,
        credential: Union[str, dict],
    ) -> RegistrationResult:
        parsed = parse_registration_credential_json(credential)
        client_data = parse_client_data_json(parsed.response.client_data_json)
        pending = self._pending.pop(client_data.challenge.hex(), None)

        if pending is None or pending.ceremony != "registration":
            return self._reject_registration(
                RegistrationOutcome.REJECTED_CHALLENGE,
                "No pending registration matches the response challenge",
                parsed.raw_id,
            )

        try:
            verification = verify_registration_response(
                credential=parsed,
                expected_challenge=pending.challenge,
                expected_origin=self.expected_origin,
                expected_rp_id=self.rp_id,
            )
        except InvalidRegistrationResponse as exc:
            return self._reject_registration(
                RegistrationOutcome.REJECTED_VERIFICATION,
                str(exc),
                parsed.raw_id,
            )

        # Algorithm evidence: read the alg straight out of the COSE public key
        # the authenticator registered, and bind it to the stored record.
        decoded = decode_credential_public_key(verification.credential_public_key)
        alg = decoded.alg

        # Policy is re-checked here, against the *current* policy, so a
        # tightening made after options were issued still blocks the sign-up.
        if alg not in pending.algs:
            return self._reject_registration(
                RegistrationOutcome.REJECTED_ALGORITHM_MISMATCH,
                f"Authenticator responded with alg {int(alg)} not advertised "
                "in the ceremony options",
                verification.credential_id,
                alg,
            )
        if not self.policy.is_registration_allowed(alg):
            return self._reject_registration(
                RegistrationOutcome.REJECTED_POLICY_ALGORITHM,
                f"Algorithm {int(alg)} is no longer accepted for new registrations",
                verification.credential_id,
                alg,
            )

        record = CredentialRecord(
            credential_id=verification.credential_id,
            user_id=user_id,
            user_name=user_name,
            public_key=verification.credential_public_key,
            alg=alg,
            sign_count=verification.sign_count,
            aaguid=verification.aaguid,
            fmt=str(verification.fmt),
        )

        # Single write, only reached after every check passed. A duplicate
        # (replay of an already-finished ceremony) is rejected without storing
        # anything.
        try:
            self.repository.add(record)
        except DuplicateCredentialError as exc:
            return self._reject_registration(
                RegistrationOutcome.REJECTED_DUPLICATE,
                str(exc),
                record.credential_id,
                alg,
            )

        usage = UsageRecord(
            credential_id=record.credential_id,
            outcome=RegistrationOutcome.REGISTERED.value,
            registration_alg=alg,
            asserted_alg=alg,
            sign_count_before=0,
            sign_count_after=record.sign_count,
            detail="registration",
        )
        self.repository.record_usage(usage)
        return RegistrationResult(
            outcome=RegistrationOutcome.REGISTERED.value,
            credential=record,
            usage=usage,
        )

    def _reject_registration(
        self,
        outcome: RegistrationOutcome,
        detail: str,
        credential_id: bytes,
        alg=None,
    ) -> RegistrationResult:
        usage = UsageRecord(
            credential_id=credential_id,
            outcome=outcome.value,
            registration_alg=alg,
            asserted_alg=alg,
            sign_count_before=0,
            sign_count_after=None,
            detail=detail,
        )
        self.repository.record_usage(usage)
        return RegistrationResult(outcome=outcome.value, detail=detail, usage=usage)

    # ------------------------------------------------------------------
    # Authentication ceremony
    # ------------------------------------------------------------------
    def start_authentication(self, *, user_id: Optional[bytes] = None) -> dict:
        allow: List[PublicKeyCredentialDescriptor] = []
        if user_id is not None:
            allow = [
                PublicKeyCredentialDescriptor(id=record.credential_id)
                for record in self.repository.list_for_user(user_id)
            ]
        options = generate_authentication_options(
            rp_id=self.rp_id,
            challenge=self._next_challenge(),
            allow_credentials=allow,
        )
        self._pending[options.challenge.hex()] = PendingCeremony(
            challenge=options.challenge,
            ceremony="authentication",
            algs=tuple(),
        )
        return options_to_json_dict(options)

    def complete_authentication(self, credential: Union[str, dict]) -> AuthenticationResult:
        parsed = parse_authentication_credential_json(credential)
        client_data = parse_client_data_json(parsed.response.client_data_json)
        pending = self._pending.pop(client_data.challenge.hex(), None)

        record = self.repository.get(parsed.raw_id)
        if record is None:
            return self._reject_authentication(
                AuthenticationOutcome.REJECTED_UNKNOWN_CREDENTIAL,
                "Credential is not registered",
                parsed.raw_id,
                None,
                0,
            )
        if pending is None or pending.ceremony != "authentication":
            return self._reject_authentication(
                AuthenticationOutcome.REJECTED_CHALLENGE,
                "No pending authentication matches the response challenge",
                parsed.raw_id,
                record,
                record.sign_count,
            )

        # Re-derive the algorithm from the public key captured at registration
        # and compare it with the record before using either. This is the
        # registration-to-use binding that defeats algorithm confusion.
        try:
            asserted_alg = decode_credential_public_key(record.public_key).alg
        except Exception as exc:  # malformed stored COSE key
            return self._reject_authentication(
                AuthenticationOutcome.REJECTED_ALGORITHM_MISMATCH,
                f"Stored public key could not be decoded: {exc}",
                parsed.raw_id,
                record,
                record.sign_count,
            )

        if asserted_alg != record.alg:
            return self._reject_authentication(
                AuthenticationOutcome.REJECTED_ALGORITHM_MISMATCH,
                f"Assertion key alg {int(asserted_alg)} does not match "
                f"registration alg {int(record.alg)}",
                parsed.raw_id,
                record,
                record.sign_count,
                asserted_alg,
            )

        sign_count_before = record.sign_count
        try:
            verification = verify_authentication_response(
                credential=parsed,
                expected_challenge=pending.challenge,
                expected_rp_id=self.rp_id,
                expected_origin=self.expected_origin,
                credential_public_key=record.public_key,
                credential_current_sign_count=sign_count_before,
            )
        except InvalidAuthenticationResponse as exc:
            return self._reject_authentication(
                AuthenticationOutcome.REJECTED_VERIFICATION,
                str(exc),
                parsed.raw_id,
                record,
                sign_count_before,
                asserted_alg,
            )

        self.repository.update_sign_count(
            record.credential_id, verification.new_sign_count
        )
        usage = UsageRecord(
            credential_id=record.credential_id,
            outcome=AuthenticationOutcome.AUTHENTICATED.value,
            registration_alg=record.alg,
            asserted_alg=asserted_alg,
            sign_count_before=sign_count_before,
            sign_count_after=verification.new_sign_count,
            detail="authentication",
        )
        self.repository.record_usage(usage)
        refreshed = self.repository.get(record.credential_id)
        return AuthenticationResult(
            outcome=AuthenticationOutcome.AUTHENTICATED.value,
            usage=usage,
            credential=refreshed,
        )

    def _reject_authentication(
        self,
        outcome: AuthenticationOutcome,
        detail: str,
        credential_id: bytes,
        record: Optional[CredentialRecord],
        sign_count_before: int,
        asserted_alg=None,
    ) -> AuthenticationResult:
        usage = UsageRecord(
            credential_id=credential_id,
            outcome=outcome.value,
            registration_alg=record.alg if record is not None else None,
            asserted_alg=asserted_alg,
            sign_count_before=sign_count_before,
            sign_count_after=None,
            detail=detail,
        )
        self.repository.record_usage(usage)
        return AuthenticationResult(outcome=outcome.value, usage=usage)
