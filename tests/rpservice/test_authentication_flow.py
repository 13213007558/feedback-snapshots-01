import copy
from unittest import TestCase

from webauthn.helpers import decode_credential_public_key
from webauthn.helpers.cose import COSEAlgorithmIdentifier

from rpservice import (
    AuthenticationOutcome,
    InMemoryCredentialRepository,
    PasskeyService,
    RegistrationOutcome,
)
from rpservice.models import CredentialRecord

from . import test_vectors as tv
from ._helpers import challenge_from_options


USER_ID = b"user-123"
USER_NAME = "alice@example.com"


def seed_record(credential_id, public_key, sign_count, user_id=USER_ID):
    alg = decode_credential_public_key(public_key).alg
    return CredentialRecord(
        credential_id=credential_id,
        user_id=user_id,
        user_name=USER_NAME,
        public_key=public_key,
        alg=alg,
        sign_count=sign_count,
    )


class AuthenticationFlowTest(TestCase):
    def setUp(self) -> None:
        self.repo = InMemoryCredentialRepository()
        self.service = PasskeyService(
            rp_id=tv.RP_ID,
            rp_name="Example Co",
            expected_origin=tv.ORIGIN,
            repository=self.repo,
        )

    def _register_legacy_rsa(self):
        # A credential registered earlier, while RS256 was still allowed.
        self.service._challenge_provider = lambda: tv.RSA_REG_CHALLENGE
        self.service.start_registration(user_id=USER_ID, user_name=USER_NAME)
        result = self.service.complete_registration(
            user_id=USER_ID, user_name=USER_NAME, credential=tv.RSA_REGISTRATION
        )
        self.assertEqual(result.outcome, RegistrationOutcome.REGISTERED.value)
        return result.credential

    def test_legacy_rsa_credential_still_authenticates_after_phaseout(self):
        record = self._register_legacy_rsa()

        # New RS256 registrations are now blocked, but the existing one works.
        self.service.policy.disallow(
            COSEAlgorithmIdentifier.RSASSA_PKCS1_v1_5_SHA_256
        )

        self.service._challenge_provider = lambda: tv.RSA_AUTH_CHALLENGE
        options = self.service.start_authentication(user_id=USER_ID)
        self.assertEqual(challenge_from_options(options), tv.RSA_AUTH_CHALLENGE)
        self.assertTrue(options["allowCredentials"])

        result = self.service.complete_authentication(tv.RSA_ASSERTION)

        self.assertEqual(result.outcome, AuthenticationOutcome.AUTHENTICATED.value)
        # Sign counter advanced 0 -> 1 and persisted on the historical record.
        self.assertEqual(result.usage.sign_count_before, 0)
        self.assertEqual(result.usage.sign_count_after, 1)
        self.assertEqual(self.repo.get(record.credential_id).sign_count, 1)
        self.assertEqual(self.repo.get(record.credential_id).usage_count, 1)
        # Usage record binds presented material to the registration-time alg.
        self.assertEqual(result.usage.registration_alg, record.alg)
        self.assertEqual(result.usage.asserted_alg, record.alg)

    def test_registered_es256_credential_authenticates_with_bound_algorithm(self):
        record = seed_record(
            tv.EC2_ASSERTION_CREDENTIAL_ID, tv.EC2_ASSERTION_PUBLIC_KEY, 77
        )
        self.repo.add(record)

        self.service._challenge_provider = lambda: tv.EC2_AUTH_CHALLENGE
        self.service.start_authentication(user_id=USER_ID)
        result = self.service.complete_authentication(tv.EC2_ASSERTION)

        self.assertEqual(result.outcome, AuthenticationOutcome.AUTHENTICATED.value)
        self.assertEqual(result.usage.sign_count_before, 77)
        self.assertEqual(result.usage.sign_count_after, 78)
        self.assertEqual(
            result.usage.registration_alg,
            COSEAlgorithmIdentifier.ECDSA_SHA_256,
        )
        self.assertEqual(self.repo.get(record.credential_id).sign_count, 78)

    def test_usage_history_captures_every_real_attempt(self):
        self._register_legacy_rsa()
        self.service._challenge_provider = lambda: tv.RSA_AUTH_CHALLENGE
        self.service.start_authentication(user_id=USER_ID)
        self.service.complete_authentication(tv.RSA_ASSERTION)

        history = self.repo.usage_history()
        outcomes = [entry.outcome for entry in history]
        self.assertEqual(
            outcomes,
            [
                RegistrationOutcome.REGISTERED.value,
                AuthenticationOutcome.AUTHENTICATED.value,
            ],
        )
        auth_entry = history[-1]
        self.assertEqual(auth_entry.credential_id, tv.RSA_CREDENTIAL_ID)
        self.assertEqual(auth_entry.detail, "authentication")

    def test_unknown_credential_is_classified_and_rejected(self):
        self.service._challenge_provider = lambda: tv.EC2_AUTH_CHALLENGE
        self.service.start_authentication()
        result = self.service.complete_authentication(tv.EC2_ASSERTION)
        self.assertEqual(
            result.outcome,
            AuthenticationOutcome.REJECTED_UNKNOWN_CREDENTIAL.value,
        )
        self.assertIsNone(result.credential)
        self.assertEqual(
            self.repo.usage_history()[0].outcome,
            AuthenticationOutcome.REJECTED_UNKNOWN_CREDENTIAL.value,
        )

    def test_algorithm_binding_mismatch_is_rejected(self):
        # Simulate a corrupted/tampered record whose stored alg disagrees with
        # the actual COSE public key: the service refuses before verifying.
        record = seed_record(
            tv.EC2_ASSERTION_CREDENTIAL_ID, tv.EC2_ASSERTION_PUBLIC_KEY, 77
        )
        record.alg = COSEAlgorithmIdentifier.RSASSA_PKCS1_v1_5_SHA_256
        self.repo.add(record)

        self.service._challenge_provider = lambda: tv.EC2_AUTH_CHALLENGE
        self.service.start_authentication()
        result = self.service.complete_authentication(tv.EC2_ASSERTION)
        self.assertEqual(
            result.outcome,
            AuthenticationOutcome.REJECTED_ALGORITHM_MISMATCH.value,
        )
        # Counter untouched on failure.
        self.assertEqual(self.repo.get(record.credential_id).sign_count, 77)

    def test_bad_signature_is_rejected_as_verification_failure(self):
        record = seed_record(
            tv.EC2_ASSERTION_CREDENTIAL_ID, tv.EC2_ASSERTION_PUBLIC_KEY, 77
        )
        self.repo.add(record)

        self.service._challenge_provider = lambda: tv.EC2_AUTH_CHALLENGE
        self.service.start_authentication()
        tampered = copy.deepcopy(tv.EC2_ASSERTION)
        tampered["response"]["signature"] = "AA" + tampered["response"]["signature"][2:]
        result = self.service.complete_authentication(tampered)
        self.assertEqual(
            result.outcome,
            AuthenticationOutcome.REJECTED_VERIFICATION.value,
        )
        self.assertEqual(self.repo.get(record.credential_id).sign_count, 77)

    def test_stale_challenge_is_rejected(self):
        record = seed_record(
            tv.EC2_ASSERTION_CREDENTIAL_ID, tv.EC2_ASSERTION_PUBLIC_KEY, 77
        )
        self.repo.add(record)
        # No ceremony started: the challenge cannot be matched.
        result = self.service.complete_authentication(tv.EC2_ASSERTION)
        self.assertEqual(
            result.outcome, AuthenticationOutcome.REJECTED_CHALLENGE.value
        )

    def test_pending_challenge_is_single_use(self):
        record = seed_record(
            tv.EC2_ASSERTION_CREDENTIAL_ID, tv.EC2_ASSERTION_PUBLIC_KEY, 77
        )
        self.repo.add(record)
        self.service._challenge_provider = lambda: tv.EC2_AUTH_CHALLENGE
        self.service.start_authentication()
        first = self.service.complete_authentication(tv.EC2_ASSERTION)
        second = self.service.complete_authentication(tv.EC2_ASSERTION)
        self.assertEqual(first.outcome, AuthenticationOutcome.AUTHENTICATED.value)
        self.assertEqual(
            second.outcome, AuthenticationOutcome.REJECTED_CHALLENGE.value
        )
