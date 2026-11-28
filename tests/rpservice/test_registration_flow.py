import copy
from unittest import TestCase

from webauthn.helpers import bytes_to_base64url
from webauthn.helpers.cose import COSEAlgorithmIdentifier

from rpservice import (
    InMemoryCredentialRepository,
    PasskeyService,
    RegistrationOutcome,
    RegistrationPolicy,
)
from rpservice.models import CredentialRecord

from . import test_vectors as tv
from ._helpers import challenge_from_options


USER_ID = b"user-123"
USER_NAME = "alice@example.com"


class RegistrationFlowTest(TestCase):
    def setUp(self) -> None:
        self.repo = InMemoryCredentialRepository()
        self.policy = RegistrationPolicy.default()
        self.service = PasskeyService(
            rp_id=tv.RP_ID,
            rp_name="Example Co",
            expected_origin=tv.ORIGIN,
            repository=self.repo,
            policy=self.policy,
        )

    def _register(self, credential, fixed_challenge):
        self.service._challenge_provider = lambda: fixed_challenge
        options = self.service.start_registration(user_id=USER_ID, user_name=USER_NAME)
        self.assertEqual(challenge_from_options(options), fixed_challenge)
        return self.service.complete_registration(
            user_id=USER_ID, user_name=USER_NAME, credential=credential
        )

    def test_new_es256_credential_registers_and_persists_algorithm_evidence(self):
        result = self._register(tv.EC2_REGISTRATION, tv.EC2_REG_CHALLENGE)

        self.assertEqual(result.outcome, RegistrationOutcome.REGISTERED.value)
        self.assertIsInstance(result.credential, CredentialRecord)
        record = result.credential
        self.assertEqual(record.credential_id, tv.EC2_CREDENTIAL_ID)
        # Algorithm evidence captured from the COSE public key at registration.
        self.assertEqual(record.alg, COSEAlgorithmIdentifier.ECDSA_SHA_256)
        self.assertEqual(record.public_key, tv.EC2_PUBLIC_KEY)
        self.assertEqual(record.sign_count, 23)
        # The record is fully persisted and the audit trail records the action.
        self.assertEqual(len(self.repo), 1)
        self.assertEqual(self.repo.get(tv.EC2_CREDENTIAL_ID).alg, record.alg)
        self.assertEqual(
            self.repo.usage_history()[0].outcome,
            RegistrationOutcome.REGISTERED.value,
        )

    def test_legacy_rsa_registers_while_still_permitted(self):
        result = self._register(tv.RSA_REGISTRATION, tv.RSA_REG_CHALLENGE)

        self.assertEqual(result.outcome, RegistrationOutcome.REGISTERED.value)
        self.assertEqual(
            result.credential.alg,
            COSEAlgorithmIdentifier.RSASSA_PKCS1_v1_5_SHA_256,
        )
        self.assertEqual(len(self.repo), 1)

    def test_policy_tightened_after_options_issued_still_blocks_registration(self):
        # Options are generated while RS256 is still advertised...
        self.service._challenge_provider = lambda: tv.RSA_REG_CHALLENGE
        options = self.service.start_registration(user_id=USER_ID, user_name=USER_NAME)
        advertised = [param["alg"] for param in options["pubKeyCredParams"]]
        self.assertIn(
            int(COSEAlgorithmIdentifier.RSASSA_PKCS1_v1_5_SHA_256), advertised
        )

        # ...then approval is tightened before the response comes back.
        self.service.policy.disallow(
            COSEAlgorithmIdentifier.RSASSA_PKCS1_v1_5_SHA_256
        )
        result = self.service.complete_registration(
            user_id=USER_ID,
            user_name=USER_NAME,
            credential=tv.RSA_REGISTRATION,
        )

        self.assertEqual(
            result.outcome, RegistrationOutcome.REJECTED_POLICY_ALGORITHM.value
        )
        # No half-registration: nothing persisted, pending ceremony consumed.
        self.assertEqual(len(self.repo), 0)
        self.assertEqual(self.repo.all(), [])
        self.assertEqual(self.service._pending, {})
        # The rejection itself is audited with the rejected algorithm evidence.
        usage = self.repo.usage_history()[0]
        self.assertEqual(usage.outcome, result.outcome)
        self.assertEqual(
            usage.asserted_alg,
            COSEAlgorithmIdentifier.RSASSA_PKCS1_v1_5_SHA_256,
        )

    def test_tightened_policy_does_not_affect_other_algorithms(self):
        self.service.policy.disallow(
            COSEAlgorithmIdentifier.RSASSA_PKCS1_v1_5_SHA_256
        )
        result = self._register(tv.EC2_REGISTRATION, tv.EC2_REG_CHALLENGE)
        self.assertEqual(result.outcome, RegistrationOutcome.REGISTERED.value)
        self.assertEqual(len(self.repo), 1)

    def test_failed_verification_persists_nothing(self):
        # A corrupted attestation object can no longer be verified by
        # py_webauthn, so the ceremony aborts before anything is stored.
        self.service._challenge_provider = lambda: tv.EC2_REG_CHALLENGE
        self.service.start_registration(user_id=USER_ID, user_name=USER_NAME)
        tampered = copy.deepcopy(tv.EC2_REGISTRATION)
        attestation = tampered["response"]["attestationObject"]
        replacement = "A" if attestation[0] != "A" else "B"
        tampered["response"]["attestationObject"] = replacement + attestation[1:]

        result = self.service.complete_registration(
            user_id=USER_ID, user_name=USER_NAME, credential=tampered
        )

        self.assertEqual(
            result.outcome, RegistrationOutcome.REJECTED_VERIFICATION.value
        )
        self.assertEqual(len(self.repo), 0)
        self.assertEqual(self.service._pending, {})

    def test_unknown_challenge_is_rejected_without_persisting(self):
        result = self.service.complete_registration(
            user_id=USER_ID,
            user_name=USER_NAME,
            credential=tv.EC2_REGISTRATION,
        )
        self.assertEqual(result.outcome, RegistrationOutcome.REJECTED_CHALLENGE.value)
        self.assertEqual(len(self.repo), 0)

    def test_duplicate_registration_is_rejected_and_leaves_first_intact(self):
        first = self._register(tv.RSA_REGISTRATION, tv.RSA_REG_CHALLENGE)
        self.assertEqual(first.outcome, RegistrationOutcome.REGISTERED.value)
        original = self.repo.get(tv.RSA_CREDENTIAL_ID)

        # Replay the same ceremony with a freshly issued challenge entry.
        duplicate = self._register(tv.RSA_REGISTRATION, tv.RSA_REG_CHALLENGE)
        self.assertEqual(
            duplicate.outcome, RegistrationOutcome.REJECTED_DUPLICATE.value
        )
        self.assertEqual(len(self.repo), 1)
        self.assertIs(self.repo.get(tv.RSA_CREDENTIAL_ID), original)

    def test_exclude_credentials_lists_existing_user_credentials(self):
        self._register(tv.EC2_REGISTRATION, tv.EC2_REG_CHALLENGE)
        options = self.service.start_registration(user_id=USER_ID, user_name=USER_NAME)
        excluded = [item["id"] for item in options["excludeCredentials"]]
        self.assertIn(
            bytes_to_base64url(tv.EC2_CREDENTIAL_ID),
            excluded,
        )

    def test_custom_policy_restricts_advertised_algorithms(self):
        policy = RegistrationPolicy(
            allowed_algs={COSEAlgorithmIdentifier.ECDSA_SHA_256}
        )
        service = PasskeyService(
            rp_id=tv.RP_ID,
            rp_name="Example Co",
            expected_origin=tv.ORIGIN,
            repository=self.repo,
            policy=policy,
        )
        service._challenge_provider = lambda: tv.EC2_REG_CHALLENGE
        options = service.start_registration(user_id=USER_ID, user_name=USER_NAME)
        advertised = [param["alg"] for param in options["pubKeyCredParams"]]
        self.assertEqual(
            advertised, [int(COSEAlgorithmIdentifier.ECDSA_SHA_256)]
        )
