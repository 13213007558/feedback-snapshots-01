from concurrent.futures import ThreadPoolExecutor
from unittest import TestCase

from webauthn import base64url_to_bytes
from webauthn.authentication.verify_authentication_response import (
    VerifiedAuthentication,
)
from webauthn.helpers.exceptions import (
    InvalidAuthenticationResponse,
    InvalidRegistrationResponse,
)
from webauthn.helpers.structs import AttestationFormat, CredentialDeviceType
from webauthn.registration import (
    CommitOutcomeUnknown,
    CredentialNotUsable,
    CredentialStoreUnavailable,
    InMemoryRegistrationStore,
    RegistrationChallengeConflict,
    RegistrationChallengeState,
    RegistrationCommitService,
    RegistrationCommitStatus,
    RegisteredCredential,
    RegistrationNotVerified,
    UnknownRegisteredCredential,
    UnknownRegistrationChallenge,
    authenticate_registered_credential,
)


# Two locally-generated registration fixtures from tests/test_verify_registration_response.py
# and tests/test_verify_registration_response.py / examples/registration.py.
REGISTRATION_A = {
    "id": "ZoIKP1JQvKdrYj1bTUPJ2eTUsbLeFkv-X5xJQNr4k6s",
    "rawId": "ZoIKP1JQvKdrYj1bTUPJ2eTUsbLeFkv-X5xJQNr4k6s",
    "response": {
        "attestationObject": "o2NmbXRkbm9uZWdhdHRTdG10oGhhdXRoRGF0YVkBZ0mWDeWIDoxodDQXD2R2YFuP5K65ooYyx5lc87qDHZdjRQAAAAAAAAAAAAAAAAAAAAAAAAAAACBmggo_UlC8p2tiPVtNQ8nZ5NSxst4WS_5fnElA2viTq6QBAwM5AQAgWQEA31dtHqc70D_h7XHQ6V_nBs3Tscu91kBL7FOw56_VFiaKYRH6Z4KLr4J0S12hFJ_3fBxpKfxyMfK66ZMeAVbOl_wemY4S5Xs4yHSWy21Xm_dgWhLJjZ9R1tjfV49kDPHB_ssdvP7wo3_NmoUPYMgK-edgZ_ehttp_I6hUUCnVaTvn_m76b2j9yEPReSwl-wlGsabYG6INUhTuhSOqG-UpVVQdNJVV7GmIPHCA2cQpJBDZBohT4MBGme_feUgm4sgqVCWzKk6CzIKIz5AIVnspLbu05SulAVnSTB3NxTwCLNJR_9v9oSkvphiNbmQBVQH1tV_psyi9HM1Jtj9VJVKMeyFDAQAB",
        "clientDataJSON": "eyJ0eXBlIjoid2ViYXV0aG4uY3JlYXRlIiwiY2hhbGxlbmdlIjoiQ2VUV29nbWcwY2NodWlZdUZydjhEWFhkTVpTSVFSVlpKT2dhX3hheVZWRWNCajBDdzN5NzN5aEQ0RmtHU2UtUnJQNmhQSkpBSW0zTFZpZW40aFhFTGciLCJvcmlnaW4iOiJodHRwOi8vbG9jYWxob3N0OjUwMDAiLCJjcm9zc09yaWdpbiI6ZmFsc2V9",
        "transports": ["internal"],
    },
    "type": "public-key",
    "clientExtensionResults": {},
    "authenticatorAttachment": "platform",
}
CHALLENGE_A = (
    "CeTWogmg0cchuiYuFrv8DXXdMZSIQRVZJOga_xayVVEcBj0Cw3y73yhD4FkGSe-RrP6hPJJAIm3LVien4hXELg"
)
USER_A = b"local-user-a"

REGISTRATION_B = {
    "id": "9y1xA8Tmg1FEmT-c7_fvWZ_uoTuoih3OvR45_oAK-cwHWhAbXrl2q62iLVTjiyEZ7O7n-CROOY494k7Q3xrs_w",
    "rawId": "9y1xA8Tmg1FEmT-c7_fvWZ_uoTuoih3OvR45_oAK-cwHWhAbXrl2q62iLVTjiyEZ7O7n-CROOY494k7Q3xrs_w",
    "response": {
        "attestationObject": "o2NmbXRkbm9uZWdhdHRTdG10oGhhdXRoRGF0YVjESZYN5YgOjGh0NBcPZHZgW4_krrmihjLHmVzzuoMdl2NFAAAAFwAAAAAAAAAAAAAAAAAAAAAAQPctcQPE5oNRRJk_nO_371mf7qE7qIodzr0eOf6ACvnMB1oQG165dqutoi1U44shGezu5_gkTjmOPeJO0N8a7P-lAQIDJiABIVggSFbUJF-42Ug3pdM8rDRFu_N5oiVEysPDB6n66r_7dZAiWCDUVnB39FlGypL-qAoIO9xWHtJygo2jfDmHl-_eKFRLDA",
        "clientDataJSON": "eyJ0eXBlIjoid2ViYXV0aG4uY3JlYXRlIiwiY2hhbGxlbmdlIjoiVHdON240V1R5R0tMYzRaWS1xR3NGcUtuSE00bmdscXN5VjBJQ0psTjJUTzlYaVJ5RnRya2FEd1V2c3FsLWdrTEpYUDZmbkYxTWxyWjUzTW00UjdDdnciLCJvcmlnaW4iOiJodHRwOi8vbG9jYWxob3N0OjUwMDAiLCJjcm9zc09yaWdpbiI6ZmFsc2V9",
    },
    "type": "public-key",
    "clientExtensionResults": {},
    "transports": ["nfc", "usb"],
}
CHALLENGE_B = (
    "TwN7n4WTyGKLc4ZY-qGsFqKnHM4nglqsyV0ICJlN2TO9XiRyFtrkaDwUvsql-gkLJXP6fnF1MlrZ53Mm4R7Cvw"
)
USER_B = b"local-user-b"

# Authentication fixture for the credential created by REGISTRATION_A, from
# examples/authentication.py and tests/test_verify_authentication_response.py.
AUTHENTICATION_A = {
    "id": "ZoIKP1JQvKdrYj1bTUPJ2eTUsbLeFkv-X5xJQNr4k6s",
    "rawId": "ZoIKP1JQvKdrYj1bTUPJ2eTUsbLeFkv-X5xJQNr4k6s",
    "response": {
        "authenticatorData": "SZYN5YgOjGh0NBcPZHZgW4_krrmihjLHmVzzuoMdl2MFAAAAAQ",
        "clientDataJSON": "eyJ0eXBlIjoid2ViYXV0aG4uZ2V0IiwiY2hhbGxlbmdlIjoiaVBtQWkxUHAxWEw2b0FncTNQV1p0WlBuWmExekZVRG9HYmFRMF9LdlZHMWxGMnMzUnRfM280dVN6Y2N5MHRtY1RJcFRUVDRCVTFULUk0bWFhdm5kalEiLCJvcmlnaW4iOiJodHRwOi8vbG9jYWxob3N0OjUwMDAiLCJjcm9zc09yaWdpbiI6ZmFsc2V9",
        "signature": "iOHKX3erU5_OYP_r_9HLZ-CexCE4bQRrxM8WmuoKTDdhAnZSeTP0sjECjvjfeS8MJzN1ArmvV0H0C3yy_FdRFfcpUPZzdZ7bBcmPh1XPdxRwY747OrIzcTLTFQUPdn1U-izCZtP_78VGw9pCpdMsv4CUzZdJbEcRtQuRS03qUjqDaovoJhOqEBmxJn9Wu8tBi_Qx7A33RbYjlfyLm_EDqimzDZhyietyop6XUcpKarKqVH0M6mMrM5zTjp8xf3W7odFCadXEJg-ERZqFM0-9Uup6kJNLbr6C5J4NDYmSm3HCSA6lp2iEiMPKU8Ii7QZ61kybXLxsX4w4Dm3fOLjmDw",
        "userHandle": "T1RWa1l6VXdPRFV0WW1NNVlTMDBOVEkxTFRnd056Z3RabVZpWVdZNFpEVm1ZMk5p",
    },
    "type": "public-key",
    "clientExtensionResults": {},
}
AUTHENTICATION_CHALLENGE = (
    "iPmAi1Pp1XL6oAgq3PWZtZPnZa1zFUDoGbaQ0_KvVG1lF2s3Rt_3o4uSzccy0tmcTIpTTT4BU1T-I4maavndjQ"
)

RP_ID = "localhost"
ORIGIN = "http://localhost:5000"


def challenge_bytes(value: str) -> bytes:
    return base64url_to_bytes(value)


def challenge_state(store: InMemoryRegistrationStore, value: str) -> RegistrationChallengeState:
    record = store.get_challenge(challenge_bytes(value))
    assert record is not None
    return record.state


class RegistrationCommitContractTests(TestCase):
    def make_service(
        self,
        *,
        before_commit=None,
        after_commit=None,
    ) -> tuple[RegistrationCommitService, InMemoryRegistrationStore]:
        store = InMemoryRegistrationStore(
            before_commit=before_commit,
            after_commit=after_commit,
        )
        service = RegistrationCommitService(store)
        service.begin_registration(
            rp_id=RP_ID,
            rp_name="Local RP",
            user_id=USER_A,
            user_name="alice",
            origin=ORIGIN,
            challenge=challenge_bytes(CHALLENGE_A),
        )
        service.begin_registration(
            rp_id=RP_ID,
            rp_name="Local RP",
            user_id=USER_B,
            user_name="bob",
            origin=ORIGIN,
            challenge=challenge_bytes(CHALLENGE_B),
        )
        return service, store

    def assert_no_credentials(self, store: InMemoryRegistrationStore) -> None:
        self.assertEqual(store.list_credentials(), [])

    def assert_single_matching_credential(
        self,
        store: InMemoryRegistrationStore,
        registration: dict,
    ) -> None:
        credentials = store.list_credentials()
        self.assertEqual(len(credentials), 1)
        self.assertEqual(credentials[0].credential_id, base64url_to_bytes(registration["id"]))

    def test_verified_but_uncommitted_is_not_a_credential(self) -> None:
        service, store = self.make_service()

        outcome = service.verify_registration(
            credential=REGISTRATION_A,
            challenge=challenge_bytes(CHALLENGE_A),
        )

        self.assertEqual(outcome.status, RegistrationCommitStatus.VERIFIED_PENDING_COMMIT)
        self.assertTrue(outcome.requires_commit)
        self.assertFalse(outcome.usable_for_authentication)
        self.assertEqual(
            outcome.challenge_state,
            RegistrationChallengeState.VERIFIED_PENDING_COMMIT,
        )
        self.assertEqual(
            challenge_state(store, CHALLENGE_A),
            RegistrationChallengeState.VERIFIED_PENDING_COMMIT,
        )
        self.assertEqual(store.get_credential(base64url_to_bytes(REGISTRATION_A["id"])), None)
        self.assert_no_credentials(store)

        with self.assertRaises(UnknownRegisteredCredential):
            authenticate_registered_credential(
                store=store,
                credential=AUTHENTICATION_A,
                expected_challenge=challenge_bytes(AUTHENTICATION_CHALLENGE),
                expected_rp_id=RP_ID,
                expected_origin=ORIGIN,
            )

    def test_verification_cannot_commit_before_it_happens(self) -> None:
        service, store = self.make_service()

        with self.assertRaises(RegistrationNotVerified):
            service.commit_registration(challenge=challenge_bytes(CHALLENGE_A))
        self.assert_no_credentials(store)

    def test_commit_exposes_one_usable_credential(self) -> None:
        service, store = self.make_service()

        outcome = service.submit_registration(
            credential=REGISTRATION_A,
            challenge=challenge_bytes(CHALLENGE_A),
        )

        self.assertEqual(outcome.status, RegistrationCommitStatus.COMMITTED)
        self.assertTrue(outcome.usable_for_authentication)
        self.assertEqual(outcome.challenge_state, RegistrationChallengeState.COMMITTED)
        self.assertEqual(outcome.credential_id_b64, REGISTRATION_A["id"])
        self.assertEqual(challenge_state(store, CHALLENGE_A), RegistrationChallengeState.COMMITTED)
        self.assert_single_matching_credential(store, REGISTRATION_A)

        credential = store.list_credentials()[0]
        self.assertEqual(credential.fmt, AttestationFormat.NONE)
        self.assertEqual(credential.credential_device_type, CredentialDeviceType.SINGLE_DEVICE)
        self.assertEqual(credential.user_id, USER_A)
        self.assertTrue(credential.as_dict()["usable_for_authentication"])

    def test_storage_failure_before_persistence_is_recoverable_without_extra_rows(self) -> None:
        failures = []

        def fail_before_persistence(credential) -> None:
            failures.append(credential.credential_id_b64)
            if len(failures) == 1:
                raise CredentialStoreUnavailable("simulated database outage")

        service, store = self.make_service(before_commit=fail_before_persistence)

        outcome = service.submit_registration(
            credential=REGISTRATION_A,
            challenge=challenge_bytes(CHALLENGE_A),
        )

        self.assertEqual(outcome.status, RegistrationCommitStatus.STORAGE_UNAVAILABLE)
        self.assertTrue(outcome.retryable)
        self.assertFalse(outcome.usable_for_authentication)
        self.assertEqual(
            outcome.challenge_state,
            RegistrationChallengeState.VERIFIED_PENDING_COMMIT,
        )
        self.assertEqual(failures, [REGISTRATION_A["id"]])
        self.assertEqual(
            challenge_state(store, CHALLENGE_A),
            RegistrationChallengeState.VERIFIED_PENDING_COMMIT,
        )
        self.assert_no_credentials(store)

        with self.assertRaises(UnknownRegisteredCredential):
            authenticate_registered_credential(
                store=store,
                credential=AUTHENTICATION_A,
                expected_challenge=challenge_bytes(AUTHENTICATION_CHALLENGE),
                expected_rp_id=RP_ID,
                expected_origin=ORIGIN,
            )

        recovered = service.commit_registration(challenge=challenge_bytes(CHALLENGE_A))

        self.assertEqual(recovered.status, RegistrationCommitStatus.COMMITTED)
        self.assertTrue(recovered.usable_for_authentication)
        self.assert_single_matching_credential(store, REGISTRATION_A)
        self.assertEqual(challenge_state(store, CHALLENGE_A), RegistrationChallengeState.COMMITTED)

    def test_commit_succeeds_but_application_does_not_receive_response(self) -> None:
        def lose_response(credential) -> None:
            raise CommitOutcomeUnknown("simulated lost response after durable commit")

        service, store = self.make_service(after_commit=lose_response)

        outcome = service.submit_registration(
            credential=REGISTRATION_A,
            challenge=challenge_bytes(CHALLENGE_A),
        )

        self.assertEqual(outcome.status, RegistrationCommitStatus.COMMIT_UNCONFIRMED)
        self.assertTrue(outcome.retryable)
        self.assertEqual(outcome.challenge_state, RegistrationChallengeState.COMMITTED)
        self.assertEqual(outcome.credential_id_b64, REGISTRATION_A["id"])
        self.assertTrue(outcome.usable_for_authentication)
        self.assert_single_matching_credential(store, REGISTRATION_A)
        self.assertEqual(challenge_state(store, CHALLENGE_A), RegistrationChallengeState.COMMITTED)

        # The same response delivered again must not add a credential.
        retried = service.submit_registration(
            credential=REGISTRATION_A,
            challenge=challenge_bytes(CHALLENGE_A),
        )
        self.assertEqual(retried.status, RegistrationCommitStatus.ALREADY_COMMITTED)
        self.assertTrue(retried.usable_for_authentication)
        self.assert_single_matching_credential(store, REGISTRATION_A)

    def test_two_independent_challenges_interleave_without_crossing(self) -> None:
        service, store = self.make_service()

        a_verified = service.verify_registration(
            credential=REGISTRATION_A,
            challenge=challenge_bytes(CHALLENGE_A),
        )
        b_verified = service.verify_registration(
            credential=REGISTRATION_B,
            challenge=challenge_bytes(CHALLENGE_B),
        )
        self.assertEqual(a_verified.status, RegistrationCommitStatus.VERIFIED_PENDING_COMMIT)
        self.assertEqual(b_verified.status, RegistrationCommitStatus.VERIFIED_PENDING_COMMIT)
        self.assert_no_credentials(store)

        b_commit = service.commit_registration(challenge=challenge_bytes(CHALLENGE_B))
        self.assertEqual(b_commit.status, RegistrationCommitStatus.COMMITTED)
        self.assertEqual(b_commit.credential_id_b64, REGISTRATION_B["id"])
        self.assertEqual(
            challenge_state(store, CHALLENGE_A),
            RegistrationChallengeState.VERIFIED_PENDING_COMMIT,
        )
        self.assertEqual(challenge_state(store, CHALLENGE_B), RegistrationChallengeState.COMMITTED)
        self.assert_single_matching_credential(store, REGISTRATION_B)

        a_commit = service.commit_registration(challenge=challenge_bytes(CHALLENGE_A))
        self.assertEqual(a_commit.status, RegistrationCommitStatus.COMMITTED)
        self.assertEqual(a_commit.credential_id_b64, REGISTRATION_A["id"])
        self.assertEqual(challenge_state(store, CHALLENGE_A), RegistrationChallengeState.COMMITTED)
        self.assertEqual(challenge_state(store, CHALLENGE_B), RegistrationChallengeState.COMMITTED)

        credentials = store.list_credentials()
        self.assertEqual(len(credentials), 2)
        self.assertEqual(
            {credential.credential_id_b64 for credential in credentials},
            {REGISTRATION_A["id"], REGISTRATION_B["id"]},
        )

    def test_unconfirmed_commit_that_did_not_persist_remains_unusable(self) -> None:
        attempts = []

        def ambiguous_failure(credential) -> None:
            attempts.append(credential.credential_id_b64)
            if len(attempts) == 1:
                raise CommitOutcomeUnknown("simulated ambiguous transport failure")

        service, store = self.make_service(before_commit=ambiguous_failure)

        outcome = service.submit_registration(
            credential=REGISTRATION_A,
            challenge=challenge_bytes(CHALLENGE_A),
        )

        self.assertEqual(outcome.status, RegistrationCommitStatus.COMMIT_UNCONFIRMED)
        self.assertEqual(
            outcome.challenge_state,
            RegistrationChallengeState.VERIFIED_PENDING_COMMIT,
        )
        self.assertFalse(outcome.usable_for_authentication)
        self.assert_no_credentials(store)

        with self.assertRaises(UnknownRegisteredCredential):
            authenticate_registered_credential(
                store=store,
                credential=AUTHENTICATION_A,
                expected_challenge=challenge_bytes(AUTHENTICATION_CHALLENGE),
                expected_rp_id=RP_ID,
                expected_origin=ORIGIN,
            )

        recovered = service.submit_registration(
            credential=REGISTRATION_A,
            challenge=challenge_bytes(CHALLENGE_A),
        )
        self.assertEqual(recovered.status, RegistrationCommitStatus.COMMITTED)
        self.assertTrue(recovered.usable_for_authentication)
        self.assert_single_matching_credential(store, REGISTRATION_A)
        self.assertEqual(attempts, [REGISTRATION_A["id"], REGISTRATION_A["id"]])

    def test_failure_to_record_verification_keeps_challenge_issued(self) -> None:
        store = InMemoryRegistrationStore()
        service = RegistrationCommitService(store)
        service.begin_registration(
            rp_id=RP_ID,
            rp_name="Local RP",
            user_id=USER_A,
            user_name="alice",
            origin=ORIGIN,
            challenge=challenge_bytes(CHALLENGE_A),
        )
        original_mark_verified = store.mark_verified
        attempts = []

        def fail_once(challenge, *, verified, response_fingerprint):
            attempts.append(challenge)
            if len(attempts) == 1:
                raise CredentialStoreUnavailable("simulated challenge store outage")
            return original_mark_verified(
                challenge,
                verified=verified,
                response_fingerprint=response_fingerprint,
            )

        store.mark_verified = fail_once  # type: ignore[method-assign]

        failed = service.verify_registration(
            credential=REGISTRATION_A,
            challenge=challenge_bytes(CHALLENGE_A),
        )
        self.assertEqual(failed.status, RegistrationCommitStatus.STORAGE_UNAVAILABLE)
        self.assertEqual(failed.challenge_state, RegistrationChallengeState.ISSUED)
        self.assertFalse(failed.usable_for_authentication)
        self.assertEqual(challenge_state(store, CHALLENGE_A), RegistrationChallengeState.ISSUED)
        self.assert_no_credentials(store)

        retried = service.submit_registration(
            credential=REGISTRATION_A,
            challenge=challenge_bytes(CHALLENGE_A),
        )
        self.assertEqual(retried.status, RegistrationCommitStatus.COMMITTED)
        self.assert_single_matching_credential(store, REGISTRATION_A)

    def test_concurrent_duplicate_submission_commits_one_credential(self) -> None:
        service, store = self.make_service()

        def submit():
            return service.submit_registration(
                credential=REGISTRATION_A,
                challenge=challenge_bytes(CHALLENGE_A),
            )

        with ThreadPoolExecutor(max_workers=2) as pool:
            outcomes = list(pool.map(lambda _: submit(), range(2)))

        self.assertEqual(
            {outcome.status for outcome in outcomes},
            {RegistrationCommitStatus.COMMITTED, RegistrationCommitStatus.ALREADY_COMMITTED},
        )
        self.assertTrue(all(outcome.usable_for_authentication for outcome in outcomes))
        self.assert_single_matching_credential(store, REGISTRATION_A)

    def test_swapping_responses_between_challenges_is_rejected(self) -> None:
        service, store = self.make_service()

        with self.assertRaises(InvalidRegistrationResponse):
            service.verify_registration(
                credential=REGISTRATION_B,
                challenge=challenge_bytes(CHALLENGE_A),
            )

        self.assertEqual(challenge_state(store, CHALLENGE_A), RegistrationChallengeState.ISSUED)
        self.assertEqual(challenge_state(store, CHALLENGE_B), RegistrationChallengeState.ISSUED)
        self.assert_no_credentials(store)

    def test_completed_challenge_rejects_a_different_response(self) -> None:
        service, store = self.make_service()
        service.submit_registration(
            credential=REGISTRATION_A,
            challenge=challenge_bytes(CHALLENGE_A),
        )

        with self.assertRaises(RegistrationChallengeConflict):
            service.verify_registration(
                credential=REGISTRATION_B,
                challenge=challenge_bytes(CHALLENGE_A),
            )

        self.assert_single_matching_credential(store, REGISTRATION_A)
        self.assertEqual(challenge_state(store, CHALLENGE_A), RegistrationChallengeState.COMMITTED)

    def test_duplicate_commit_of_same_challenge_does_not_add_a_row(self) -> None:
        service, store = self.make_service()
        first = service.submit_registration(
            credential=REGISTRATION_A,
            challenge=challenge_bytes(CHALLENGE_A),
        )
        second = service.commit_registration(challenge=challenge_bytes(CHALLENGE_A))
        third = service.submit_registration(
            credential=REGISTRATION_A,
            challenge=challenge_bytes(CHALLENGE_A),
        )

        self.assertEqual(first.status, RegistrationCommitStatus.COMMITTED)
        self.assertEqual(second.status, RegistrationCommitStatus.ALREADY_COMMITTED)
        self.assertEqual(third.status, RegistrationCommitStatus.ALREADY_COMMITTED)
        self.assert_single_matching_credential(store, REGISTRATION_A)

    def test_duplicate_delivery_of_same_verified_response_is_idempotent(self) -> None:
        service, store = self.make_service()

        first = service.verify_registration(
            credential=REGISTRATION_A,
            challenge=challenge_bytes(CHALLENGE_A),
        )
        duplicated = service.verify_registration(
            credential=REGISTRATION_A,
            challenge=challenge_bytes(CHALLENGE_A),
        )

        self.assertEqual(first.status, RegistrationCommitStatus.VERIFIED_PENDING_COMMIT)
        self.assertEqual(duplicated.status, RegistrationCommitStatus.VERIFIED_PENDING_COMMIT)
        self.assert_no_credentials(store)

        service.commit_registration(challenge=challenge_bytes(CHALLENGE_A))
        self.assert_single_matching_credential(store, REGISTRATION_A)

    def test_unknown_challenge_is_rejected(self) -> None:
        service, store = self.make_service()

        with self.assertRaises(UnknownRegistrationChallenge):
            service.verify_registration(
                credential=REGISTRATION_A,
                challenge=b"never-issued",
            )
        self.assert_no_credentials(store)

    def test_committed_credential_authenticates_with_real_verification(self) -> None:
        service, store = self.make_service()
        service.submit_registration(
            credential=REGISTRATION_A,
            challenge=challenge_bytes(CHALLENGE_A),
        )

        verification = authenticate_registered_credential(
            store=store,
            credential=AUTHENTICATION_A,
            expected_challenge=challenge_bytes(AUTHENTICATION_CHALLENGE),
            expected_rp_id=RP_ID,
            expected_origin=ORIGIN,
        )

        self.assertIsInstance(verification, VerifiedAuthentication)
        self.assertEqual(verification.credential_id, base64url_to_bytes(REGISTRATION_A["id"]))
        self.assertEqual(verification.new_sign_count, 1)
        stored = store.get_credential(base64url_to_bytes(REGISTRATION_A["id"]))
        assert stored is not None
        self.assertEqual(stored.sign_count, 1)

        with self.assertRaises(InvalidAuthenticationResponse):
            # The same assertion cannot be replayed after the sign count moved to 1.
            authenticate_registered_credential(
                store=store,
                credential=AUTHENTICATION_A,
                expected_challenge=challenge_bytes(AUTHENTICATION_CHALLENGE),
                expected_rp_id=RP_ID,
                expected_origin=ORIGIN,
            )

    def test_credential_row_without_committed_challenge_cannot_authenticate(self) -> None:
        service, store = self.make_service()
        service.verify_registration(
            credential=REGISTRATION_A,
            challenge=challenge_bytes(CHALLENGE_A),
        )
        record = store.get_challenge(challenge_bytes(CHALLENGE_A))
        assert record is not None and record.verified is not None

        # Simulate a conflicting backend/repair write that stores a credential row without
        # completing the registration challenge. Authentication must trust state, not the row.
        forced_credential = RegisteredCredential.from_verified(
            verified=record.verified,
            user_id=record.user_id,
            registration_challenge=challenge_bytes(CHALLENGE_A),
            response_fingerprint="forced-by-test",
        )
        forced_id = base64url_to_bytes(REGISTRATION_A["id"])

        class RowWithoutCommittedChallenge(InMemoryRegistrationStore):
            def get_credential(
                self, credential_id: bytes
            ) -> RegisteredCredential | None:
                if bytes(credential_id) == forced_id:
                    return forced_credential
                return super().get_credential(credential_id)

        conflicted_store = RowWithoutCommittedChallenge()
        conflicted_store.create_challenge(record)

        with self.assertRaises(CredentialNotUsable):
            authenticate_registered_credential(
                store=conflicted_store,
                credential=AUTHENTICATION_A,
                expected_challenge=challenge_bytes(AUTHENTICATION_CHALLENGE),
                expected_rp_id=RP_ID,
                expected_origin=ORIGIN,
            )
