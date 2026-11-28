"""Diagnosis of counter timelines built from this repository's real vectors.

These tests replay existing signed authentication responses through
``verify_authentication_response()`` against an in-memory credential store.
They assert what the library proves, and they assert that evidence gaps stay
gaps rather than being turned into a replayed-response warning.
"""

import json
from unittest import TestCase

from webauthn.diagnostics import (
    CounterObservation,
    EventVerdict,
    InMemorySignCountStore,
    diagnosis_is_actionable,
    diagnose_counter_timeline,
    interpret_stored_count,
)
from webauthn.helpers import base64url_to_bytes
from webauthn.helpers.exceptions import InvalidAuthenticationResponse


def _decode(value: str) -> bytes:
    return base64url_to_bytes(value)


def _client_data(credential_json: str) -> dict:
    return json.loads(_decode(credential_json))


# EDx: EC2 credential whose assertion carries count 78.
EDX_ID = "EDx9FfAbp4obx6oll2oC4-CZuDidRVV4gZhxC529ytlnqHyqCStDUwfNdm1SNHAe3X5KvueWQdAX3x9R1a2b9Q"
EDX_AUTH_DATA = "SZYN5YgOjGh0NBcPZHZgW4_krrmihjLHmVzzuoMdl2MBAAAATg"
EDX_CLIENT_DATA = "eyJjaGFsbGVuZ2UiOiJ4aTMwR1BHQUZZUnhWRHBZMXNNMTBEYUx6VlFHNjZudi1fN1JVYXpIMHZJMll2RzhMWWdERW52TjVmWlpOVnV2RUR1TWk5dGUzVkxxYjQyTjBma0xHQSIsImNsaWVudEV4dGVuc2lvbnMiOnt9LCJoYXNoQWxnb3JpdGhtIjoiU0hBLTI1NiIsIm9yaWdpbiI6Imh0dHA6Ly9sb2NhbGhvc3Q6NTAwMCIsInR5cGUiOiJ3ZWJhdXRobi5nZXQifQ"
EDX_SIGNATURE = "MEUCIGisVZOBapCWbnJJvjelIzwpixxIwkjCCb5aCHafQu68AiEA88v-2pJNNApPFwAKFiNuf82-2hBxYW5kGwVweeoxCwo"
EDX_PUBLIC_KEY = "pQECAyYgASFYIIeDTe-gN8A-zQclHoRnGFWN8ehM1b7yAsa8I8KIvmplIlgg4nFGT5px8o6gpPZZhO01wdy9crDSA_Ngtkx0vGpvPHI"

# Uf6Mc: authenticator whose registration and authentication counts are both 0.
UF6_ID = "Uf6McRs03P3jwTODbKokXlPr-QwTUzRv41l_zm692_A"
UF6_AUTH_DATA = "dKbqkhPJnC90siSSsyDPQCYqlMGpUKA5fyklC2CEHvABAAAAAA"
UF6_CLIENT_DATA = "eyJ0eXBlIjoid2ViYXV0aG4uZ2V0IiwiY2hhbGxlbmdlIjoiSjlyUFpWWnFWODlUSW53bzV3cU11R3dlZjdET0pZRi1OVHlMQnhHV2pjZi16amFzOFRTUTlMbXI3em4wSmpkMTQyMU1sV0ItS2JYdEs5RW5sN19JM3ciLCJvcmlnaW4iOiJodHRwczovL3dlYmF1dGhuLmlvIiwiY3Jvc3NPcmlnaW4iOmZhbHNlfQ"
UF6_SIGNATURE = "MEQCIBYTvMC-3pw88hoiYwdmPCHmPdz__tuhkFrfq-E03NvSAiBzelRNe6FCgsYL6_x6xmUlWM_ULmxRi6cX5iPZPiDrxA"
UF6_PUBLIC_KEY = "pQECAyYgASFYIOmR1v1KhciLZLM_DDxy67MDa3J1vsiQWyzl20P0sy6fIlggita-HvZVinRVURaWCr-GJDm9iQ-Z1f5WfRhOA3CwZcU"

# ZoIK: registration count 0 and assertion count 1 for the same credential.
ZOIK_ID = "ZoIKP1JQvKdrYj1bTUPJ2eTUsbLeFkv-X5xJQNr4k6s"
ZOIK_AUTH_DATA = "SZYN5YgOjGh0NBcPZHZgW4_krrmihjLHmVzzuoMdl2MFAAAAAQ"
ZOIK_CLIENT_DATA = "eyJ0eXBlIjoid2ViYXV0aG4uZ2V0IiwiY2hhbGxlbmdlIjoiaVBtQWkxUHAxWEw2b0FncTNQV1p0WlBuWmExekZVRG9HYmFRMF9LdlZHMWxGMnMzUnRfM280dVN6Y2N5MHRtY1RJcFRUVDRCVTFULUk0bWFhdm5kalEiLCJvcmlnaW4iOiJodHRwOi8vbG9jYWxob3N0OjUwMDAiLCJjcm9zc09yaWdpbiI6ZmFsc2V9"
ZOIK_SIGNATURE = "iOHKX3erU5_OYP_r_9HLZ-CexCE4bQRrxM8WmuoKTDdhAnZSeTP0sjECjvjfeS8MJzN1ArmvV0H0C3yy_FdRFfcpUPZzdZ7bBcmPh1XPdxRwY747OrIzcTLTFQUPdn1U-izCZtP_78VGw9pCpdMsv4CUzZdJbEcRtQuRS03qUjqDaovoJhOqEBmxJn9Wu8tBi_Qx7A33RbYjlfyLm_EDqimzDZhyietyop6XUcpKarKqVH0M6mMrM5zTjp8xf3W7odFCadXEJg-ERZqFM0-9Uup6kJNLbr6C5J4NDYmSm3HCSA6lp2iEiMPKU8Ii7QZ61kybXLxsX4w4Dm3fOLjmDw"
ZOIK_PUBLIC_KEY = "pAEDAzkBACBZAQDfV20epzvQP-HtcdDpX-cGzdOxy73WQEvsU7Dnr9UWJophEfpngouvgnRLXaEUn_d8HGkp_HIx8rrpkx4BVs6X_B6ZjhLlezjIdJbLbVeb92BaEsmNn1HW2N9Xj2QM8cH-yx28_vCjf82ahQ9gyAr552Bn96G22n8jqFRQKdVpO-f-bvpvaP3IQ9F5LCX7CUaxptgbog1SFO6FI6ob5SlVVB00lVXsaYg8cIDZxCkkENkGiFPgwEaZ7995SCbiyCpUJbMqToLMgojPkAhWeyktu7TlK6UBWdJMHc3FPAIs0lH_2_2hKS-mGI1uZAFVAfW1X-mzKL0czUm2P1UlUox7IUMBAAE"


def _credential(credential_id: str, auth_data: str, client_data: str, signature: str) -> dict:
    return {
        "id": credential_id,
        "rawId": credential_id,
        "response": {
            "authenticatorData": auth_data,
            "clientDataJSON": client_data,
            "signature": signature,
        },
        "type": "public-key",
    }


class TestCounterDiagnosis(TestCase):
    def test_edx_regression_vector_still_increments(self) -> None:
        """Baseline: the existing EDx vector verifies from a stored count of 77."""

        timeline = diagnose_counter_timeline(
            events=[_credential(EDX_ID, EDX_AUTH_DATA, EDX_CLIENT_DATA, EDX_SIGNATURE)],
            credential_public_key=_decode(EDX_PUBLIC_KEY),
            expected_rp_id="localhost",
            expected_origin="http://localhost:5000",
            expected_challenge_for_event=[_client_data(EDX_CLIENT_DATA)["challenge"]],
            store=InMemorySignCountStore(initial={_decode(EDX_ID): 77}),
        )

        self.assertEqual(len(timeline.events), 1)
        event = timeline.events[0]
        self.assertEqual(event.verdict, EventVerdict.ACCEPTED)
        self.assertEqual(event.reported_count, 78)
        self.assertEqual(event.observation, CounterObservation.INCREMENTED)
        self.assertFalse(diagnosis_is_actionable(timeline))

    def test_edx_same_count_is_non_increasing(self) -> None:
        """A stored 78 rejects the same assertion as non-increasing."""

        timeline = diagnose_counter_timeline(
            events=[_credential(EDX_ID, EDX_AUTH_DATA, EDX_CLIENT_DATA, EDX_SIGNATURE)],
            credential_public_key=_decode(EDX_PUBLIC_KEY),
            expected_rp_id="localhost",
            expected_origin="http://localhost:5000",
            expected_challenge_for_event=[_client_data(EDX_CLIENT_DATA)["challenge"]],
            store=InMemorySignCountStore(initial={_decode(EDX_ID): 78}),
        )

        event = timeline.events[0]
        self.assertEqual(event.verdict, EventVerdict.REJECTED_NON_INCREASING)
        self.assertEqual(event.observation, CounterObservation.NON_INCREASING)
        self.assertEqual(event.reported_count, 78)
        self.assertTrue(timeline.replay_inferred)
        self.assertTrue(diagnosis_is_actionable(timeline))

    def test_repeated_assertion_cannot_be_ordered_by_count(self) -> None:
        """The repository holds one signed assertion for this credential, so the
        only second event available is the same assertion. Replaying it after it
        was already stored shows a positive counter cannot order two deliveries.
        """

        credential = _credential(EDX_ID, EDX_AUTH_DATA, EDX_CLIENT_DATA, EDX_SIGNATURE)
        challenge = _client_data(EDX_CLIENT_DATA)["challenge"]
        timeline = diagnose_counter_timeline(
            events=[credential, credential],
            credential_public_key=_decode(EDX_PUBLIC_KEY),
            expected_rp_id="localhost",
            expected_origin="http://localhost:5000",
            expected_challenge_for_event=[challenge, challenge],
            store=InMemorySignCountStore(initial={_decode(EDX_ID): 77}),
        )

        first, second = timeline.events
        self.assertEqual(first.verdict, EventVerdict.ACCEPTED)
        self.assertEqual(first.observation, CounterObservation.INCREMENTED)
        self.assertEqual(second.verdict, EventVerdict.REJECTED_NON_INCREASING)
        self.assertEqual(second.observation, CounterObservation.NON_INCREASING)
        self.assertEqual(second.stored_before.value, 78)
        self.assertTrue(
            any(
                "same positive count 78" in evidence.fact
                for evidence in timeline.evidence
            )
        )
        self.assertTrue(
            any("no independent ordering metadata" in gap for gap in timeline.gaps)
        )

    def test_zero_count_device_gets_no_replay_verdict(self) -> None:
        """Two zero-count assertions from a non-incrementing device stay accepted."""

        credential = _credential(UF6_ID, UF6_AUTH_DATA, UF6_CLIENT_DATA, UF6_SIGNATURE)
        challenge = _client_data(UF6_CLIENT_DATA)["challenge"]
        timeline = diagnose_counter_timeline(
            events=[credential, credential],
            credential_public_key=_decode(UF6_PUBLIC_KEY),
            expected_rp_id="webauthn.io",
            expected_origin="https://webauthn.io",
            expected_challenge_for_event=[challenge, challenge],
        )

        self.assertEqual(
            [event.verdict for event in timeline.events],
            [EventVerdict.ACCEPTED, EventVerdict.ACCEPTED],
        )
        self.assertEqual(
            [event.observation for event in timeline.events],
            [CounterObservation.INITIAL, CounterObservation.ZERO_COUNT_UNPROVEN],
        )
        self.assertFalse(timeline.replay_inferred)
        self.assertFalse(diagnosis_is_actionable(timeline))
        self.assertTrue(timeline.non_incrementing_suspected)

    def test_zero_count_does_not_raise_but_positive_store_does(self) -> None:
        """The library accepts 0 against 0 and rejects 0 against 1."""

        credential = _credential(UF6_ID, UF6_AUTH_DATA, UF6_CLIENT_DATA, UF6_SIGNATURE)
        challenge = _client_data(UF6_CLIENT_DATA)["challenge"]

        accepted = diagnose_counter_timeline(
            events=[credential],
            credential_public_key=_decode(UF6_PUBLIC_KEY),
            expected_rp_id="webauthn.io",
            expected_origin="https://webauthn.io",
            expected_challenge_for_event=[challenge],
            store=InMemorySignCountStore(initial={_decode(UF6_ID): 0}),
        )
        self.assertEqual(accepted.events[0].verdict, EventVerdict.ACCEPTED)
        self.assertEqual(
            accepted.events[0].observation, CounterObservation.ZERO_COUNT_UNPROVEN
        )

        rejected = diagnose_counter_timeline(
            events=[credential],
            credential_public_key=_decode(UF6_PUBLIC_KEY),
            expected_rp_id="webauthn.io",
            expected_origin="https://webauthn.io",
            expected_challenge_for_event=[challenge],
            store=InMemorySignCountStore(initial={_decode(UF6_ID): 1}),
        )
        self.assertEqual(
            rejected.events[0].verdict, EventVerdict.REJECTED_NON_INCREASING
        )
        self.assertEqual(
            rejected.events[0].observation, CounterObservation.ZERO_COUNT_UNPROVEN
        )
        self.assertFalse(diagnosis_is_actionable(rejected))

    def test_zero_then_one_is_only_a_regression_if_the_device_increments(self) -> None:
        """The library's own guard shows why a zero baseline is not conclusive."""

        credential = _credential(UF6_ID, UF6_AUTH_DATA, UF6_CLIENT_DATA, UF6_SIGNATURE)
        challenge = _client_data(UF6_CLIENT_DATA)["challenge"]
        timeline = diagnose_counter_timeline(
            events=[credential],
            credential_public_key=_decode(UF6_PUBLIC_KEY),
            expected_rp_id="webauthn.io",
            expected_origin="https://webauthn.io",
            expected_challenge_for_event=[challenge],
            store=InMemorySignCountStore(initial={_decode(UF6_ID): 1}),
        )

        self.assertTrue(
            any(
                "cannot distinguish replay from a device that never increments"
                in evidence.fact
                for evidence in timeline.evidence
            )
        )
        self.assertTrue(
            any("incrementing cannot be proven" in gap for gap in timeline.gaps)
        )

    def test_interpret_stored_zero_states_the_limit(self) -> None:
        from webauthn.diagnostics import StoredSignCount

        message = interpret_stored_count(StoredSignCount(value=0, source="registration"))
        self.assertIn("non-incrementing cannot be ruled out", message)
        self.assertIn("not proof of replay", message)

    def test_first_event_without_prior_count_is_initial(self) -> None:
        """ZoIK registers at 0 and asserts at 1; with no seed the first event is
        accepted but proves nothing about incrementing.
        """

        timeline = diagnose_counter_timeline(
            events=[_credential(ZOIK_ID, ZOIK_AUTH_DATA, ZOIK_CLIENT_DATA, ZOIK_SIGNATURE)],
            credential_public_key=_decode(ZOIK_PUBLIC_KEY),
            expected_rp_id="localhost",
            expected_origin="http://localhost:5000",
            expected_challenge_for_event=[_client_data(ZOIK_CLIENT_DATA)["challenge"]],
        )

        event = timeline.events[0]
        self.assertEqual(event.verdict, EventVerdict.ACCEPTED)
        self.assertEqual(event.observation, CounterObservation.INITIAL)
        self.assertTrue(any("no stored count existed" in gap for gap in timeline.gaps))

    def test_challenge_must_be_supplied_per_event(self) -> None:
        with self.assertRaisesRegex(ValueError, "one challenge per event"):
            diagnose_counter_timeline(
                events=[_credential(EDX_ID, EDX_AUTH_DATA, EDX_CLIENT_DATA, EDX_SIGNATURE)],
                credential_public_key=_decode(EDX_PUBLIC_KEY),
                expected_rp_id="localhost",
                expected_origin="http://localhost:5000",
                expected_challenge_for_event=[],
            )

    def test_non_counter_failure_is_not_reported_as_replay(self) -> None:
        """A wrong challenge fails before the counter check and is labelled so."""

        timeline = diagnose_counter_timeline(
            events=[_credential(EDX_ID, EDX_AUTH_DATA, EDX_CLIENT_DATA, EDX_SIGNATURE)],
            credential_public_key=_decode(EDX_PUBLIC_KEY),
            expected_rp_id="localhost",
            expected_origin="http://localhost:5000",
            expected_challenge_for_event=[b"not-the-issued-challenge"],
            store=InMemorySignCountStore(initial={_decode(EDX_ID): 77}),
        )

        event = timeline.events[0]
        self.assertEqual(event.verdict, EventVerdict.REJECTED_OTHER)
        self.assertEqual(event.observation, CounterObservation.UNVERIFIED)
        self.assertFalse(diagnosis_is_actionable(timeline))


class TestRegistrationThenAuthentication(TestCase):
    """A same-credential pair the repository genuinely has: ZoIK registration at
    count 0 and an assertion at count 1. Registration is not an authentication
    event, so the ordering fact comes from which ceremony produced which record.
    """

    REGISTRATION_ATTESTATION = "o2NmbXRkbm9uZWdhdHRTdG10oGhhdXRoRGF0YVkBZ0mWDeWIDoxodDQXD2R2YFuP5K65ooYyx5lc87qDHZdjRQAAAAAAAAAAAAAAAAAAAAAAAAAAACBmggo_UlC8p2tiPVtNQ8nZ5NSxst4WS_5fnElA2viTq6QBAwM5AQAgWQEA31dtHqc70D_h7XHQ6V_nBs3Tscu91kBL7FOw56_VFiaKYRH6Z4KLr4J0S12hFJ_3fBxpKfxyMfK66ZMeAVbOl_wemY4S5Xs4yHSWy21Xm_dgWhLJjZ9R1tjfV49kDPHB_ssdvP7wo3_NmoUPYMgK-edgZ_ehttp_I6hUUCnVaTvn_m76b2j9yEPReSwl-wlGsabYG6INUhTuhSOqG-UpVVQdNJVV7GmIPHCA2cQpJBDZBohT4MBGme_feUgm4sgqVCWzKk6CzIKIz5AIVnspLbu05SulAVnSTB3NxTwCLNJR_9v9oSkvphiNbmQBVQH1tV_psyi9HM1Jtj9VJVKMeyFDAQAB"
    REGISTRATION_CLIENT_DATA = "eyJ0eXBlIjoid2ViYXV0aG4uY3JlYXRlIiwiY2hhbGxlbmdlIjoiQ2VUV29nbWcwY2NodWlZdUZydjhEWFhkTVpTSVFSVlpKT2dhX3hheVZWRWNCajBDdzN5NzN5aEQ0RmtHU2UtUnJQNmhQSkpBSW0zTFZpZW40aFhFTGciLCJvcmlnaW4iOiJodHRwOi8vbG9jYWxob3N0OjUwMDAiLCJjcm9zc09yaWdpbiI6ZmFsc2V9"

    def _verify_registration(self):
        from webauthn import verify_registration_response

        client_data = _client_data(self.REGISTRATION_CLIENT_DATA)
        return verify_registration_response(
            credential={
                "id": ZOIK_ID,
                "rawId": ZOIK_ID,
                "response": {
                    "attestationObject": self.REGISTRATION_ATTESTATION,
                    "clientDataJSON": self.REGISTRATION_CLIENT_DATA,
                },
                "type": "public-key",
            },
            expected_challenge=_decode(client_data["challenge"]),
            expected_rp_id="localhost",
            expected_origin="http://localhost:5000",
            require_user_verification=True,
        )

    def test_registration_records_zero_for_the_same_credential(self) -> None:
        registration = self._verify_registration()

        self.assertEqual(registration.sign_count, 0)
        self.assertEqual(registration.credential_id, _decode(ZOIK_ID))
        self.assertEqual(registration.credential_public_key, _decode(ZOIK_PUBLIC_KEY))

    def test_authentication_after_registration_proves_an_increment(self) -> None:
        registration = self._verify_registration()
        timeline = diagnose_counter_timeline(
            events=[_credential(ZOIK_ID, ZOIK_AUTH_DATA, ZOIK_CLIENT_DATA, ZOIK_SIGNATURE)],
            credential_public_key=registration.credential_public_key,
            expected_rp_id="localhost",
            expected_origin="http://localhost:5000",
            expected_challenge_for_event=[_client_data(ZOIK_CLIENT_DATA)["challenge"]],
            store=InMemorySignCountStore(
                initial={registration.credential_id: registration.sign_count}
            ),
        )

        event = timeline.events[0]
        self.assertEqual(event.verdict, EventVerdict.ACCEPTED)
        self.assertEqual(event.observation, CounterObservation.INCREMENTED)
        self.assertEqual(event.reported_count, 1)
        self.assertFalse(timeline.non_incrementing_suspected)
        self.assertFalse(
            any("incrementing behavior is unestablished" in gap for gap in timeline.gaps)
        )

    def test_reversing_the_pair_leaves_the_order_undecided(self) -> None:
        """Arriving in the other order, the pair says nothing about replay.

        The assertion is verified against a freshly seeded store, and the
        registration record cannot be replayed as an authentication event
        because it is of type ``webauthn.create``.
        """

        registration = self._verify_registration()
        timeline = diagnose_counter_timeline(
            events=[_credential(ZOIK_ID, ZOIK_AUTH_DATA, ZOIK_CLIENT_DATA, ZOIK_SIGNATURE)],
            credential_public_key=registration.credential_public_key,
            expected_rp_id="localhost",
            expected_origin="http://localhost:5000",
            expected_challenge_for_event=[_client_data(ZOIK_CLIENT_DATA)["challenge"]],
        )

        event = timeline.events[0]
        self.assertEqual(event.verdict, EventVerdict.ACCEPTED)
        self.assertEqual(event.observation, CounterObservation.INITIAL)
        self.assertFalse(diagnosis_is_actionable(timeline))
        self.assertTrue(
            any("no stored count existed" in gap for gap in timeline.gaps)
        )
