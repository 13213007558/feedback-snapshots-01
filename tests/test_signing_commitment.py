"""Deterministic local tests for rotation-safe signing commitments.

The tests exercise the two-phase ``SigningCommitmentIssuer`` built on the
securesystemslib ``Signer`` / ``Key`` / ``Signature`` interfaces:

* ``TestSigningCommitment.test_ordered_rotation_scenario`` runs the required
  deterministic order with two temporary Ed25519 keys and two ordinary
  payloads: request 1 is pre-committed and paused inside its signer, the
  active key is rotated to key 2, request 2 is committed and completed, and
  only then request 1 is resumed.  Both successes are verified independently
  with the registered public keys and the exact payload bytes.
* ``test_signer_rejection_...`` adds a signing stub that refuses and checks
  the returned voucher is explicitly failed (no signature), then retries
  with a healthy signer for the same pinned identity.
* ``test_payload_mutation_...`` changes the content after commitment and
  checks no signing happens and no completed voucher is returned.
* Additional tests cover cross-identity / bad-signature guards and the
  JSON handoff representation of a commitment and credential.

The module uses ``unittest`` so it is discovered by
``tests/aggregate_tests.py`` and can also be run with pytest.
"""

from __future__ import annotations

import json
import threading
import unittest
from dataclasses import dataclass, field
from typing import Any

from securesystemslib.exceptions import UnverifiedSignatureError
from securesystemslib.signer import (
    CommitmentConflictError,
    CommitmentContentMismatchError,
    CommitmentIdentityError,
    CommitmentNotFoundError,
    CommitmentNotIssuedError,
    CommitmentSigningError,
    ContentFingerprint,
    CryptoSigner,
    IssuanceCredential,
    IssuanceStatus,
    Key,
    KeyRegistry,
    Signature,
    Signer,
    SigningCommitment,
    SigningCommitmentIssuer,
)

PAYLOAD_REQUEST_ONE = b"ordinary release payload for request one"
PAYLOAD_REQUEST_TWO = b"ordinary release payload for request two"
PAYLOAD_REJECT = b"payload handled by the rejecting signing double"
PAYLOAD_MUTATE_ORIGINAL = b"original payload before the content change"
PAYLOAD_MUTATED = PAYLOAD_MUTATE_ORIGINAL + b" (tampered after commitment)"
PAYLOAD_IDENTITY = b"payload for the identity binding guards"


class _StubSigningRejectionError(RuntimeError):
    """Raised by the signing double that simulates a signer refusal."""


@dataclass
class _Gate:
    """Deterministic pause point used to interleave the two requests."""

    entered: threading.Event = field(default_factory=threading.Event)
    release: threading.Event = field(default_factory=threading.Event)


class _DelegatingSigner(Signer):
    """Signer double that delegates to a real CryptoSigner.

    Records every signed payload and optionally records an ordering trace and
    blocks inside ``sign`` until ``gate.release`` is set.
    """

    def __init__(
        self,
        delegate: CryptoSigner,
        label: str,
        order: list[str] | None = None,
        gate: _Gate | None = None,
    ) -> None:
        self._delegate = delegate
        self._label = label
        self._order = order
        self._gate = gate
        self.sign_calls: list[bytes] = []

    @property
    def public_key(self) -> Key:
        return self._delegate.public_key

    def sign(self, payload: bytes) -> Signature:
        self.sign_calls.append(payload)
        if self._order is not None:
            self._order.append(f"{self._label}:sign-enter")
        if self._gate is not None:
            self._gate.entered.set()
            if not self._gate.release.wait(timeout=10):
                raise RuntimeError(f"gate for {self._label} was not released")
        signature = self._delegate.sign(payload)
        if self._order is not None:
            self._order.append(f"{self._label}:sign-done")
        return signature

    @classmethod
    def from_priv_key_uri(
        cls,
        priv_key_uri: str,
        public_key: Key,
        secrets_handler: Any = None,
    ) -> Signer:
        raise NotImplementedError


class _RejectingSigner(Signer):
    """Signer double whose ``sign`` always refuses."""

    def __init__(self, public_key: Key) -> None:
        self._public_key = public_key
        self.sign_calls: list[bytes] = []

    @property
    def public_key(self) -> Key:
        return self._public_key

    def sign(self, payload: bytes) -> Signature:
        self.sign_calls.append(payload)
        raise _StubSigningRejectionError("signing double explicitly rejected")

    @classmethod
    def from_priv_key_uri(
        cls,
        priv_key_uri: str,
        public_key: Key,
        secrets_handler: Any = None,
    ) -> Signer:
        raise NotImplementedError


class _RewritingSigner(Signer):
    """Reports a pinned keyid while producing a signature with another key."""

    def __init__(self, reported_key: Key, actual_signer: Signer) -> None:
        self._reported_key = reported_key
        self._actual_signer = actual_signer
        self.produced_signatures: list[Signature] = []

    @property
    def public_key(self) -> Key:
        return self._reported_key

    def sign(self, payload: bytes) -> Signature:
        produced = self._actual_signer.sign(payload)
        rewritten = Signature(self._reported_key.keyid, produced.signature)
        self.produced_signatures.append(rewritten)
        return rewritten

    @classmethod
    def from_priv_key_uri(
        cls,
        priv_key_uri: str,
        public_key: Key,
        secrets_handler: Any = None,
    ) -> Signer:
        raise NotImplementedError


def _ed25519_temp_key(keyid: str) -> CryptoSigner:
    """Generate a fresh temporary Ed25519 key pair with an explicit keyid."""
    return CryptoSigner.generate_ed25519(keyid=keyid)


class TestSigningCommitment(unittest.TestCase):
    """Commitment lifecycle, rotation pinning and failure voucher semantics."""

    def _assert_independent_verification(
        self,
        credential_one: IssuanceCredential,
        credential_two: IssuanceCredential,
        registry: KeyRegistry,
    ) -> None:
        """Verify both success vouchers with registered and reconstructed keys.

        Uses the registered ``Key`` objects directly (not the credential
        helper), then reconstructs external verifier keys from the serialized
        commitment handoff, and finally checks cross-key verification fails.
        The pinned keyids are taken from the credentials themselves.
        """
        self.assertIsNotNone(credential_one.signature)
        self.assertIsNotNone(credential_two.signature)

        registered_old_key = registry.get_key(credential_one.pinned_keyid)
        registered_new_key = registry.get_key(credential_two.pinned_keyid)
        registered_old_key.verify_signature(
            credential_one.signature, PAYLOAD_REQUEST_ONE
        )
        registered_new_key.verify_signature(
            credential_two.signature, PAYLOAD_REQUEST_TWO
        )

        one_dict = credential_one.to_dict()
        external_old_key = Key.from_dict(
            one_dict["commitment"]["keyid"],
            dict(one_dict["commitment"]["public_key"]),
        )
        external_old_key.verify_signature(credential_one.signature, PAYLOAD_REQUEST_ONE)
        two_dict = credential_two.to_dict()
        external_new_key = Key.from_dict(
            two_dict["commitment"]["keyid"],
            dict(two_dict["commitment"]["public_key"]),
        )
        external_new_key.verify_signature(credential_two.signature, PAYLOAD_REQUEST_TWO)

        with self.assertRaises(UnverifiedSignatureError):
            registered_new_key.verify_signature(
                credential_one.signature, PAYLOAD_REQUEST_ONE
            )
        with self.assertRaises(UnverifiedSignatureError):
            registered_old_key.verify_signature(
                credential_two.signature, PAYLOAD_REQUEST_TWO
            )

    def test_content_fingerprint_is_deterministic_and_binds_bytes(self) -> None:
        fingerprint = ContentFingerprint.of(b"abc")
        self.assertEqual(fingerprint.algorithm, "sha256")
        self.assertEqual(
            fingerprint.digest,
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
        )
        self.assertTrue(fingerprint.matches(b"abc"))
        self.assertFalse(fingerprint.matches(b"abcd"))
        self.assertEqual(
            ContentFingerprint.from_dict(fingerprint.to_dict()), fingerprint
        )

        with self.assertRaises(ValueError):
            ContentFingerprint(algorithm="not-a-hash", digest="00")
        with self.assertRaises(ValueError):
            ContentFingerprint(algorithm="sha256", digest="not-hex")

    def test_commit_is_request_scoped_and_conflicting_recommit_conflicts(
        self,
    ) -> None:
        registry = KeyRegistry()
        registry.register_signer(_ed25519_temp_key("key-commit"), activate=True)
        issuer = SigningCommitmentIssuer(registry)

        commitment = issuer.commit("request-commit", PAYLOAD_REQUEST_ONE)
        self.assertEqual(commitment.request_id, "request-commit")
        self.assertEqual(commitment.keyid, registry.active_keyid)
        self.assertTrue(commitment.content_matches(PAYLOAD_REQUEST_ONE))

        # A retry of the same pre-commit with the same binding is idempotent.
        self.assertIs(issuer.commit("request-commit", PAYLOAD_REQUEST_ONE), commitment)

        # Re-committing the same request to different content is a conflict.
        with self.assertRaises(CommitmentConflictError):
            issuer.commit("request-commit", PAYLOAD_REQUEST_TWO)

        with self.assertRaises(ValueError):
            issuer.commit("", PAYLOAD_REQUEST_ONE)

        with self.assertRaises(TypeError):
            issuer.commit("request-bad", "not bytes")  # type: ignore[arg-type]

        with self.assertRaises(CommitmentNotFoundError):
            issuer.complete("never-committed", PAYLOAD_REQUEST_ONE)

    def test_ordered_rotation_scenario_with_two_keys_and_two_payloads(  # noqa: PLR0915
        self,
    ) -> None:
        """Required deterministic interleaving of commit, pause, rotation.

        Order of operations (asserted via ``order``):

        1. Commit request 1 to temporary key A (active at commit time).
        2. Start completing request 1 in a worker; its signer pauses after
           entering ``sign`` (commitment already pinned to key A).
        3. Rotate the registry active identity to temporary key B.
        4. Commit request 2 -- the new request selects key B.
        5. Complete request 2 with key B and verify it.
        6. Release the paused request 1; it completes with the pinned key A.
        7. Independently verify both signatures with the registered keys.
        """
        order: list[str] = []
        key_old = _ed25519_temp_key("temp-key-old-request-one")
        key_new = _ed25519_temp_key("temp-key-new-request-two")

        gate_request_one = _Gate()
        signer_old = _DelegatingSigner(
            key_old, "request-one/old-key", order, gate_request_one
        )
        signer_new = _DelegatingSigner(key_new, "request-two/new-key", order)

        registry = KeyRegistry()
        registry.register_signer(signer_old, activate=True)
        issuer = SigningCommitmentIssuer(registry)

        # Step 1: pre-commit request 1 to the then-active old key.
        commitment_one = issuer.commit("request-1", PAYLOAD_REQUEST_ONE)
        self.assertEqual(commitment_one.keyid, key_old.public_key.keyid)
        self.assertEqual(
            commitment_one.fingerprint,
            ContentFingerprint.of(PAYLOAD_REQUEST_ONE),
        )

        # Step 2: pause request 1 inside the later signing call.
        worker_result: dict[str, Any] = {}

        def complete_request_one() -> None:
            try:
                worker_result["credential"] = issuer.complete(
                    "request-1", PAYLOAD_REQUEST_ONE
                )
            except BaseException as exc:  # pragma: no cover - asserted below
                worker_result["error"] = exc

        worker = threading.Thread(
            target=complete_request_one,
            name="request-1-worker",
            daemon=True,
        )
        worker.start()
        self.assertTrue(
            gate_request_one.entered.wait(timeout=5),
            "request 1 did not reach the paused signing step",
        )

        # Step 3+4: rotate and start the new request on the new key.
        registry.register_signer(signer_new)
        rotated_key = registry.rotate(key_new.public_key.keyid)
        self.assertEqual(rotated_key.keyid, key_new.public_key.keyid)
        self.assertEqual(registry.active_keyid, key_new.public_key.keyid)

        commitment_two = issuer.commit("request-2", PAYLOAD_REQUEST_TWO)
        self.assertEqual(commitment_two.keyid, key_new.public_key.keyid)
        self.assertEqual(
            commitment_two.fingerprint,
            ContentFingerprint.of(PAYLOAD_REQUEST_TWO),
        )

        # Step 5: complete request 2 while request 1 is still paused.
        credential_two = issuer.complete("request-2", PAYLOAD_REQUEST_TWO)
        self.assertIs(credential_two.status, IssuanceStatus.ISSUED)
        self.assertTrue(credential_two.is_issued)
        self.assertIsNotNone(credential_two.signature)
        self.assertEqual(credential_two.used_keyid, key_new.public_key.keyid)
        self.assertEqual(credential_two.pinned_keyid, key_new.public_key.keyid)
        self.assertEqual(credential_two.attempt.number, 1)

        # Step 6: resume request 1 and join the worker.
        gate_request_one.release.set()
        worker.join(timeout=10)
        self.assertFalse(worker.is_alive(), "request 1 worker did not finish")
        self.assertNotIn("error", worker_result, worker_result.get("error"))
        credential_one = worker_result["credential"]
        self.assertIsInstance(credential_one, IssuanceCredential)
        self.assertIs(credential_one.status, IssuanceStatus.ISSUED)
        self.assertTrue(credential_one.is_issued)
        self.assertIsNotNone(credential_one.signature)
        # The paused request kept the reviewed old identity despite rotation.
        self.assertEqual(credential_one.used_keyid, key_old.public_key.keyid)
        self.assertEqual(credential_one.pinned_keyid, key_old.public_key.keyid)
        self.assertEqual(credential_one.attempt.number, 1)

        # Deterministic ordering trace of the actual signing calls.
        self.assertEqual(
            order,
            [
                "request-one/old-key:sign-enter",
                "request-two/new-key:sign-enter",
                "request-two/new-key:sign-done",
                "request-one/old-key:sign-done",
            ],
        )
        self.assertEqual(signer_old.sign_calls, [PAYLOAD_REQUEST_ONE])
        self.assertEqual(signer_new.sign_calls, [PAYLOAD_REQUEST_TWO])

        # Ed25519 is deterministic: the voucher signature equals a fresh
        # direct signature by the pinned key over the exact committed bytes.
        self.assertEqual(
            credential_one.signature.signature,
            key_old.sign(PAYLOAD_REQUEST_ONE).signature,
        )
        self.assertEqual(
            credential_two.signature.signature,
            key_new.sign(PAYLOAD_REQUEST_TWO).signature,
        )

        # Step 7: independent verification with the registered public keys.
        self._assert_independent_verification(credential_one, credential_two, registry)

        # The latest stored credential per request matches the vouchers.
        self.assertIs(issuer.get_credential("request-1"), credential_one)
        self.assertIs(issuer.get_credential("request-2"), credential_two)
        self.assertEqual(
            registry.keyids(),
            (key_old.public_key.keyid, key_new.public_key.keyid),
        )

    def test_signer_rejection_returns_failed_voucher_and_retry_succeeds(
        self,
    ) -> None:
        """A signing double refusal must not yield a completed credential."""
        temp_key = _ed25519_temp_key("temp-key-rejection")
        rejecting = _RejectingSigner(temp_key.public_key)

        registry = KeyRegistry()
        registry.register_signer(rejecting, activate=True)
        issuer = SigningCommitmentIssuer(registry)
        issuer.commit("request-reject", PAYLOAD_REJECT)

        # First attempt: the stub refuses. complete() captures the failure
        # into a voucher that explicitly says there is no verifiable sig.
        failed_credential = issuer.complete("request-reject", PAYLOAD_REJECT)
        self.assertIsInstance(failed_credential, IssuanceCredential)
        self.assertIs(failed_credential.status, IssuanceStatus.FAILED)
        self.assertFalse(failed_credential.is_issued)
        self.assertFalse(failed_credential.is_complete)
        self.assertFalse(failed_credential.ok)
        self.assertIsNone(failed_credential.signature)
        self.assertFalse(failed_credential.verified)
        self.assertIsNone(failed_credential.used_keyid)
        self.assertEqual(failed_credential.error_type, "CommitmentSigningError")
        self.assertIn("_StubSigningRejectionError", failed_credential.error or "")
        self.assertEqual(len(failed_credential.attempts), 1)
        self.assertFalse(failed_credential.attempts[0].succeeded)
        self.assertEqual(rejecting.sign_calls, [PAYLOAD_REJECT])

        # The failed voucher cannot hand out a signature or pretend success.
        with self.assertRaises(CommitmentNotIssuedError):
            failed_credential.require_signature()
        # raise_for_status surfaces the captured signer rejection directly.
        with self.assertRaises(CommitmentSigningError) as exc_info:
            failed_credential.raise_for_status()
        self.assertIsInstance(exc_info.exception.__cause__, _StubSigningRejectionError)

        # Strict mode surfaces the same failure as an exception.
        with self.assertRaises(CommitmentSigningError) as strict_exc:
            issuer.complete("request-reject", PAYLOAD_REJECT, raise_on_failure=True)
        self.assertIsInstance(
            strict_exc.exception.__cause__, _StubSigningRejectionError
        )
        self.assertEqual(len(rejecting.sign_calls), 2)

        # The failed voucher stays a failed voucher even after a later retry.
        self.assertFalse(failed_credential.is_issued)
        self.assertEqual(
            json.loads(json.dumps(failed_credential.to_dict()))["status"],
            "failed",
        )

        # Operator retries with a healthy signer for the SAME pinned identity.
        registry.register_signer(temp_key)
        retried_credential = issuer.complete("request-reject", PAYLOAD_REJECT)
        self.assertIs(retried_credential.status, IssuanceStatus.ISSUED)
        self.assertTrue(retried_credential.is_issued)
        self.assertIsNotNone(retried_credential.signature)
        self.assertEqual(retried_credential.used_keyid, temp_key.public_key.keyid)
        self.assertEqual(retried_credential.attempt.number, 3)
        self.assertEqual(
            [attempt.number for attempt in retried_credential.attempts],
            [1, 2, 3],
        )
        self.assertEqual(
            [attempt.succeeded for attempt in retried_credential.attempts],
            [False, False, True],
        )

        # Independent verification with the registered public key.
        registry.get_key(temp_key.public_key.keyid).verify_signature(
            retried_credential.signature, PAYLOAD_REJECT
        )
        self.assertIs(issuer.get_credential("request-reject"), retried_credential)

    def test_payload_mutation_after_commit_is_rejected_without_signing(
        self,
    ) -> None:
        """Changing content between review and issuance fails the binding."""
        temp_key = _ed25519_temp_key("temp-key-mutation")
        recording_signer = _DelegatingSigner(temp_key, "mutation-signer")

        registry = KeyRegistry()
        registry.register_signer(recording_signer, activate=True)
        issuer = SigningCommitmentIssuer(registry)
        issuer.commit("request-mutate", PAYLOAD_MUTATE_ORIGINAL)

        # Present the changed bytes at issuance: fingerprint check fails first.
        mutated_credential = issuer.complete("request-mutate", PAYLOAD_MUTATED)
        self.assertIs(mutated_credential.status, IssuanceStatus.FAILED)
        self.assertFalse(mutated_credential.is_issued)
        self.assertIsNone(mutated_credential.signature)
        self.assertEqual(
            mutated_credential.error_type,
            "CommitmentContentMismatchError",
        )
        self.assertIn("fingerprint mismatch", mutated_credential.error or "")
        # The signer was never invoked with the mutated content.
        self.assertEqual(recording_signer.sign_calls, [])

        # Verifying a failed voucher as if it were issued is rejected outright.
        with self.assertRaises(CommitmentNotIssuedError):
            mutated_credential.verify(PAYLOAD_MUTATED)

        # Fulfilling the same request with the reviewed bytes succeeds retry.
        good_credential = issuer.complete("request-mutate", PAYLOAD_MUTATE_ORIGINAL)
        self.assertTrue(good_credential.is_issued)
        self.assertIsNotNone(good_credential.signature)
        self.assertEqual(recording_signer.sign_calls, [PAYLOAD_MUTATE_ORIGINAL])

        registry.get_key(temp_key.public_key.keyid).verify_signature(
            good_credential.signature, PAYLOAD_MUTATE_ORIGINAL
        )
        # The issued signature does not verify over the mutated payload.
        with self.assertRaises(UnverifiedSignatureError):
            registry.get_key(temp_key.public_key.keyid).verify_signature(
                good_credential.signature, PAYLOAD_MUTATED
            )

    def test_signer_for_other_key_cannot_complete_pinned_commitment(
        self,
    ) -> None:
        """The credential must be assembled from the pinned identity only."""
        pinned_key = _ed25519_temp_key("temp-key-pinned-identity")
        other_key = _ed25519_temp_key("temp-key-other-identity")

        registry = KeyRegistry()
        registry.register_signer(pinned_key, activate=True)
        issuer = SigningCommitmentIssuer(registry)
        issuer.commit("request-identity", PAYLOAD_IDENTITY)

        # Caller accidentally passes the current/other signer explicitly.
        wrong_explicit = issuer.complete(
            "request-identity", PAYLOAD_IDENTITY, signer=other_key
        )
        self.assertIs(wrong_explicit.status, IssuanceStatus.FAILED)
        self.assertFalse(wrong_explicit.is_issued)
        self.assertIsNone(wrong_explicit.signature)
        self.assertEqual(wrong_explicit.error_type, "CommitmentIdentityError")

        # Strict mode raises the same identity binding error instead of a voucher.
        with self.assertRaises(CommitmentIdentityError):
            issuer.complete(
                "request-identity",
                PAYLOAD_IDENTITY,
                signer=other_key,
                raise_on_failure=True,
            )

        # A resolver that mis-maps the pinned keyid to another signer is rejected.
        wrong_resolved = issuer.complete(
            "request-identity",
            PAYLOAD_IDENTITY,
            signer_resolver=lambda _keyid: other_key,
        )
        self.assertIs(wrong_resolved.status, IssuanceStatus.FAILED)
        self.assertEqual(wrong_resolved.error_type, "CommitmentIdentityError")
        self.assertIsNone(wrong_resolved.signature)

        # The registry resolves the pinned signer and issuance succeeds.
        correct = issuer.complete("request-identity", PAYLOAD_IDENTITY)
        self.assertTrue(correct.is_issued)
        self.assertEqual(correct.used_keyid, pinned_key.public_key.keyid)
        registry.get_key(pinned_key.public_key.keyid).verify_signature(
            correct.signature, PAYLOAD_IDENTITY
        )

    def test_signature_that_fails_pinned_verification_is_not_issued(
        self,
    ) -> None:
        """A signature from another key but reported with the pinned keyid fails."""
        pinned_key = _ed25519_temp_key("temp-key-verified-pin")
        actual_key = _ed25519_temp_key("temp-key-actually-signing")
        rewriting_signer = _RewritingSigner(pinned_key.public_key, actual_key)

        registry = KeyRegistry()
        registry.register_signer(rewriting_signer, activate=True)
        issuer = SigningCommitmentIssuer(registry)
        issuer.commit("request-bad-signature", PAYLOAD_IDENTITY)

        credential = issuer.complete("request-bad-signature", PAYLOAD_IDENTITY)
        self.assertIs(credential.status, IssuanceStatus.FAILED)
        self.assertFalse(credential.is_issued)
        # The unverifiable signature is not promoted to the voucher signature.
        self.assertIsNone(credential.signature)
        self.assertEqual(credential.error_type, "CommitmentVerificationError")
        self.assertFalse(credential.attempts[-1].verified)
        self.assertIs(issuer.get_credential("request-bad-signature"), credential)

        # The raw signature the double produced is independently rejected by
        # the registered pinned public key over the committed payload.
        raw_bad_signature = rewriting_signer.produced_signatures[0]
        self.assertEqual(raw_bad_signature.keyid, pinned_key.public_key.keyid)
        with self.assertRaises(UnverifiedSignatureError):
            registry.get_key(pinned_key.public_key.keyid).verify_signature(
                raw_bad_signature, PAYLOAD_IDENTITY
            )

    def test_commitment_and_credential_round_trip_through_json(self) -> None:
        """The review handoff artifact is JSON serializable and reconstructable."""
        temp_key = _ed25519_temp_key("temp-key-serialization")
        registry = KeyRegistry()
        registry.register_signer(temp_key, activate=True)
        issuer = SigningCommitmentIssuer(registry)

        commitment = issuer.commit(
            "request-json",
            PAYLOAD_REQUEST_TWO,
            metadata={"review-service": "identity-check"},
        )
        restored_commitment = SigningCommitment.from_dict(
            json.loads(json.dumps(commitment.to_dict()))
        )
        self.assertEqual(restored_commitment, commitment)
        self.assertEqual(
            restored_commitment.metadata,
            {"review-service": "identity-check"},
        )

        credential = issuer.complete("request-json", PAYLOAD_REQUEST_TWO)
        restored_credential = IssuanceCredential.from_dict(
            json.loads(json.dumps(credential.to_dict()))
        )
        self.assertTrue(restored_credential.is_issued)
        self.assertEqual(restored_credential.request_id, "request-json")
        self.assertEqual(restored_credential.signature, credential.signature)
        # The reconstructed voucher can re-verify with its reconstructed key.
        restored_credential.verify(PAYLOAD_REQUEST_TWO)
        with self.assertRaises(CommitmentContentMismatchError):
            restored_credential.verify(b"different bytes")


if __name__ == "__main__":
    unittest.main(verbosity=2)
