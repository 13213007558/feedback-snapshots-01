"""Test cases for "metadata.py"."""

import copy
import unittest
from pathlib import Path

from cryptography.hazmat.primitives.serialization import load_pem_private_key

from securesystemslib.dsse import (
    EVIDENCE_DUPLICATE,
    EVIDENCE_UNPROVEN,
    EVIDENCE_VERIFIED,
    Envelope,
    VerificationEvidence,
)
from securesystemslib.exceptions import VerificationError
from securesystemslib.signer import CryptoSigner, Signature

PEMS_DIR = Path(__file__).parent / "data" / "pems"


class TestEnvelope(unittest.TestCase):
    """Test metadata interface provided by DSSE envelope."""

    @classmethod
    def setUpClass(cls):
        cls.signers: list[CryptoSigner] = []
        for keytype in ["rsa", "ecdsa", "ed25519"]:
            path = PEMS_DIR / f"{keytype}_private.pem"

            with open(path, "rb") as f:
                data = f.read()

            private_key = load_pem_private_key(data, None)
            signer = CryptoSigner(private_key)

            cls.signers.append(signer)

        cls.signature_dict = {
            "keyid": "11fa391a0ed7a447",
            "sig": "MEYCIQCTQuRWZSj87PanpQ==",
        }
        cls.envelope_dict = {
            "payload": "aGVsbG8gd29ybGQ=",
            "payloadType": "http://example.com/HelloWorld",
            "signatures": [cls.signature_dict],
        }
        cls.pae = b"DSSEv1 29 http://example.com/HelloWorld 11 hello world"

    def test_envelope_from_dict_with_duplicate_signatures(self):
        """Test envelope from_dict generates error with duplicate signature keyids"""
        envelope_dict = copy.deepcopy(self.envelope_dict)

        # add duplicate keyid.
        envelope_dict["signatures"].append(copy.deepcopy(self.signature_dict))

        # assert that calling from_dict will raise an error.
        expected_error_message = (
            f"Multiple signatures found for keyid {self.signature_dict['keyid']}"
        )
        with self.assertRaises(ValueError) as context:
            Envelope.from_dict(envelope_dict)

        self.assertEqual(str(context.exception), expected_error_message)

    def test_envelope_from_to_dict(self):
        """Test envelope to_dict and from_dict methods."""

        envelope_dict = copy.deepcopy(self.envelope_dict)

        # create envelope object from its dict.
        envelope_obj = Envelope.from_dict(envelope_dict)
        for signature in envelope_obj.signatures.values():
            self.assertIsInstance(signature, Signature)

        # Assert envelope dict created by to_dict will be equal.
        self.assertDictEqual(self.envelope_dict, envelope_obj.to_dict())

    def test_envelope_eq_(self):
        """Test envelope equality."""

        envelope_obj = Envelope.from_dict(copy.deepcopy(self.envelope_dict))

        # Assert that object and None will not be equal.
        self.assertNotEqual(None, envelope_obj)

        # Assert a copy of envelope_obj will be equal to envelope_obj.
        envelope_obj_2 = copy.deepcopy(envelope_obj)
        self.assertEqual(envelope_obj, envelope_obj_2)

        # Assert that changing the "payload" will make the objects not equal.
        envelope_obj_2.payload = b"wrong_payload"
        self.assertNotEqual(envelope_obj, envelope_obj_2)
        envelope_obj_2.payload = envelope_obj.payload

        # Assert that changing the "payload_type" will make the objects not equal.
        envelope_obj_2.payload_type = "wrong_payload_type"
        self.assertNotEqual(envelope_obj, envelope_obj_2)
        envelope_obj_2.payload = envelope_obj.payload

        # Assert that changing the "signatures" will make the objects not equal.
        sig_obg = Signature("", self.signature_dict["sig"])
        envelope_obj_2.signatures = [sig_obg]
        self.assertNotEqual(envelope_obj, envelope_obj_2)

    def test_envelope_hash(self):
        """Envelopes should be hashable despite the signatures dict."""
        envelope_obj = Envelope.from_dict(copy.deepcopy(self.envelope_dict))
        envelope_obj_2 = copy.deepcopy(envelope_obj)

        # Equal envelopes hash equally and collapse in a set.
        self.assertEqual(hash(envelope_obj), hash(envelope_obj_2))
        self.assertEqual(len({envelope_obj, envelope_obj_2}), 1)

    def test_preauthencoding(self):
        """Test envelope Pre-Auth-Encoding."""

        envelope_obj = Envelope.from_dict(copy.deepcopy(self.envelope_dict))

        # Checking for Pre-Auth-Encoding generated is correct.
        self.assertEqual(self.pae, envelope_obj.pae())

    def test_preauthencoding_non_ascii_payload_type(self):
        """Test that Pre-Auth-Encoding counts payload type length in bytes."""

        envelope_obj = Envelope(b"hello world", "application/vnd.caf\u00e9+json", {})

        # 25 characters, 26 bytes in UTF-8.
        self.assertEqual(
            b"DSSEv1 26 application/vnd.caf\xc3\xa9+json 11 hello world",
            envelope_obj.pae(),
        )

    def test_sign_and_verify(self):
        """Test for creating and verifying DSSE signatures."""

        # Create an Envelope with no signatures.
        envelope_dict = copy.deepcopy(self.envelope_dict)
        envelope_dict["signatures"] = []
        envelope_obj = Envelope.from_dict(envelope_dict)

        key_list = []
        for signer in self.signers:
            envelope_obj.sign(signer)

            # Create a List of "Key" from key_dict.
            key_list.append(signer.public_key)

        # Check for signatures of Envelope.
        self.assertEqual(len(self.signers), len(envelope_obj.signatures))
        for signature in envelope_obj.signatures.values():
            self.assertIsInstance(signature, Signature)

        # Test for invalid threshold value for keys_list.
        # threshold is 0.
        with self.assertRaises(ValueError):
            envelope_obj.verify(key_list, 0)

        # threshold is greater than no of keys.
        with self.assertRaises(ValueError):
            envelope_obj.verify(key_list, 4)

        # Test with valid keylist and threshold.
        verified_keys = envelope_obj.verify(key_list, len(key_list))
        self.assertEqual(len(verified_keys), len(key_list))

        # Test for unknown keys and threshold of 1.
        new_key_list = []
        for key in key_list:
            new_key = copy.deepcopy(key)
            # if it has a different keyid, it is a different key in sslib
            new_key.keyid = reversed(key.keyid)
            new_key_list.append(new_key)

        with self.assertRaises(VerificationError):
            envelope_obj.verify(new_key_list, 1)

        all_keys = key_list + new_key_list
        envelope_obj.verify(all_keys, 3)

        # Test with duplicate keys.
        duplicate_keys = key_list + key_list
        with self.assertRaises(VerificationError):
            envelope_obj.verify(duplicate_keys, 4)  # 3 unique keys, threshold 4.

    def test_verify_without_evidence_is_unchanged(self):
        """Default verify() keeps returning the accepted key mapping."""

        envelope = self._make_envelope(*self.signers)
        keys = [signer.public_key for signer in self.signers]

        accepted = envelope.verify(keys, 2)
        self.assertIsInstance(accepted, dict)
        self.assertEqual(set(accepted), {key.keyid for key in keys[:2]})

        stranger = CryptoSigner.generate_ed25519().public_key
        with self.assertRaises(VerificationError):
            envelope.verify([keys[0], stranger], 2)

    def test_evidence_for_rotation(self):
        """One artifact passes the old approval set, not the new one.

        Both sets contain only locally generated keys. The old set also keeps
        the identity that just rotated out; the new set replaces it. The same
        ordinary payload (and thus the same envelope) is checked against both.
        """

        old_signer = CryptoSigner.generate_ed25519()
        new_signer = CryptoSigner.generate_ed25519()
        retired_signer = CryptoSigner.generate_ed25519()

        # One ordinary artifact, approved by the old identity and the one
        # identity that survives the rotation.
        envelope = self._make_envelope(old_signer, new_signer)

        # Before rotation both signing identities are approved.
        old_keys = [old_signer.public_key, new_signer.public_key]
        old_result = envelope.verify(old_keys, 2, return_evidence=True)

        self.assertTrue(old_result.passed)
        self.assertEqual(old_result.threshold, 2)
        self.assertEqual(
            [e.status for e in old_result.evidence], [EVIDENCE_VERIFIED] * 2
        )
        self.assertEqual(old_result.unproven_signatures, [])
        # The evidence accepted every distinct verifying identity.
        self.assertEqual(set(old_result.accepted_keys), {key.keyid for key in old_keys})
        self.assertEqual(old_result.accepted_keys, envelope.verify(old_keys, 2))

        # After rotation the retired identity is no longer approved; only one
        # genuinely approved signer remains.
        new_keys = [new_signer.public_key, retired_signer.public_key]
        new_result = envelope.verify(new_keys, 2, return_evidence=True)

        self.assertFalse(new_result.passed)
        self.assertEqual(
            new_result.evidence,
            [
                VerificationEvidence(new_signer.public_key.keyid, EVIDENCE_VERIFIED),
                VerificationEvidence(
                    retired_signer.public_key.keyid, EVIDENCE_UNPROVEN
                ),
            ],
        )
        # The retired identity is approved in form but did not sign this
        # payload; the surviving signer alone cannot reach the threshold.
        self.assertEqual(list(new_result.accepted_keys), [new_signer.public_key.keyid])
        # The old signature is visible but unprovable under the new key set.
        self.assertEqual(new_result.unproven_signatures, [old_signer.public_key.keyid])

        # Legacy behaviour still refuses the same rotated set.
        with self.assertRaises(VerificationError):
            envelope.verify(new_keys, 2)

    def test_evidence_duplicates_and_order(self):
        """Duplicates are counted once and evidence follows the key order."""

        signer_a = CryptoSigner.generate_ed25519()
        signer_b = CryptoSigner.generate_ed25519()
        envelope = self._make_envelope(signer_a, signer_b)

        key_a = signer_a.public_key
        key_b = signer_b.public_key

        # Baseline: both unique identities contribute.
        result = envelope.verify([key_a, key_b], 2, return_evidence=True)
        self.assertTrue(result.passed)
        self.assertEqual(len(result.accepted_keys), 2)

        # Putting a verified entry before and after duplicates must not change
        # either the verdict or which identity each entry reports.
        ordered = [key_a, key_a, key_b, key_b, key_a]
        result = envelope.verify(ordered, 2, return_evidence=True)

        self.assertTrue(result.passed)
        self.assertEqual(
            result.evidence,
            [
                VerificationEvidence(key_a.keyid, EVIDENCE_VERIFIED),
                VerificationEvidence(key_a.keyid, EVIDENCE_DUPLICATE),
                VerificationEvidence(key_b.keyid, EVIDENCE_VERIFIED),
                VerificationEvidence(key_b.keyid, EVIDENCE_DUPLICATE),
                VerificationEvidence(key_a.keyid, EVIDENCE_DUPLICATE),
            ],
        )

        # Interleaving duplicates with unproven entries keeps positions stable.
        stranger = CryptoSigner.generate_ed25519()
        mixed = [stranger.public_key, key_a, key_a, key_b]
        result = envelope.verify(mixed, 2, return_evidence=True)
        self.assertTrue(result.passed)
        self.assertEqual(
            result.evidence,
            [
                VerificationEvidence(stranger.public_key.keyid, EVIDENCE_UNPROVEN),
                VerificationEvidence(key_a.keyid, EVIDENCE_VERIFIED),
                VerificationEvidence(key_a.keyid, EVIDENCE_DUPLICATE),
                VerificationEvidence(key_b.keyid, EVIDENCE_VERIFIED),
            ],
        )

        # Duplicates alone can never manufacture a second identity.
        dup_only = [key_a, key_a]
        result = envelope.verify(dup_only, 2, return_evidence=True)
        self.assertFalse(result.passed)
        self.assertEqual(
            result.evidence,
            [
                VerificationEvidence(key_a.keyid, EVIDENCE_VERIFIED),
                VerificationEvidence(key_a.keyid, EVIDENCE_DUPLICATE),
            ],
        )

        # Swapping the duplicate/verified order changes neither the verdict nor
        # the per-entry status corresponding to each position.
        forward = [key_a, key_b, key_b]
        backward = [key_b, key_b, key_a]
        forward_result = envelope.verify(forward, 2, return_evidence=True)
        backward_result = envelope.verify(backward, 2, return_evidence=True)

        self.assertTrue(forward_result.passed)
        self.assertTrue(backward_result.passed)
        self.assertEqual(
            forward_result.evidence,
            [
                VerificationEvidence(key_a.keyid, EVIDENCE_VERIFIED),
                VerificationEvidence(key_b.keyid, EVIDENCE_VERIFIED),
                VerificationEvidence(key_b.keyid, EVIDENCE_DUPLICATE),
            ],
        )
        self.assertEqual(
            backward_result.evidence,
            [
                VerificationEvidence(key_b.keyid, EVIDENCE_VERIFIED),
                VerificationEvidence(key_b.keyid, EVIDENCE_DUPLICATE),
                VerificationEvidence(key_a.keyid, EVIDENCE_VERIFIED),
            ],
        )
        self.assertEqual(forward_result.accepted_keys, backward_result.accepted_keys)

    def test_evidence_preserves_validation_errors(self):
        """Invalid thresholds raise in both modes; evidence never hides them."""

        envelope = self._make_envelope()

        for return_evidence in (False, True):
            with self.assertRaises(ValueError):
                envelope.verify([], 1, return_evidence=return_evidence)
            with self.assertRaises(ValueError):
                envelope.verify(
                    [self.signers[0].public_key],
                    0,
                    return_evidence=return_evidence,
                )

    def _make_envelope(self, *signers: CryptoSigner) -> Envelope:
        """Build one ordinary, locally signed envelope for the given signers."""

        envelope = Envelope(
            b"release artifact bytes", "application/vnd.example+json", {}
        )
        for signer in signers:
            envelope.sign(signer)
        return envelope


# Run the unit tests.
if __name__ == "__main__":
    unittest.main()
