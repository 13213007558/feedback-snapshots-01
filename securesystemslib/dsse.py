"""Dead Simple Signing Envelope"""

from __future__ import annotations

import logging
from dataclasses import dataclass
from typing import Any, Literal, overload

from securesystemslib import exceptions
from securesystemslib._internal.utils import b64dec, b64enc, make_hashable
from securesystemslib.signer import Key, Signature, Signer

logger = logging.getLogger(__name__)

# Verification evidence statuses. See "VerificationEvidence".
EVIDENCE_VERIFIED = "verified"
"""Key entry verified a signature and contributed a new identity to the count."""

EVIDENCE_DUPLICATE = "duplicate"
"""Key entry verified a signature but repeats an identity already counted."""

EVIDENCE_UNPROVEN = "unproven"
"""Key entry is not proven by this key set: no matching valid signature."""


@dataclass(frozen=True)
class VerificationEvidence:
    """Public audit record for one key entry passed to ``Envelope.verify()``.

    The record intentionally contains only the public identity (``keyid``) and
    the verification ``status``. A caller can independently re-check a
    ``verified`` entry by locating that key in its own key set and the matching
    signature in the envelope, then calling ``key.verify_signature()`` with the
    envelope's PAE bytes. This is exactly the check the evidence reports.
    """

    keyid: str
    status: str


@dataclass
class VerificationResult:
    """Result of ``Envelope.verify(..., return_evidence=True)``.

    Attributes:
        passed: Whether the unique verified identities reach the threshold.
        threshold: The threshold that was requested.
        accepted_keys: The unique public keys that verified a signature, keyed
            by keyid. This is a superset of what the default ``verify()``
            returns for the same threshold, since evidence mode counts every
            distinct verifying identity instead of stopping at the threshold.
        evidence: One record per entry in the ``keys`` argument, in the same
            order. Each record says whether that entry contributed a new
            identity to the threshold (``"verified"``), merely repeated an
            already counted identity (``"duplicate"``), or could not be proven
            by this key set (``"unproven"``).
        unproven_signatures: Sorted envelope signature keyids that have no key
            in the supplied set, so the current set cannot prove them at all
            (for example a signature left behind by an identity that has
            rotated out). Only the public identity is exposed.
    """

    passed: bool
    threshold: int
    accepted_keys: dict[str, Key]
    evidence: list[VerificationEvidence]
    unproven_signatures: list[str]


class Envelope:
    """DSSE Envelope to provide interface for signing arbitrary data.

    Attributes:
        payload: Arbitrary byte sequence of serialized body.
        payload_type: string that identifies how to interpret payload.
        signatures: dict of Signature key id and Signatures.

    """

    def __init__(
        self,
        payload: bytes,
        payload_type: str,
        signatures: dict[str, Signature],
    ):
        self.payload = payload
        self.payload_type = payload_type
        self.signatures = signatures

    def __eq__(self, other: Any) -> bool:
        if not isinstance(other, Envelope):
            return False

        return (
            self.payload == other.payload
            and self.payload_type == other.payload_type
            and self.signatures == other.signatures
        )

    def __hash__(self) -> int:
        return hash(
            (
                self.payload,
                self.payload_type,
                make_hashable(self.signatures),
            )
        )

    @classmethod
    def from_dict(cls, data: dict) -> Envelope:
        """Creates a DSSE Envelope from its JSON/dict representation.

        Arguments:
            data: A dict containing a valid payload, payloadType and signatures

        Raises:
            KeyError: If any of the "payload", "payloadType" and "signatures"
                fields are missing from the "data".

            FormatError: If signature in "signatures" is incorrect.

        Returns:
            A "Envelope" instance.
        """

        payload = b64dec(data["payload"])
        payload_type = data["payloadType"]

        signatures = {}
        for signature in data["signatures"]:
            signature["sig"] = b64dec(signature["sig"]).hex()
            sig = Signature.from_dict(signature)
            if sig.keyid in signatures:
                raise ValueError(f"Multiple signatures found for keyid {sig.keyid}")
            signatures[sig.keyid] = sig
        return cls(payload, payload_type, signatures)

    def to_dict(self) -> dict:
        """Returns the JSON-serializable dictionary representation of self."""

        signatures = []
        for signature in self.signatures.values():
            sig_dict = signature.to_dict()
            sig_dict["sig"] = b64enc(bytes.fromhex(sig_dict["sig"]))
            signatures.append(sig_dict)

        return {
            "payload": b64enc(self.payload),
            "payloadType": self.payload_type,
            "signatures": signatures,
        }

    def pae(self) -> bytes:
        """Pre-Auth-Encoding byte sequence of self."""

        payload_type = self.payload_type.encode("utf-8")
        return b"DSSEv1 %d %b %d %b" % (
            len(payload_type),
            payload_type,
            len(self.payload),
            self.payload,
        )

    def sign(self, signer: Signer) -> Signature:
        """Sign the payload and create the signature.

        Arguments:
            signer: A "Signer" class instance.

        Returns:
            A "Signature" instance.
        """

        signature = signer.sign(self.pae())
        self.signatures[signature.keyid] = signature

        return signature

    @overload
    def verify(
        self,
        keys: list[Key],
        threshold: int,
        *,
        return_evidence: Literal[False] = False,
    ) -> dict[str, Key]: ...

    @overload
    def verify(
        self, keys: list[Key], threshold: int, *, return_evidence: Literal[True]
    ) -> VerificationResult: ...

    def verify(
        self, keys: list[Key], threshold: int, *, return_evidence: bool = False
    ) -> dict[str, Key] | VerificationResult:
        """Verify the payload with the provided Keys.

        Arguments:
            keys: A list of public keys to verify the signatures.
            threshold: Number of signatures needed to pass the verification.
            return_evidence: If False (default), keep the historical behaviour:
                return the accepted keys or raise VerificationError. If True,
                evaluate every key entry and return a ``VerificationResult``
                with per-entry evidence instead of raising on a failed
                threshold.

        Raises:
            ValueError: If "threshold" is not valid.
            VerificationError: If "return_evidence" is False and the enclosed
                signatures do not pass the verification.

        Note:
            Mandating keyid in signatures and matching them with keyid of Key
            in order to consider them for verification, is not DSSE spec
            compliant (Issue #416).

        Returns:
            Without evidence, a dict of the threshold of unique public keys
            that verified a signature. With evidence, a
            ``VerificationResult`` covering every supplied key entry.
        """

        # checks for threshold value.
        if threshold <= 0:
            raise ValueError("Threshold must be greater than 0")

        if len(keys) < threshold:
            raise ValueError("Number of keys can't be less than threshold")

        if return_evidence:
            return self._verify_with_evidence(keys, threshold)

        accepted_keys = {}
        pae = self.pae()

        for signature in self.signatures.values():
            for key in keys:
                # If Signature keyid doesn't match with Key, skip.
                if not key.keyid == signature.keyid:
                    continue

                # If a key verifies the signature, we exit and use the result.
                try:
                    key.verify_signature(signature, pae)
                    accepted_keys[key.keyid] = key
                    break
                except exceptions.UnverifiedSignatureError:
                    continue

            # Break, if amount of accepted_keys are more than threshold.
            if len(accepted_keys) >= threshold:
                break

        if threshold > len(accepted_keys):
            raise exceptions.VerificationError(
                "Accepted signatures do not match threshold,"
                f" Found: {len(accepted_keys)}, Expected {threshold}"
            )

        return accepted_keys

    def _verify_with_evidence(
        self, keys: list[Key], threshold: int
    ) -> VerificationResult:
        """Evaluate every key entry and classify it for audit purposes.

        Unlike the default path, this does not stop once the threshold is met
        and does not raise when the threshold is not met: the caller receives
        the full picture and can decide based on ``passed``.
        """
        pae = self.pae()
        accepted_keys: dict[str, Key] = {}
        known_keyids = {key.keyid for key in keys}
        evidence: list[VerificationEvidence] = []

        for key in keys:
            if self._key_verifies_any_signature(key, pae):
                if key.keyid in accepted_keys:
                    status = EVIDENCE_DUPLICATE
                else:
                    accepted_keys[key.keyid] = key
                    status = EVIDENCE_VERIFIED
            else:
                status = EVIDENCE_UNPROVEN

            evidence.append(VerificationEvidence(key.keyid, status))

        # Signatures whose identity is absent from the supplied key set cannot
        # be proven by this call even if they are well formed: an approver must
        # be able to see that a signature exists but is not backed by any
        # currently approved key (for example after a rotation).
        unproven_signatures = sorted(
            {signature.keyid for signature in self.signatures.values()} - known_keyids
        )

        return VerificationResult(
            passed=len(accepted_keys) >= threshold,
            threshold=threshold,
            accepted_keys=accepted_keys,
            evidence=evidence,
            unproven_signatures=unproven_signatures,
        )

    def _key_verifies_any_signature(self, key: Key, pae: bytes) -> bool:
        """Return True if any signature for this keyid verifies with ``key``."""
        for signature in self.signatures.values():
            if signature.keyid != key.keyid:
                continue

            try:
                key.verify_signature(signature, pae)
                return True
            except exceptions.UnverifiedSignatureError:
                continue

        return False
