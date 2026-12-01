"""Rotation-safe signing commitments built on the signer API.

The publishing pipeline this module supports has two phases that may be
separated in time and may span key rotation in the same process:

1. **Commitment (review).**  The caller hands the selected public signing
   identity (a :class:`~securesystemslib.signer.Key`) and a fingerprint of
   the exact content to another service for review.
   :meth:`SigningCommitmentIssuer.commit` records a :class:`SigningCommitment`
   that binds a caller supplied ``request_id``, the pinned public key and a
   :class:`ContentFingerprint`.  The commitment is an immutable value object:
   it never references the signer that happens to be active later.

2. **Issuance (signing).**  When signing actually runs,
   :meth:`SigningCommitmentIssuer.complete` re-checks the presented bytes
   against the committed fingerprint, resolves the signer for the *pinned*
   ``keyid`` (never the current active signer), invokes the
   :class:`~securesystemslib.signer.Signer` interface and verifies the
   produced :class:`~securesystemslib.signer.Signature` with the pinned
   public key over the exact committed bytes.

The returned :class:`IssuanceCredential` states unambiguously whether it
carries a verifiable signature: ``is_issued`` is ``True`` only when a
signature exists and passed the pinning verification.  A signer rejection, a
content change after commitment, a signer bound to another key, or a
signature that fails verification never produces a credential that looks
completed -- the failed credential has ``status == IssuanceStatus.FAILED``
and ``signature is None``.  Calling ``complete`` again with the same
``request_id`` retries against the same commitment, and every attempt is
recorded in the credential.

The module only builds on the public ``Signer`` / ``Key`` / ``Signature``
interfaces, so it works with local keys, KMS/HSM signers and test doubles
alike.
"""

from __future__ import annotations

import hashlib
import hmac
import logging
import threading
from collections.abc import Callable
from dataclasses import dataclass, field
from enum import Enum
from typing import Any

from securesystemslib.exceptions import Error, UnverifiedSignatureError
from securesystemslib.signer._key import Key
from securesystemslib.signer._signature import Signature
from securesystemslib.signer._signer import Signer

logger = logging.getLogger(__name__)

DEFAULT_FINGERPRINT_ALGORITHM = "sha256"


class CommitmentError(Error):
    """Base class for signing commitment failures."""


class CommitmentNotFoundError(CommitmentError):
    """No commitment exists for the given ``request_id``."""


class CommitmentConflictError(CommitmentError):
    """A ``request_id`` is reused with a different key or content binding."""


class CommitmentIdentityError(CommitmentError):
    """The selected/signing identity does not match the committed key."""


class CommitmentContentMismatchError(CommitmentError):
    """The bytes presented at issuance do not match the committed fingerprint."""


class CommitmentSigningError(CommitmentError):
    """The signer could not produce a usable signature (rejection or failure)."""


class CommitmentVerificationError(CommitmentError):
    """A produced signature did not verify against the pinned public key."""


class CommitmentNotIssuedError(CommitmentError):
    """A credential without a verifiable signature was used as if issued."""


class IssuanceStatus(str, Enum):
    """Terminal state of one :class:`IssuanceCredential`."""

    ISSUED = "issued"
    """A signature was produced and verified against the pinned identity."""

    FAILED = "failed"
    """The latest attempt failed; the credential carries no usable signature."""


#: Resolves the signer for a committed ``keyid`` at issuance time.
SignerResolver = Callable[[str], Signer]


@dataclass(frozen=True)
class ContentFingerprint:
    """Hex digest of the exact content bound to a commitment.

    Attributes:
        algorithm: ``hashlib`` algorithm name (defaults to ``sha256``).
        digest: Hex encoded digest of the committed bytes.
    """

    algorithm: str
    digest: str

    def __post_init__(self) -> None:
        if not isinstance(self.algorithm, str) or not self.algorithm:
            raise ValueError("fingerprint algorithm must be a non-empty string")
        try:
            hashlib.new(self.algorithm)
        except ValueError as exc:
            raise ValueError(
                f"unsupported fingerprint algorithm {self.algorithm!r}"
            ) from exc
        if not isinstance(self.digest, str):
            raise TypeError("fingerprint digest must be a hex encoded string")
        try:
            bytes.fromhex(self.digest)
        except ValueError as exc:
            raise ValueError("fingerprint digest must be hex encoded") from exc

    @classmethod
    def of(
        cls, data: bytes, algorithm: str = DEFAULT_FINGERPRINT_ALGORITHM
    ) -> ContentFingerprint:
        """Compute the fingerprint of ``data`` with ``algorithm``."""
        if not isinstance(data, bytes):
            raise TypeError("content fingerprint requires bytes")
        return cls(algorithm, hashlib.new(algorithm, data).hexdigest())

    def matches(self, data: bytes) -> bool:
        """Return ``True`` if ``data`` has exactly the committed digest."""
        actual = hashlib.new(self.algorithm, data).hexdigest()
        return hmac.compare_digest(actual, self.digest)

    def to_dict(self) -> dict[str, str]:
        """Return a JSON-serializable representation."""
        return {"algorithm": self.algorithm, "digest": self.digest}

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> ContentFingerprint:
        """Create a fingerprint from its ``to_dict`` representation."""
        return cls(algorithm=data["algorithm"], digest=data["digest"])


@dataclass(frozen=True)
class SigningCommitment:
    """Immutable pre-issuance promise for one publishing request.

    A commitment binds the caller supplied ``request_id`` to the exact
    reviewed public key and the fingerprint of the exact content that will
    be signed.  It contains no signer and no signature: issuance must resolve
    the signer for :attr:`keyid` instead of using whichever signer is
    currently active.

    Attributes:
        request_id: Caller supplied unique identifier of this request.
        public_key: The exact reviewed public signing identity.
        fingerprint: Fingerprint of the content reviewed for this request.
        metadata: Optional string metadata carried with the request.
    """

    request_id: str
    public_key: Key
    fingerprint: ContentFingerprint
    metadata: dict[str, str] = field(default_factory=dict)

    def __post_init__(self) -> None:
        if not isinstance(self.request_id, str) or not self.request_id:
            raise ValueError("request_id must be a non-empty string")
        if not isinstance(self.public_key, Key):
            raise TypeError("public_key must be a securesystemslib Key")
        if not isinstance(self.fingerprint, ContentFingerprint):
            raise TypeError("fingerprint must be a ContentFingerprint")
        if not isinstance(self.metadata, dict) or not all(
            isinstance(key, str) and isinstance(value, str)
            for key, value in self.metadata.items()
        ):
            raise TypeError("metadata must be a dict[str, str]")

    @property
    def keyid(self) -> str:
        """Keyid of the pinned reviewed public identity."""
        return self.public_key.keyid

    def content_matches(self, data: bytes) -> bool:
        """Check that ``data`` matches the committed content fingerprint."""
        return self.fingerprint.matches(data)

    def to_dict(self) -> dict[str, Any]:
        """Return a JSON-serializable commitment for the review handoff."""
        return {
            "request_id": self.request_id,
            "keyid": self.keyid,
            "public_key": self.public_key.to_dict(),
            "fingerprint": self.fingerprint.to_dict(),
            "metadata": dict(self.metadata),
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> SigningCommitment:
        """Recreate a commitment from its ``to_dict`` representation."""
        # Key.from_dict consumes (pops) the key fields, so pass a copy.
        public_key = Key.from_dict(data["keyid"], dict(data["public_key"]))
        return cls(
            request_id=data["request_id"],
            public_key=public_key,
            fingerprint=ContentFingerprint.from_dict(data["fingerprint"]),
            metadata=dict(data.get("metadata", {})),
        )


@dataclass(frozen=True)
class SigningAttempt:
    """Result record of one ``complete`` invocation against a commitment.

    Attributes:
        number: 1-based attempt number for the request.
        keyid: Pinned keyid the attempt was bound to.
        verified: Whether a signature was produced and verified.
        signature: The produced signature, when one was returned (only
            carried on successful attempts by the issuer).
        error_type: Exception class name of the failure, if any.
        error: Human readable failure description, if any.
    """

    number: int
    keyid: str
    verified: bool
    signature: Signature | None = None
    error_type: str | None = None
    error: str | None = None

    @property
    def succeeded(self) -> bool:
        """``True`` iff this attempt produced a verified signature."""
        return self.verified and self.signature is not None

    def to_dict(self) -> dict[str, Any]:
        """Return a JSON-serializable attempt record."""
        return {
            "number": self.number,
            "keyid": self.keyid,
            "verified": self.verified,
            "signature": (
                self.signature.to_dict() if self.signature is not None else None
            ),
            "error_type": self.error_type,
            "error": self.error,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> SigningAttempt:
        """Recreate an attempt record from its ``to_dict`` representation."""
        signature_data = data.get("signature")
        signature = (
            Signature.from_dict(dict(signature_data))
            if signature_data is not None
            else None
        )
        return cls(
            number=data["number"],
            keyid=data["keyid"],
            verified=bool(data["verified"]),
            signature=signature,
            error_type=data.get("error_type"),
            error=data.get("error"),
        )


@dataclass
class IssuanceCredential:
    """The voucher returned by :meth:`SigningCommitmentIssuer.complete`.

    ``is_issued`` is ``True`` only when the credential carries a
    :class:`Signature` that was produced over the committed bytes and
    verified against the pinned public key.  On failure the credential is
    still returned (unless ``raise_on_failure=True`` is passed) with
    ``status == IssuanceStatus.FAILED``, ``signature is None`` and an
    ``error`` description; such a credential can never be mistaken for a
    completed issuance.

    Attributes:
        request_id: Request the credential belongs to.
        commitment: The immutable commitment this attempt fulfilled.
        status: ``ISSUED`` or ``FAILED``.
        attempt: The latest :class:`SigningAttempt`.
        attempts: All attempts made for the request, oldest first.
        signature: The verified signature, or ``None`` on failure.
        verified: Whether the signature passed pinning verification.
        error_type: Exception class name of the latest failure, if any.
        error: Latest failure description, if any.
        failure: The captured failure exception (not serialized).
    """

    request_id: str
    commitment: SigningCommitment
    status: IssuanceStatus
    attempt: SigningAttempt
    attempts: tuple[SigningAttempt, ...]
    signature: Signature | None
    verified: bool
    error_type: str | None = None
    error: str | None = None
    failure: CommitmentError | None = None

    @property
    def is_issued(self) -> bool:
        """``True`` iff this voucher carries a verifiable signature."""
        return (
            self.status is IssuanceStatus.ISSUED
            and self.signature is not None
            and self.verified
        )

    @property
    def is_complete(self) -> bool:
        """Alias for :attr:`is_issued`."""
        return self.is_issued

    @property
    def ok(self) -> bool:
        """Alias for :attr:`is_issued`."""
        return self.is_issued

    @property
    def pinned_keyid(self) -> str:
        """Keyid of the identity the request was committed to."""
        return self.commitment.keyid

    @property
    def used_keyid(self) -> str | None:
        """Keyid actually carried by the returned signature, if any."""
        return self.signature.keyid if self.signature is not None else None

    def require_signature(self) -> Signature:
        """Return the signature or raise :class:`CommitmentNotIssuedError`."""
        if not self.is_issued or self.signature is None:
            raise CommitmentNotIssuedError(
                f"request {self.request_id!r} has no verifiable signature "
                f"(status={self.status.value}, error={self.error})"
            ) from self.failure
        return self.signature

    def raise_for_status(self) -> None:
        """Raise the captured failure if this credential is not issued."""
        if self.is_issued:
            return
        if self.failure is not None:
            raise self.failure
        raise CommitmentNotIssuedError(
            f"request {self.request_id!r} was not issued: {self.error}"
        )

    def verify(self, data: bytes, public_key: Key | None = None) -> None:
        """Independently re-verify this credential over ``data``.

        The committed fingerprint of ``data`` is checked first, then the
        signature is verified with ``public_key`` (default: the pinned
        commitment key).  Raises the usual securesystemslib verification
        errors or :class:`CommitmentError` subclasses on binding failures.
        """
        signature = self.require_signature()
        key = public_key or self.commitment.public_key
        if key.keyid != self.commitment.keyid:
            raise CommitmentIdentityError(
                f"verification keyid {key.keyid!r} does not match the "
                f"committed keyid {self.commitment.keyid!r}"
            )
        if not self.commitment.content_matches(data):
            raise CommitmentContentMismatchError(
                "verification data does not match the committed fingerprint"
            )
        key.verify_signature(signature, data)

    def to_dict(self) -> dict[str, Any]:
        """Return a JSON-serializable credential (without the exception)."""
        return {
            "request_id": self.request_id,
            "status": self.status.value,
            "verified": self.verified,
            "commitment": self.commitment.to_dict(),
            "signature": (
                self.signature.to_dict() if self.signature is not None else None
            ),
            "used_keyid": self.used_keyid,
            "error_type": self.error_type,
            "error": self.error,
            "attempts": [attempt.to_dict() for attempt in self.attempts],
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> IssuanceCredential:
        """Recreate a credential from its ``to_dict`` representation."""
        commitment = SigningCommitment.from_dict(data["commitment"])
        attempts = tuple(
            SigningAttempt.from_dict(attempt_data)
            for attempt_data in data.get("attempts", [])
        )
        signature_data = data.get("signature")
        signature = (
            Signature.from_dict(dict(signature_data))
            if signature_data is not None
            else None
        )
        status = IssuanceStatus(data["status"])
        latest_attempt = (
            attempts[-1]
            if attempts
            else SigningAttempt(
                number=0,
                keyid=commitment.keyid,
                verified=bool(data.get("verified", False)),
                signature=signature,
                error_type=data.get("error_type"),
                error=data.get("error"),
            )
        )
        return cls(
            request_id=data["request_id"],
            commitment=commitment,
            status=status,
            attempt=latest_attempt,
            attempts=attempts,
            signature=signature,
            verified=bool(data.get("verified", False)),
            error_type=data.get("error_type"),
            error=data.get("error"),
        )

    def __repr__(self) -> str:
        return (
            f"IssuanceCredential(request_id={self.request_id!r}, "
            f"status={self.status.value!r}, keyid={self.pinned_keyid!r}, "
            f"attempts={len(self.attempts)})"
        )


class KeyRegistry:
    """Registered public identities and their signers with active rotation.

    The registry is the set of registered public keys that integrators use
    for independent verification.  :meth:`rotate` only changes the active
    identity selected by *new* commitments; already committed requests
    resolve their signer by the pinned ``keyid`` through
    :meth:`signer_for`, so rotating the active key can never mix identities
    into an in-flight request.

    The registry is thread-safe for its bookkeeping; signing itself is
    performed outside the registry lock.
    """

    def __init__(self) -> None:
        self._lock = threading.RLock()
        self._keys: dict[str, Key] = {}
        self._signers: dict[str, Signer] = {}
        self._active_keyid: str | None = None

    def register_key(self, key: Key, *, activate: bool | None = None) -> Key:
        """Register a public key (identity only, no signing capability).

        Args:
            key: Public key to register.
            activate: Whether to make this the active key.  Defaults to
                activating only when no active key exists yet.
        """
        if not isinstance(key, Key):
            raise TypeError("key must be a securesystemslib Key")
        with self._lock:
            self._keys[key.keyid] = key
            if activate is True or (activate is None and self._active_keyid is None):
                self._active_keyid = key.keyid
        logger.debug("registered public key %s", key.keyid)
        return key

    def register_signer(self, signer: Signer, *, activate: bool = False) -> Key:
        """Register a signer together with its public key.

        Registering another signer for an existing ``keyid`` replaces the
        signer used for retries of commitments pinned to that key.
        """
        if not isinstance(signer, Signer):
            raise TypeError("signer must be a securesystemslib Signer")
        key = signer.public_key
        with self._lock:
            self._keys[key.keyid] = key
            self._signers[key.keyid] = signer
            if activate or self._active_keyid is None:
                self._active_keyid = key.keyid
        logger.debug("registered signer for keyid %s", key.keyid)
        return key

    def rotate(self, keyid: str) -> Key:
        """Make ``keyid`` the active identity for new commitments.

        Raises:
            CommitmentIdentityError: If ``keyid`` was never registered.
        """
        with self._lock:
            try:
                key = self._keys[keyid]
            except KeyError as exc:
                raise CommitmentIdentityError(
                    f"cannot rotate to unregistered keyid {keyid!r}"
                ) from exc
            self._active_keyid = keyid
        logger.info("active signing identity rotated to %s", keyid)
        return key

    def get_key(self, keyid: str) -> Key:
        """Return the registered public key for ``keyid``."""
        with self._lock:
            try:
                return self._keys[keyid]
            except KeyError as exc:
                raise CommitmentIdentityError(
                    f"keyid {keyid!r} is not registered"
                ) from exc

    def signer_for(self, keyid: str) -> Signer:
        """Return the registered signer for the pinned ``keyid``."""
        with self._lock:
            try:
                return self._signers[keyid]
            except KeyError as exc:
                raise CommitmentSigningError(
                    f"no signer registered for committed keyid {keyid!r}"
                ) from exc

    def resolve_signer(self, keyid: str) -> Signer:
        """``SignerResolver`` compatible wrapper around :meth:`signer_for`."""
        return self.signer_for(keyid)

    @property
    def active_keyid(self) -> str | None:
        """Keyid selected for newly started requests, or ``None``."""
        with self._lock:
            return self._active_keyid

    @property
    def active_key(self) -> Key:
        """Public key selected for newly started requests."""
        keyid = self.active_keyid
        if keyid is None:
            raise CommitmentIdentityError("no active signing key registered")
        return self.get_key(keyid)

    @property
    def active_signer(self) -> Signer:
        """Signer for the active identity."""
        keyid = self.active_keyid
        if keyid is None:
            raise CommitmentSigningError("no active signing signer registered")
        return self.signer_for(keyid)

    def keyids(self) -> tuple[str, ...]:
        """Return all registered keyids in registration order."""
        with self._lock:
            return tuple(self._keys)

    def keys(self) -> tuple[Key, ...]:
        """Return all registered public keys in registration order."""
        with self._lock:
            return tuple(self._keys.values())

    def __contains__(self, keyid: object) -> bool:
        with self._lock:
            return keyid in self._keys


class SigningCommitmentIssuer:
    """Create and fulfill per-request signing commitments.

    This is the integrator facing entry point.  Typical two-phase use::

        registry = KeyRegistry()
        registry.register_signer(CryptoSigner.generate_ed25519(), activate=True)
        issuer = SigningCommitmentIssuer(registry)

        # Phase 1: bind request, reviewed identity and content fingerprint.
        commitment = issuer.commit("request-42", payload)
        review_payload = json.dumps(commitment.to_dict())  # hand to review

        # Phase 2 (later, possibly after rotation): actually sign.
        credential = issuer.complete("request-42", payload)
        if credential.is_issued:
            registry.get_key(credential.pinned_keyid).verify_signature(
                credential.signature, payload
            )

    The issuer keeps commitments, latest credentials and attempt history in
    memory.  It is safe to call from multiple threads: state bookkeeping is
    locked, while signing and verification run without the lock so a slow or
    gated signer never blocks unrelated requests.
    """

    def __init__(
        self,
        registry: KeyRegistry | None = None,
        *,
        hash_algorithm: str = DEFAULT_FINGERPRINT_ALGORITHM,
    ) -> None:
        self._registry = registry if registry is not None else KeyRegistry()
        self._hash_algorithm = hash_algorithm
        self._lock = threading.RLock()
        self._commitments: dict[str, SigningCommitment] = {}
        self._credentials: dict[str, IssuanceCredential] = {}
        self._attempts: dict[str, list[SigningAttempt]] = {}

    @property
    def registry(self) -> KeyRegistry:
        """The key registry used for selection and pinned signer resolution."""
        return self._registry

    def commit(
        self,
        request_id: str,
        payload: bytes,
        *,
        public_key: Key | None = None,
        signer: Signer | None = None,
        metadata: dict[str, str] | None = None,
    ) -> SigningCommitment:
        """Pre-commit a request to a public identity and content fingerprint.

        The selected key is frozen into the returned :class:`SigningCommitment`:
        pass ``signer``/``public_key`` explicitly, or omit both to use the
        registry's current active key (the identity for a *new* request at
        commit time).

        Repeating ``commit`` with the same ``request_id`` and the same binding
        returns the existing commitment; a conflicting binding raises
        :class:`CommitmentConflictError`.

        Args:
            request_id: Stable identifier of the publishing request.
            payload: Exact content that will eventually be signed.
            public_key: Explicit reviewed public key.
            signer: Explicit signer whose ``public_key`` is selected and
                registered (the signer itself is not retained by the
                commitment).
            metadata: Optional string metadata for the request record.
        """
        if not isinstance(request_id, str) or not request_id:
            raise ValueError("request_id must be a non-empty string")
        if not isinstance(payload, bytes):
            raise TypeError("payload must be bytes")

        with self._lock:
            existing = self._commitments.get(request_id)

        if existing is not None:
            if self._same_binding(existing, payload, public_key, signer):
                return existing
            raise CommitmentConflictError(
                f"request_id {request_id!r} is already committed to a "
                "different public key or content fingerprint"
            )

        if signer is not None:
            key = self._registry.register_signer(signer)
        elif public_key is not None:
            key = self._registry.register_key(public_key)
        else:
            key = self._registry.active_key

        fingerprint = ContentFingerprint.of(payload, self._hash_algorithm)
        commitment = SigningCommitment(
            request_id=request_id,
            public_key=key,
            fingerprint=fingerprint,
            metadata=dict(metadata or {}),
        )

        with self._lock:
            raced = self._commitments.get(request_id)
            if raced is not None:
                if raced == commitment:
                    return raced
                raise CommitmentConflictError(
                    f"request_id {request_id!r} was committed concurrently "
                    "with a different binding"
                )
            self._commitments[request_id] = commitment
            self._attempts.setdefault(request_id, [])

        logger.info(
            "committed request %s to keyid %s (%s:%s)",
            request_id,
            key.keyid,
            fingerprint.algorithm,
            fingerprint.digest[:16],
        )
        return commitment

    def complete(
        self,
        request_id: str,
        payload: bytes,
        *,
        signer: Signer | None = None,
        signer_resolver: SignerResolver | None = None,
        raise_on_failure: bool = False,
    ) -> IssuanceCredential:
        """Fulfill a commitment: check content, sign and verify.

        This is the retry entry point: calling it again for the same
        ``request_id`` performs a new attempt against the original pinned
        identity and content.

        By default all signing/verification failures are captured in the
        returned :class:`IssuanceCredential` (``status=FAILED``); pass
        ``raise_on_failure=True`` to raise the corresponding
        :class:`CommitmentError` instead.  A missing commitment always raises
        :class:`CommitmentNotFoundError`.

        Args:
            request_id: Request identifier from :meth:`commit`.
            payload: The exact bytes to sign; must match the committed
                fingerprint.
            signer: Optional explicit signer.  Its keyid must equal the
                committed keyid; this guards against accidentally using the
                current active signer after rotation.
            signer_resolver: Optional callable mapping the pinned keyid to a
                signer.  Defaults to the issuer's :class:`KeyRegistry`.
            raise_on_failure: Raise on a failed attempt instead of returning a
                failed credential.
        """
        with self._lock:
            commitment = self._commitments.get(request_id)
            prior_attempts = tuple(self._attempts.get(request_id, ()))

        if commitment is None:
            raise CommitmentNotFoundError(
                f"no commitment for request_id {request_id!r}; "
                "call commit() before complete()"
            )

        def resolve_signer(keyid: str) -> Signer:
            return self._resolve_signer(keyid, signer, signer_resolver)

        credential = self._run_attempt(
            commitment, payload, prior_attempts, resolve_signer
        )

        with self._lock:
            self._attempts.setdefault(request_id, []).append(credential.attempt)
            self._credentials[request_id] = credential

        if raise_on_failure and not credential.is_issued:
            credential.raise_for_status()

        return credential

    def get_commitment(self, request_id: str) -> SigningCommitment:
        """Return the commitment for ``request_id`` or raise."""
        with self._lock:
            commitment = self._commitments.get(request_id)
        if commitment is None:
            raise CommitmentNotFoundError(
                f"no commitment for request_id {request_id!r}"
            )
        return commitment

    def get_credential(self, request_id: str) -> IssuanceCredential | None:
        """Return the latest credential for ``request_id``, if any."""
        with self._lock:
            return self._credentials.get(request_id)

    def request_ids(self) -> tuple[str, ...]:
        """Return all committed request ids in commit order."""
        with self._lock:
            return tuple(self._commitments)

    def _same_binding(
        self,
        existing: SigningCommitment,
        payload: bytes,
        public_key: Key | None,
        signer: Signer | None,
    ) -> bool:
        selected_keyid: str | None
        try:
            if signer is not None:
                selected_keyid = signer.public_key.keyid
            elif public_key is not None:
                selected_keyid = public_key.keyid
            else:
                selected_keyid = self._registry.active_keyid
        except CommitmentError:
            return False
        if selected_keyid != existing.keyid:
            return False
        return existing.fingerprint == ContentFingerprint.of(
            payload, existing.fingerprint.algorithm
        )

    def _run_attempt(
        self,
        commitment: SigningCommitment,
        payload: bytes,
        prior_attempts: tuple[SigningAttempt, ...],
        resolve_signer: SignerResolver,
    ) -> IssuanceCredential:
        number = len(prior_attempts) + 1
        try:
            signature = self._sign_committed(commitment, payload, resolve_signer)
        except CommitmentError as exc:
            attempt = SigningAttempt(
                number=number,
                keyid=commitment.keyid,
                verified=False,
                error_type=type(exc).__name__,
                error=str(exc),
            )
            return IssuanceCredential(
                request_id=commitment.request_id,
                commitment=commitment,
                status=IssuanceStatus.FAILED,
                attempt=attempt,
                attempts=(*prior_attempts, attempt),
                signature=None,
                verified=False,
                error_type=type(exc).__name__,
                error=str(exc),
                failure=exc,
            )
        except Exception as exc:
            # The Signer interface explicitly allows implementation specific
            # raises (network, token, ...); capture them as failed attempts
            # rather than letting the commitment pipeline invent a voucher.
            wrapped = CommitmentSigningError(
                f"signing attempt {number} for request "
                f"{commitment.request_id!r} failed: "
                f"{type(exc).__name__}: {exc}"
            )
            wrapped.__cause__ = exc
            attempt = SigningAttempt(
                number=number,
                keyid=commitment.keyid,
                verified=False,
                error_type=type(wrapped).__name__,
                error=str(wrapped),
            )
            return IssuanceCredential(
                request_id=commitment.request_id,
                commitment=commitment,
                status=IssuanceStatus.FAILED,
                attempt=attempt,
                attempts=(*prior_attempts, attempt),
                signature=None,
                verified=False,
                error_type=type(wrapped).__name__,
                error=str(wrapped),
                failure=wrapped,
            )

        attempt = SigningAttempt(
            number=number,
            keyid=commitment.keyid,
            verified=True,
            signature=signature,
        )
        return IssuanceCredential(
            request_id=commitment.request_id,
            commitment=commitment,
            status=IssuanceStatus.ISSUED,
            attempt=attempt,
            attempts=(*prior_attempts, attempt),
            signature=signature,
            verified=True,
        )

    def _sign_committed(
        self,
        commitment: SigningCommitment,
        payload: bytes,
        resolve_signer: SignerResolver,
    ) -> Signature:
        if not isinstance(payload, bytes):
            raise CommitmentContentMismatchError("payload must be bytes")

        if not commitment.fingerprint.matches(payload):
            actual = hashlib.new(commitment.fingerprint.algorithm, payload).hexdigest()
            raise CommitmentContentMismatchError(
                f"content fingerprint mismatch for request "
                f"{commitment.request_id!r}: committed "
                f"{commitment.fingerprint.algorithm}:"
                f"{commitment.fingerprint.digest}, presented "
                f"{commitment.fingerprint.algorithm}:{actual}"
            )

        resolved = resolve_signer(commitment.keyid)

        signature = resolved.sign(payload)
        if not isinstance(signature, Signature):
            raise CommitmentSigningError(
                f"signer {type(resolved).__name__} returned "
                f"{type(signature).__name__}, expected Signature"
            )

        if signature.keyid != commitment.keyid:
            raise CommitmentIdentityError(
                f"signature keyid {signature.keyid!r} does not match the "
                f"committed reviewed keyid {commitment.keyid!r}; refusing to "
                "issue a credential assembled for another identity"
            )

        try:
            commitment.public_key.verify_signature(signature, payload)
        except UnverifiedSignatureError as exc:
            raise CommitmentVerificationError(
                f"signature produced for request {commitment.request_id!r} "
                f"failed verification with committed key "
                f"{commitment.keyid!r}: {exc}"
            ) from exc

        return signature

    def _resolve_signer(
        self,
        keyid: str,
        signer: Signer | None,
        signer_resolver: SignerResolver | None,
    ) -> Signer:
        if signer is not None:
            if not isinstance(signer, Signer):
                raise CommitmentIdentityError(
                    "explicit signer must be a securesystemslib Signer "
                    f"instance, got {type(signer).__name__}"
                )
            if signer.public_key.keyid != keyid:
                raise CommitmentIdentityError(
                    f"explicit signer keyid {signer.public_key.keyid!r} does "
                    f"not match the committed keyid {keyid!r}; use the signer "
                    "for the reviewed identity"
                )
            return signer

        if signer_resolver is not None:
            resolved = signer_resolver(keyid)
            if not isinstance(resolved, Signer):
                raise CommitmentSigningError(
                    f"signer resolver returned {type(resolved).__name__}, "
                    "expected Signer"
                )
            if resolved.public_key.keyid != keyid:
                raise CommitmentIdentityError(
                    f"resolver returned signer for keyid "
                    f"{resolved.public_key.keyid!r} but commitment pins "
                    f"{keyid!r}"
                )
            return resolved

        return self._registry.signer_for(keyid)
