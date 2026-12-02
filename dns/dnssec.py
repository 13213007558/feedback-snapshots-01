# Copyright (C) Dnspython Contributors, see LICENSE for text of ISC license

# Copyright (C) 2003-2017 Nominum, Inc.
#
# Permission to use, copy, modify, and distribute this software and its
# documentation for any purpose with or without fee is hereby granted,
# provided that the above copyright notice and this permission notice
# appear in all copies.
#
# THE SOFTWARE IS PROVIDED "AS IS" AND NOMINUM DISCLAIMS ALL WARRANTIES
# WITH REGARD TO THIS SOFTWARE INCLUDING ALL IMPLIED WARRANTIES OF
# MERCHANTABILITY AND FITNESS. IN NO EVENT SHALL NOMINUM BE LIABLE FOR
# ANY SPECIAL, DIRECT, INDIRECT, OR CONSEQUENTIAL DAMAGES OR ANY DAMAGES
# WHATSOEVER RESULTING FROM LOSS OF USE, DATA OR PROFITS, WHETHER IN AN
# ACTION OF CONTRACT, NEGLIGENCE OR OTHER TORTIOUS ACTION, ARISING OUT
# OF OR IN CONNECTION WITH THE USE OR PERFORMANCE OF THIS SOFTWARE.

"""Common DNSSEC-related functions and constants."""

# pylint: disable=unused-import

import base64
import contextlib
import functools
import hashlib
import math
import struct
import time
from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass
from datetime import datetime
from typing import Union, cast

import dns._features
import dns.name
import dns.node
import dns.rdata
import dns.rdataclass
import dns.rdataset
import dns.rdatatype
import dns.rrset
import dns.serial
import dns.transaction
import dns.zone
from dns.dnssectypes import Algorithm, DSDigest, NSEC3Hash
from dns.exception import AlgorithmKeyMismatch as AlgorithmKeyMismatch
from dns.exception import DeniedByPolicy, UnsupportedAlgorithm, ValidationFailure
from dns.rdtypes.ANY.CDNSKEY import CDNSKEY
from dns.rdtypes.ANY.CDS import CDS
from dns.rdtypes.ANY.DNSKEY import DNSKEY
from dns.rdtypes.ANY.DS import DS
from dns.rdtypes.ANY.NSEC import NSEC, Bitmap
from dns.rdtypes.ANY.NSEC3PARAM import NSEC3PARAM
from dns.rdtypes.ANY.RRSIG import RRSIG, sigtime_to_posixtime
from dns.rdtypes.dnskeybase import Flag

PublicKey = Union[
    "GenericPublicKey",
    "rsa.RSAPublicKey",
    "ec.EllipticCurvePublicKey",
    "ed25519.Ed25519PublicKey",
    "ed448.Ed448PublicKey",
    "mldsa.MLDSA44PublicKey",
]

PrivateKey = Union[
    "GenericPrivateKey",
    "rsa.RSAPrivateKey",
    "ec.EllipticCurvePrivateKey",
    "ed25519.Ed25519PrivateKey",
    "ed448.Ed448PrivateKey",
    "mldsa.MLDSA44PrivateKey",
]

RRsetSigner = Callable[[dns.transaction.Transaction, dns.rrset.RRset], None]


def algorithm_from_text(text: str) -> Algorithm:
    """Convert text into a DNSSEC algorithm value.

    :param text: The text to convert into an algorithm value.
    :type text: str
    :rtype: int
    """

    return Algorithm.from_text(text)


def algorithm_to_text(value: Algorithm | int) -> str:
    """Convert a DNSSEC algorithm value to text

    :param value: The algorithm value.
    :type value: :py:class:`dns.dnssectypes.Algorithm`
    :rtype: str
    """

    return Algorithm.to_text(value)


def to_timestamp(value: datetime | str | float | int) -> int:
    """Convert various format to a timestamp"""
    if isinstance(value, datetime):
        return int(value.timestamp())
    elif isinstance(value, str):
        return sigtime_to_posixtime(value)
    elif isinstance(value, float):
        return int(value)
    elif isinstance(value, int):
        return value
    else:
        raise TypeError("Unsupported timestamp type")


def key_id(key: DNSKEY | CDNSKEY) -> int:
    """Return the key id (a 16-bit number) for the specified key.

    :param key: The DNSKEY or CDNSKEY rdata.
    :type key: :py:class:`dns.rdtypes.ANY.DNSKEY.DNSKEY`
    :rtype: int
    """

    return key.key_id()


class Policy:
    def __init__(self, version: str | None = None):
        # The policy version is carried into trust verdicts so callers can
        # audit which algorithm policy produced a validation conclusion.
        self.version = version or self.__class__.__name__

    def ok_to_sign(self, key: DNSKEY) -> bool:  # pragma: no cover
        return False

    def ok_to_validate(self, key: DNSKEY) -> bool:  # pragma: no cover
        return False

    def ok_to_create_ds(self, algorithm: DSDigest) -> bool:  # pragma: no cover
        return False

    def ok_to_validate_ds(self, algorithm: DSDigest) -> bool:  # pragma: no cover
        return False


class SimpleDeny(Policy):
    def __init__(
        self,
        deny_sign,
        deny_validate,
        deny_create_ds,
        deny_validate_ds,
        version: str | None = None,
    ):
        super().__init__(version=version)
        self._deny_sign = deny_sign
        self._deny_validate = deny_validate
        self._deny_create_ds = deny_create_ds
        self._deny_validate_ds = deny_validate_ds

    def ok_to_sign(self, key: DNSKEY) -> bool:
        return key.algorithm not in self._deny_sign

    def ok_to_validate(self, key: DNSKEY) -> bool:
        return key.algorithm not in self._deny_validate

    def ok_to_create_ds(self, algorithm: DSDigest) -> bool:
        return algorithm not in self._deny_create_ds

    def ok_to_validate_ds(self, algorithm: DSDigest) -> bool:
        return algorithm not in self._deny_validate_ds


rfc_8624_policy = SimpleDeny(
    {Algorithm.RSAMD5, Algorithm.DSA, Algorithm.DSANSEC3SHA1, Algorithm.ECCGOST},
    {Algorithm.RSAMD5, Algorithm.DSA, Algorithm.DSANSEC3SHA1},
    {DSDigest.NULL, DSDigest.SHA1, DSDigest.GOST},
    {DSDigest.NULL},
    version="rfc-8624",
)

rfc_9904_policy = rfc_8624_policy

allow_all_policy = SimpleDeny(set(), set(), set(), set(), version="allow-all")


default_policy = rfc_9904_policy


# Rotation trust views
# --------------------
#
# The optional rotation trust view is a governance layer that sits on top of
# the ordinary cryptographic validation path.  A trust version is an
# immutable snapshot of the public keys an operator currently approves (for
# live publishing or for historical re-checks).  Approval is only recorded
# for the exact DNSKEY public key that actually verified a signature, so a
# cryptographically valid signature made by a retired or unapproved key can
# never be relabeled as approved.
#
# Passing ``trust=None`` (the default) keeps the historic
# ``validate``/``validate_rrsig`` behavior exactly: success returns ``None``
# and the first signature that verifies short-circuits the group scan.


# Signature evaluation statuses returned by :func:`evaluate_rrsig` and
# :func:`scan_rrsigs` (and by the trust-enabled ``validate`` /
# ``validate_rrsig`` entry points).
TRUST_STATUS_VERIFIED = "verified"
TRUST_STATUS_APPROVED = "approved"
TRUST_STATUS_VERIFIED_NOT_APPROVED = "verified_not_approved"
TRUST_STATUS_EXPIRED = "expired"
TRUST_STATUS_NOT_YET_VALID = "not_yet_valid"
TRUST_STATUS_INVALID_TIME = "invalid_validation_time"
TRUST_STATUS_POLICY_DENIED = "policy_denied"
TRUST_STATUS_UNKNOWN_KEY = "unknown_key"
TRUST_STATUS_COVER_MISMATCH = "cover_mismatch"
TRUST_STATUS_VERIFY_FAILED = "verify_failure"
TRUST_STATUS_UNSUPPORTED_ALGORITHM = "unsupported_algorithm"
TRUST_STATUS_ERROR = "error"

# Tri-state approval outcome for a verdict.
TRUST_APPROVAL_APPROVED = "approved"
TRUST_APPROVAL_DENIED = "denied"
TRUST_APPROVAL_NOT_CHECKED = "not_checked"


def key_fingerprint(key: DNSKEY | CDNSKEY) -> str:
    """Return a stable SHA-256 hex fingerprint of a DNSKEY/CDNSKEY record.

    The fingerprint covers the full key RDATA wire encoding (flags,
    protocol, algorithm and the public key blob), so it binds an approval
    to the exact public key that participated in signature verification.

    :param key: The key record to fingerprint.
    :type key: :py:class:`dns.rdtypes.ANY.DNSKEY.DNSKEY` or
        :py:class:`dns.rdtypes.ANY.CDNSKEY.CDNSKEY`
    :rtype: str
    """

    wire = key.to_wire()
    assert wire is not None  # for mypy
    return hashlib.sha256(wire).hexdigest()


@dataclass(frozen=True)
class ApprovedKey:
    """An approved public-key binding inside a :class:`TrustVersion`.

    Matching uses the owner name, key tag, algorithm and the
    :func:`key_fingerprint` of the exact public-key record.  A key that
    shares a key tag but carries different public key material therefore
    never matches an approval.

    :param owner: The RRSIG signer name (the zone the key belongs to).
    :param key_id: The DNSKEY key tag (RFC 4034 Section 2.2).
    :param algorithm: The DNSSEC algorithm number.
    :param fingerprint: SHA-256 hex fingerprint of the key RDATA wire form.
    :param reason: The allowance reason recorded for this binding, e.g.
        ``"current-live"`` or ``"historical-recheck"``.
    """

    owner: dns.name.Name
    key_id: int
    algorithm: int
    fingerprint: str
    reason: str = "approved"

    @classmethod
    def from_dnskey(
        cls,
        owner: dns.name.Name | str,
        key: DNSKEY,
        reason: str = "approved",
    ) -> "ApprovedKey":
        """Create a binding from the exact DNSKEY record to approve."""

        if isinstance(owner, str):
            owner = dns.name.from_text(owner)
        return cls(
            owner=owner,
            key_id=key.key_id(),
            algorithm=int(key.algorithm),
            fingerprint=key_fingerprint(key),
            reason=reason,
        )

    def matches(self, owner: dns.name.Name, key: DNSKEY) -> bool:
        """Return whether this binding is the exact *key* for *owner*."""

        return (
            self.owner == owner
            and self.key_id == key.key_id()
            and self.algorithm == int(key.algorithm)
            and self.fingerprint == key_fingerprint(key)
        )

    def matches_tag(self, owner: dns.name.Name, key_id: int, algorithm: int) -> bool:
        """Return whether this binding shares the claimed tag/algorithm."""

        return (
            self.owner == owner
            and self.key_id == key_id
            and self.algorithm == int(algorithm)
        )


class TrustVersion:
    """An immutable, versioned snapshot of approved key bindings.

    A verification pins one ``TrustVersion`` for its whole scan.  Adding a
    new generation of approved keys creates a new version; an already
    pinned version is never mutated.

    :param version: The trust/rotation policy version identifier (for
        example ``"trust-2026-12-v2"``).
    :param approvals: The approved key bindings in this version.
    :param label: Optional human-readable description of the version.
    """

    def __init__(
        self,
        version: str,
        approvals: Iterable[ApprovedKey] | None = None,
        label: str | None = None,
    ) -> None:
        self._version = str(version)
        self._approvals: tuple[ApprovedKey, ...] = tuple(approvals or ())
        self._label = label

    @property
    def version(self) -> str:
        """The trust version identifier."""

        return self._version

    @property
    def label(self) -> str | None:
        """The optional human-readable version label."""

        return self._label

    @property
    def approvals(self) -> tuple[ApprovedKey, ...]:
        """The immutable tuple of approved key bindings."""

        return self._approvals

    def approve(
        self,
        owner: dns.name.Name | str,
        key: DNSKEY,
        reason: str = "approved",
    ) -> "TrustVersion":
        """Return a copy of this version with *key* added to the approvals."""

        binding = ApprovedKey.from_dnskey(owner, key, reason=reason)
        return TrustVersion(
            self._version, self._approvals + (binding,), label=self._label
        )

    def binding_for(self, owner: dns.name.Name, key: DNSKEY) -> ApprovedKey | None:
        """Return the binding matching the exact verified *key*, if any."""

        for binding in self._approvals:
            if binding.matches(owner, key):
                return binding
        return None

    def binding_for_claim(
        self, owner: dns.name.Name, key_id: int, algorithm: int
    ) -> ApprovedKey | None:
        """Return a binding with the claimed key tag/algorithm, if any.

        This is used to report the governance state of a key whose signature
        failed a non-cryptographic check (for example an expired RRSIG).
        """

        for binding in self._approvals:
            if binding.matches_tag(owner, key_id, algorithm):
                return binding
        return None

    def __repr__(self) -> str:
        return f"<TrustVersion {self._version!r} " f"approvals={len(self._approvals)}>"


class RotationTrust:
    """A rotatable view over :class:`TrustVersion` snapshots.

    The view tracks the currently selected trust version.  Every verification
    calls :meth:`select` exactly once and pins the returned immutable
    :class:`TrustVersion` for the duration of that verification, so rotating
    the view (or adding a new key generation) during or between scans only
    affects later verifications.

    :param versions: Trust versions to register, as an iterable of
        :class:`TrustVersion` or a mapping of version id to version.
    :param current: The version (id or object) to select initially.
    """

    def __init__(
        self,
        versions: Iterable[TrustVersion] | Mapping[str, TrustVersion] | None = None,
        *,
        current: str | TrustVersion | None = None,
    ) -> None:
        self._versions: dict[str, TrustVersion] = {}
        if versions is not None:
            if isinstance(versions, Mapping):
                versions = tuple(versions.values())
            for version in versions:
                self.add_version(version)
        self._current: str | None = None
        if current is not None:
            self.rotate(current)

    def add_version(self, version: TrustVersion) -> TrustVersion:
        """Register a trust version (replacing any version with the same id)."""

        self._versions[version.version] = version
        return version

    def rotate(self, version: str | TrustVersion) -> TrustVersion:
        """Advance the current trust version and return the pinned snapshot."""

        if isinstance(version, TrustVersion):
            self.add_version(version)
            version_id = version.version
        else:
            version_id = str(version)
            if version_id not in self._versions:
                raise ValidationFailure(f"unknown trust version: {version_id}")
        self._current = version_id
        return self._versions[version_id]

    @property
    def current_version(self) -> str | None:
        """The id of the currently selected trust version, if any."""

        return self._current

    @property
    def current(self) -> TrustVersion:
        """The currently selected :class:`TrustVersion` snapshot."""

        if self._current is None:
            raise ValidationFailure("rotation trust view has no selected version")
        return self._versions[self._current]

    def select(self, version: str | TrustVersion | None = None) -> TrustVersion:
        """Pin and return the version to use for one verification.

        With no argument the current version is selected.  A
        :class:`TrustVersion` is returned as-is, and a string must name a
        registered version.  The returned snapshot is immutable, so later
        calls to :meth:`rotate` cannot change a verification in progress.
        """

        if version is None:
            return self.current
        if isinstance(version, TrustVersion):
            return version
        version_id = str(version)
        if version_id not in self._versions:
            raise ValidationFailure(f"unknown trust version: {version_id}")
        return self._versions[version_id]

    def versions(self) -> tuple[TrustVersion, ...]:
        """Return all registered trust versions in registration order."""

        return tuple(self._versions.values())

    def __repr__(self) -> str:
        return (
            f"<RotationTrust current={self._current!r} "
            f"versions={[v.version for v in self._versions.values()]}>"
        )


#: Alias for callers that prefer the "trust view" terminology.
TrustView = RotationTrust


def _policy_version(policy: Policy) -> str:
    return str(getattr(policy, "version", None) or type(policy).__name__)


def _pin_trust_version(
    trust: RotationTrust | TrustVersion | None,
) -> TrustVersion | None:
    """Select the single trust version pinned for one verification call."""

    if trust is None:
        return None
    if isinstance(trust, TrustVersion):
        return trust
    if isinstance(trust, RotationTrust):
        return trust.select()
    raise TypeError(
        "trust must be a RotationTrust, a TrustVersion, or None; "
        f"got {type(trust).__name__}"
    )


@dataclass(frozen=True)
class SignatureVerdict:
    """The outcome of evaluating one RRSIG against keys, policy and trust.

    Returned by :func:`evaluate_rrsig` and by trust-enabled
    :func:`validate_rrsig`.  The cryptographic checks are the same ones the
    legacy validation path performs (type/class coverage, candidate key
    selection, algorithm policy, signature time window and signature
    verification).  When verification succeeds, :attr:`key` is the exact
    DNSKEY that verified the signature and :attr:`binding` is the trust
    binding matched against that exact public key.

    :param rrsig: The signature that was evaluated.
    :param status: One of the ``TRUST_STATUS_*`` constants.
    :param policy_version: Version label of the algorithm policy used.
    :param verified: Whether all cryptographic/time/policy checks passed.
    :param approval: One of the ``TRUST_APPROVAL_*`` constants.
    :param key: The DNSKEY that actually verified the signature, if any.
    :param claimed_key: The tag/algorithm-matched candidate key when the
        signature did not verify (e.g. an expired signature).
    :param binding: The approved-key binding for the verified key.
    :param claimed_binding: The approved-key binding for the claimed key.
    :param trust_version: The pinned trust version id used, if any.
    :param reason: Machine-readable allowance or failure reason code.
    :param detail: Human-readable detail message.
    """

    rrsig: RRSIG
    status: str
    policy_version: str
    verified: bool = False
    approval: str = TRUST_APPROVAL_NOT_CHECKED
    key: DNSKEY | None = None
    claimed_key: DNSKEY | None = None
    binding: ApprovedKey | None = None
    claimed_binding: ApprovedKey | None = None
    trust_version: str | None = None
    reason: str | None = None
    detail: str | None = None

    @property
    def accepted(self) -> bool:
        """True when the signature verified and its key is trust-approved."""

        return self.status == TRUST_STATUS_APPROVED


@dataclass(frozen=True)
class TrustValidationResult:
    """The full scan result for an RRset against a set of RRSIGs.

    Every signature in scan order has a :class:`SignatureVerdict`, so an
    earlier verifiable but unapproved signature cannot hide a later
    approved one.  :attr:`selected` is the first accepted verdict in scan
    order; the pinned trust version is reported for the whole scan.

    :param verdicts: Per-signature verdicts in the scanned order.
    :param policy_version: Version label of the algorithm policy used.
    :param trust_version: The trust version pinned for this scan.
    :param selected_index: Index of the first accepted verdict, or ``None``.
    """

    verdicts: tuple[SignatureVerdict, ...]
    policy_version: str
    trust_version: str | None = None
    selected_index: int | None = None

    @property
    def selected(self) -> SignatureVerdict | None:
        """The first accepted verdict in scan order, or ``None``."""

        if self.selected_index is None:
            return None
        return self.verdicts[self.selected_index]

    @property
    def ok(self) -> bool:
        """True if at least one signature was verified and trust-approved."""

        return self.selected is not None

    def require_selected(self) -> SignatureVerdict:
        """Return :attr:`selected` or raise :class:`ValidationFailure`."""

        selected = self.selected
        if selected is None:
            outcomes = ", ".join(
                f"key_tag={verdict.rrsig.key_tag}:{verdict.status}"
                for verdict in self.verdicts
            )
            raise ValidationFailure(
                "no RRSIG verified and was approved by trust version "
                f"{self.trust_version!r} ({outcomes})"
            )
        return selected


def make_ds(
    name: dns.name.Name | str,
    key: dns.rdata.Rdata,
    algorithm: DSDigest | str,
    origin: dns.name.Name | None = None,
    policy: Policy | None = None,
    validating: bool = False,
) -> DS:
    """Create a DS record for a DNSSEC key.

    :param name: The owner name of the DS record.
    :type name: :py:class:`dns.name.Name` or str
    :param key: The key the DS is about.
    :type key: :py:class:`dns.rdtypes.ANY.DNSKEY.DNSKEY` or
        :py:class:`dns.rdtypes.ANY.CDNSKEY.CDNSKEY`
    :param algorithm: The hash algorithm. Currently supported: ``"SHA1"``,
        ``"SHA256"``, ``"SHA384"`` (case-insensitive).
    :type algorithm: str or int
    :param origin: If *key* is a relative name, it will be made absolute
        using this origin.
    :type origin: :py:class:`dns.name.Name` or ``None``
    :param policy: The policy to use. If ``None``, ``dns.dnssec.default_policy``
        is used (defaults to RFC 9904 policy).
    :type policy: :py:class:`dns.dnssec.Policy` or ``None``
    :param validating: If ``True``, policy is checked in validating mode ("Is it
        ok to validate using this digest algorithm?"). Otherwise checked in
        creating mode.
    :type validating: bool
    :raises UnsupportedAlgorithm: If the algorithm is unknown.
    :raises DeniedByPolicy: If the algorithm is denied by policy.
    :rtype: :py:class:`dns.rdtypes.ANY.DS.DS`
    """

    if policy is None:
        policy = default_policy
    try:
        if isinstance(algorithm, str):
            algorithm = DSDigest[algorithm.upper()]
    except Exception:
        raise UnsupportedAlgorithm(f'unsupported algorithm "{algorithm}"')
    if validating:
        check = policy.ok_to_validate_ds
    else:
        check = policy.ok_to_create_ds
    if not check(algorithm):
        raise DeniedByPolicy
    if not isinstance(key, DNSKEY | CDNSKEY):
        raise ValueError("key is not a DNSKEY | CDNSKEY")
    if algorithm == DSDigest.SHA1:
        dshash = hashlib.sha1()
    elif algorithm == DSDigest.SHA256:
        dshash = hashlib.sha256()
    elif algorithm == DSDigest.SHA384:
        dshash = hashlib.sha384()
    else:
        raise UnsupportedAlgorithm(f'unsupported algorithm "{algorithm}"')

    if isinstance(name, str):
        name = dns.name.from_text(name, origin)
    wire = name.canonicalize().to_wire()
    kwire = key.to_wire(origin=origin)
    assert wire is not None and kwire is not None  # for mypy
    dshash.update(wire)
    dshash.update(kwire)
    digest = dshash.digest()

    dsrdata = struct.pack("!HBB", key_id(key), key.algorithm, algorithm) + digest
    ds = dns.rdata.from_wire(
        dns.rdataclass.IN, dns.rdatatype.DS, dsrdata, 0, len(dsrdata)
    )
    return cast(DS, ds)


def make_cds(
    name: dns.name.Name | str,
    key: dns.rdata.Rdata,
    algorithm: DSDigest | str,
    origin: dns.name.Name | None = None,
) -> CDS:
    """Create a CDS record for a DNSSEC key.

    :param name: The owner name of the DS record.
    :type name: :py:class:`dns.name.Name` or str
    :param key: The key the DS is about.
    :type key: :py:class:`dns.rdtypes.ANY.DNSKEY.DNSKEY` or
        :py:class:`dns.rdtypes.ANY.CDNSKEY.CDNSKEY`
    :param algorithm: The hash algorithm. Currently supported: ``"SHA1"``,
        ``"SHA256"``, ``"SHA384"`` (case-insensitive).
    :type algorithm: str or int
    :param origin: If *key* is a relative name, it will be made absolute
        using this origin.
    :type origin: :py:class:`dns.name.Name` or ``None``
    :raises UnsupportedAlgorithm: If the algorithm is unknown.
    :rtype: :py:class:`dns.rdtypes.ANY.CDS.CDS`
    """

    ds = make_ds(name, key, algorithm, origin)
    return CDS(
        rdclass=ds.rdclass,
        rdtype=dns.rdatatype.CDS,
        key_tag=ds.key_tag,
        algorithm=ds.algorithm,
        digest_type=ds.digest_type,
        digest=ds.digest,
    )


def _find_candidate_keys(
    keys: dict[dns.name.Name, dns.rdataset.Rdataset | dns.node.Node], rrsig: RRSIG
) -> list[DNSKEY] | None:
    value = keys.get(rrsig.signer)
    if isinstance(value, dns.node.Node):
        rdataset = value.get_rdataset(dns.rdataclass.IN, dns.rdatatype.DNSKEY)
    else:
        rdataset = value
    if rdataset is None:
        return None
    return [
        cast(DNSKEY, rd)
        for rd in rdataset
        if rd.algorithm == rrsig.algorithm
        and key_id(rd) == rrsig.key_tag
        and (rd.flags & Flag.ZONE) == Flag.ZONE  # RFC 4034 2.1.1
        and rd.protocol == 3  # RFC 4034 2.1.2
        # A revoked key may only validate the DNSKEY RRset (RFC 5011 2.1)
        and (
            (rd.flags & Flag.REVOKE) == 0 or rrsig.type_covered == dns.rdatatype.DNSKEY
        )
    ]


def _get_rrname_rdataset(
    rrset: dns.rrset.RRset | tuple[dns.name.Name, dns.rdataset.Rdataset],
) -> tuple[dns.name.Name, dns.rdataset.Rdataset]:
    if isinstance(rrset, tuple):
        return rrset[0], rrset[1]
    else:
        return rrset.name, rrset


def _validate_signature(sig: bytes, data: bytes, key: DNSKEY) -> None:
    # pylint: disable=possibly-used-before-assignment
    public_cls = get_algorithm_cls_from_dnskey(key).public_cls
    try:
        public_key = public_cls.from_dnskey(key)
    except ValueError:
        raise ValidationFailure("invalid public key")
    public_key.verify(sig, data)


def _rrsig_window_error(rrsig: RRSIG, now: float | None) -> str | None:
    """Return the signature time-window failure message, or ``None``.

    RFC 4034 section 3.1.5 compares RRSIG times as 32-bit serial numbers.
    The exact expiration instant is inclusive even when *now* is fractional.
    """

    if now is None:
        now = time.time()
    try:
        now_seconds = math.floor(now)
    except (OverflowError, ValueError):
        return "invalid validation time"

    current = dns.serial.Serial(now_seconds)
    expiration = dns.serial.Serial(rrsig.expiration)
    if not (current <= expiration) or (current == expiration and now > now_seconds):
        return "expired"
    if not (dns.serial.Serial(rrsig.inception) <= current):
        return "not yet valid"
    return None


def _validate_rrsig(
    rrset: dns.rrset.RRset | tuple[dns.name.Name, dns.rdataset.Rdataset],
    rrsig: RRSIG,
    keys: dict[dns.name.Name, dns.node.Node | dns.rdataset.Rdataset],
    origin: dns.name.Name | None = None,
    now: float | None = None,
    policy: Policy | None = None,
    trust: RotationTrust | TrustVersion | None = None,
) -> SignatureVerdict | None:
    """Validate an RRset against a single signature rdata, throwing an
    exception if validation is not successful.

    *rrset*, the RRset to validate.  This can be a
    ``dns.rrset.RRset`` or a (``dns.name.Name``, ``dns.rdataset.Rdataset``)
    tuple.

    :param rrsig: The signature to validate.
    :type rrsig: :py:class:`dns.rdata.Rdata`
    :param keys: The key dictionary, keyed by :py:class:`dns.name.Name`, with
        :py:class:`dns.node.Node` or :py:class:`dns.rdataset.Rdataset` values.
    :param origin: The origin to use for relative names.
    :type origin: :py:class:`dns.name.Name` or ``None``
    :param now: The current time in seconds since the epoch. If ``None``,
        the actual current time is used.
    :type now: float or ``None``
    :param policy: The policy to use. If ``None``, ``dns.dnssec.default_policy``
        is used (defaults to RFC 9904 policy).
    :type policy: :py:class:`dns.dnssec.Policy` or ``None``
    :param trust: Optional rotation trust view (:class:`RotationTrust`) or a
        pinned :class:`TrustVersion`.  When supplied, the signature is evaluated
        through the same checks and a :class:`SignatureVerdict` is returned,
        binding approval to the exact key that verified the signature.  The
        selected trust version is pinned for this single verification call.
    :type trust: :class:`RotationTrust`, :class:`TrustVersion`, or ``None``
    :raises ValidationFailure: If the signature is expired, not yet valid, the
        public key is invalid, the algorithm is unknown, verification fails, etc.
    :raises UnsupportedAlgorithm: If the algorithm is recognized but not
        implemented.
    :rtype: ``None`` when *trust* is ``None`` and validation succeeds;
        :class:`SignatureVerdict` when *trust* is supplied.
    """

    if trust is not None:
        if policy is None:
            policy = default_policy
        return _evaluate_rrsig(
            rrset,
            rrsig,
            keys,
            origin=origin,
            now=now,
            policy=policy,
            trust=trust,
        )

    if policy is None:
        policy = default_policy

    # RFC 4035 section 5.3.1: the RRSIG must cover the RRset's type and class.
    _, rdataset = _get_rrname_rdataset(rrset)
    if rrsig.type_covered != rdataset.rdtype or rrsig.rdclass != rdataset.rdclass:
        raise ValidationFailure("RRSIG does not cover the RRset")

    candidate_keys = _find_candidate_keys(keys, rrsig)
    if candidate_keys is None:
        raise ValidationFailure("unknown key")

    window_error = _rrsig_window_error(rrsig, now)
    if window_error is not None:
        raise ValidationFailure(window_error)

    data = _make_rrsig_signature_data(rrset, rrsig, origin)

    # pylint: disable=possibly-used-before-assignment
    for candidate_key in candidate_keys:
        if not policy.ok_to_validate(candidate_key):
            continue
        try:
            _validate_signature(rrsig.signature, data, candidate_key)
            return None
        except (InvalidSignature, ValidationFailure):
            # this happens on an individual validation failure
            continue
    # nothing verified -- raise failure:
    raise ValidationFailure("verify failure")


def _validate(
    rrset: dns.rrset.RRset | tuple[dns.name.Name, dns.rdataset.Rdataset],
    rrsigset: dns.rrset.RRset | tuple[dns.name.Name, dns.rdataset.Rdataset],
    keys: dict[dns.name.Name, dns.node.Node | dns.rdataset.Rdataset],
    origin: dns.name.Name | None = None,
    now: float | None = None,
    policy: Policy | None = None,
    trust: RotationTrust | TrustVersion | None = None,
) -> TrustValidationResult | None:
    """Validate an RRset against a signature RRset, throwing an exception
    if none of the signatures validate.

    :param rrset: The RRset to validate — a :py:class:`dns.rrset.RRset` or a
        (:py:class:`dns.name.Name`, :py:class:`dns.rdataset.Rdataset`) tuple.
    :param rrsigset: The signature RRset — a :py:class:`dns.rrset.RRset` or a
        (:py:class:`dns.name.Name`, :py:class:`dns.rdataset.Rdataset`) tuple.
    :param keys: The key dictionary, keyed by :py:class:`dns.name.Name`, with
        :py:class:`dns.node.Node` or :py:class:`dns.rdataset.Rdataset` values.
    :param origin: The origin to use for relative names. Defaults to ``None``.
    :type origin: :py:class:`dns.name.Name` or ``None``
    :param now: The current time in seconds since the epoch. If ``None``,
        the actual current time is used.
    :type now: int or ``None``
    :param policy: The policy to use. If ``None``, ``dns.dnssec.default_policy``
        is used (defaults to RFC 9904 policy).
    :type policy: :py:class:`dns.dnssec.Policy` or ``None``
    :param trust: Optional rotation trust view (:class:`RotationTrust`) or a
        pinned :class:`TrustVersion`.  When supplied, every signature is
        evaluated in scan order and a :class:`TrustValidationResult` is
        returned.  The first signature that cryptographically verifies under
        *policy* and whose exact key is approved by the pinned trust version
        is selected; an earlier verifiable but unapproved (e.g. retired)
        signature does not short-circuit the scan.  The trust version is
        selected once at the start of the call and pinned for the whole scan.
    :type trust: :class:`RotationTrust`, :class:`TrustVersion`, or ``None``
    :raises ValidationFailure: If the signature is expired, not yet valid, the
        public key is invalid, the algorithm is unknown, verification fails,
        owner names mismatch, etc.
    :rtype: ``None`` when *trust* is ``None`` and at least one signature
        validates; :class:`TrustValidationResult` when *trust* is supplied.
    """

    if trust is not None:
        return _scan_rrsigs(
            rrset,
            rrsigset,
            keys,
            origin=origin,
            now=now,
            policy=policy,
            trust=trust,
        )

    if policy is None:
        policy = default_policy

    if isinstance(origin, str):
        origin = dns.name.from_text(origin, dns.name.root)

    if isinstance(rrset, tuple):
        rrname = rrset[0]
    else:
        rrname = rrset.name

    if isinstance(rrsigset, tuple):
        rrsigname = rrsigset[0]
        rrsigrdataset = rrsigset[1]
    else:
        rrsigname = rrsigset.name
        rrsigrdataset = rrsigset

    rrname = rrname.choose_relativity(origin)
    rrsigname = rrsigname.choose_relativity(origin)
    if rrname != rrsigname:
        raise ValidationFailure("owner names do not match")

    for rrsig in rrsigrdataset:
        if not isinstance(rrsig, RRSIG):
            raise ValidationFailure("expected an RRSIG")
        try:
            _validate_rrsig(rrset, rrsig, keys, origin, now, policy)
            return None
        except (ValidationFailure, UnsupportedAlgorithm):
            pass
    raise ValidationFailure("no RRSIGs validated")


def _evaluate_rrsig(
    rrset: dns.rrset.RRset | tuple[dns.name.Name, dns.rdataset.Rdataset],
    rrsig: RRSIG,
    keys: dict[dns.name.Name, dns.node.Node | dns.rdataset.Rdataset],
    origin: dns.name.Name | None = None,
    now: float | None = None,
    policy: Policy | None = None,
    trust: RotationTrust | TrustVersion | None = None,
) -> SignatureVerdict:
    """Evaluate one RRSIG and bind trust approval to the verified key.

    This is the report-oriented single-signature path shared by
    :func:`evaluate_rrsig` and the trust-enabled :func:`validate_rrsig`.
    It never raises for ordinary validation outcomes; every outcome is
    returned as a :class:`SignatureVerdict`.  A :class:`RotationTrust` view
    selects its current version once for this call; a pinned
    :class:`TrustVersion` is used as-is (the group scan passes the same
    pinned snapshot to every signature).
    """

    if policy is None:
        policy = default_policy
    policy_version = _policy_version(policy)
    pinned_trust = _pin_trust_version(trust)
    trust_version_id = pinned_trust.version if pinned_trust is not None else None

    def make_verdict(
        status: str,
        *,
        verified: bool = False,
        approval: str = TRUST_APPROVAL_NOT_CHECKED,
        key: DNSKEY | None = None,
        claimed_key: DNSKEY | None = None,
        binding: ApprovedKey | None = None,
        claimed_binding: ApprovedKey | None = None,
        reason: str | None = None,
        detail: str | None = None,
    ) -> SignatureVerdict:
        return SignatureVerdict(
            rrsig=rrsig,
            status=status,
            policy_version=policy_version,
            verified=verified,
            approval=approval,
            key=key,
            claimed_key=claimed_key,
            binding=binding,
            claimed_binding=claimed_binding,
            trust_version=trust_version_id,
            reason=reason,
            detail=detail,
        )

    # RFC 4035 section 5.3.1: the RRSIG must cover the RRset's type/class.
    _, rdataset = _get_rrname_rdataset(rrset)
    if rrsig.type_covered != rdataset.rdtype or rrsig.rdclass != rdataset.rdclass:
        return make_verdict(
            TRUST_STATUS_COVER_MISMATCH,
            reason="cover_mismatch",
            detail="RRSIG does not cover the RRset",
        )

    candidate_keys = _find_candidate_keys(keys, rrsig)
    if candidate_keys is None:
        return make_verdict(
            TRUST_STATUS_UNKNOWN_KEY,
            reason="unknown_key",
            detail="unknown key",
        )

    signer = rrsig.signer
    claimed_key = candidate_keys[0] if candidate_keys else None
    claimed_binding = None
    if pinned_trust is not None and claimed_key is not None:
        claimed_binding = pinned_trust.binding_for_claim(
            signer, rrsig.key_tag, int(rrsig.algorithm)
        )

    window_error = _rrsig_window_error(rrsig, now)
    if window_error is not None:
        if window_error == "expired":
            status = TRUST_STATUS_EXPIRED
        elif window_error == "not yet valid":
            status = TRUST_STATUS_NOT_YET_VALID
        else:
            status = TRUST_STATUS_INVALID_TIME
        return make_verdict(
            status,
            claimed_key=claimed_key,
            claimed_binding=claimed_binding,
            reason=window_error.replace(" ", "_"),
            detail=window_error,
        )

    try:
        data = _make_rrsig_signature_data(rrset, rrsig, origin)
    except ValidationFailure as exc:
        return make_verdict(
            TRUST_STATUS_ERROR,
            claimed_key=claimed_key,
            claimed_binding=claimed_binding,
            reason="signature_data_error",
            detail=str(exc),
        )

    # pylint: disable=possibly-used-before-assignment
    policy_denied_count = 0
    last_detail = "verify failure"
    for candidate_key in candidate_keys:
        if not policy.ok_to_validate(candidate_key):
            policy_denied_count += 1
            continue
        try:
            _validate_signature(rrsig.signature, data, candidate_key)
        except UnsupportedAlgorithm as exc:
            return make_verdict(
                TRUST_STATUS_UNSUPPORTED_ALGORITHM,
                claimed_key=candidate_key,
                claimed_binding=(
                    pinned_trust.binding_for_claim(
                        signer, rrsig.key_tag, int(rrsig.algorithm)
                    )
                    if pinned_trust is not None
                    else None
                ),
                reason="unsupported_algorithm",
                detail=str(exc),
            )
        except (InvalidSignature, ValidationFailure) as exc:
            # this happens on an individual candidate validation failure
            last_detail = str(exc) or "verify failure"
            continue

        # Cryptographic verification succeeded with this exact public key;
        # bind the trust decision to the key that actually verified.
        if pinned_trust is None:
            return make_verdict(
                TRUST_STATUS_VERIFIED,
                verified=True,
                key=candidate_key,
                reason="verified",
                detail="signature verified",
            )

        binding = pinned_trust.binding_for(signer, candidate_key)
        if binding is not None:
            return make_verdict(
                TRUST_STATUS_APPROVED,
                verified=True,
                approval=TRUST_APPROVAL_APPROVED,
                key=candidate_key,
                binding=binding,
                reason=binding.reason,
                detail=(
                    f"verified by key tag {candidate_key.key_id()} and "
                    f"approved by trust version {pinned_trust.version} "
                    f"({binding.reason})"
                ),
            )

        return make_verdict(
            TRUST_STATUS_VERIFIED_NOT_APPROVED,
            verified=True,
            approval=TRUST_APPROVAL_DENIED,
            key=candidate_key,
            reason="key_not_approved",
            detail=(
                f"signature verified by key tag {candidate_key.key_id()} "
                f"but the exact public key is not approved by trust version "
                f"{pinned_trust.version}"
            ),
        )

    if candidate_keys and policy_denied_count == len(candidate_keys):
        return make_verdict(
            TRUST_STATUS_POLICY_DENIED,
            claimed_key=claimed_key,
            claimed_binding=claimed_binding,
            reason="policy_denied",
            detail="candidate key rejected by the DNSSEC algorithm policy",
        )

    return make_verdict(
        TRUST_STATUS_VERIFY_FAILED,
        claimed_key=claimed_key if candidate_keys else None,
        claimed_binding=claimed_binding,
        reason="verify_failure",
        detail=last_detail,
    )


def _scan_rrsigs(
    rrset: dns.rrset.RRset | tuple[dns.name.Name, dns.rdataset.Rdataset],
    rrsigset: dns.rrset.RRset | tuple[dns.name.Name, dns.rdataset.Rdataset],
    keys: dict[dns.name.Name, dns.node.Node | dns.rdataset.Rdataset],
    origin: dns.name.Name | None = None,
    now: float | None = None,
    policy: Policy | None = None,
    trust: RotationTrust | TrustVersion | None = None,
) -> TrustValidationResult:
    """Scan every RRSIG in order with one pinned trust version.

    The trust version is selected exactly once here (or supplied as an
    immutable :class:`TrustVersion`) and reused for every signature, so a
    rotation performed by another caller during the scan cannot change the
    conclusion of this verification.  All per-signature verdicts are
    returned; the first approved verdict in scan order is selected.
    """

    if policy is None:
        policy = default_policy

    pinned_trust = _pin_trust_version(trust)

    if isinstance(origin, str):
        origin = dns.name.from_text(origin, dns.name.root)

    if isinstance(rrset, tuple):
        rrname = rrset[0]
    else:
        rrname = rrset.name

    if isinstance(rrsigset, tuple):
        rrsigname = rrsigset[0]
        rrsigrdataset = rrsigset[1]
    else:
        rrsigname = rrsigset.name
        rrsigrdataset = rrsigset

    rrname = rrname.choose_relativity(origin)
    rrsigname = rrsigname.choose_relativity(origin)
    if rrname != rrsigname:
        raise ValidationFailure("owner names do not match")

    verdicts: list[SignatureVerdict] = []
    selected_index: int | None = None
    for index, rrsig in enumerate(rrsigrdataset):
        if not isinstance(rrsig, RRSIG):
            raise ValidationFailure("expected an RRSIG")
        verdict = _evaluate_rrsig(
            rrset,
            rrsig,
            keys,
            origin=origin,
            now=now,
            policy=policy,
            trust=pinned_trust,
        )
        verdicts.append(verdict)
        if selected_index is None and verdict.accepted:
            selected_index = index

    return TrustValidationResult(
        verdicts=tuple(verdicts),
        policy_version=_policy_version(policy),
        trust_version=pinned_trust.version if pinned_trust is not None else None,
        selected_index=selected_index,
    )


def _sign(
    rrset: dns.rrset.RRset | tuple[dns.name.Name, dns.rdataset.Rdataset],
    private_key: PrivateKey,
    signer: dns.name.Name,
    dnskey: DNSKEY,
    inception: datetime | str | int | float | None = None,
    expiration: datetime | str | int | float | None = None,
    lifetime: int | None = None,
    verify: bool = False,
    policy: Policy | None = None,
    origin: dns.name.Name | None = None,
    deterministic: bool = True,
) -> RRSIG:
    """Sign RRset using private key.

    :param rrset: The RRset to sign — a :py:class:`dns.rrset.RRset` or a
        (:py:class:`dns.name.Name`, :py:class:`dns.rdataset.Rdataset`) tuple.
    :param private_key: The private key to use for signing.
    :param signer: The signer's name.
    :type signer: :py:class:`dns.name.Name`
    :param dnskey: A DNSKEY matching *private_key*.
    :param inception: The signature inception time. If ``None``, the current
        time is used. If a ``str``, the format is ``"YYYYMMDDHHMMSS"`` or the
        number of seconds since the UNIX epoch. ``int`` and ``float`` values
        are interpreted as seconds since the UNIX epoch.
    :type inception: datetime, str, int, float, or ``None``
    :param expiration: The signature expiration time. If ``None``, the
        expiration is *inception* plus *lifetime*. Interpreted the same as
        *inception*.
    :type expiration: datetime, str, int, float, or ``None``
    :param lifetime: The signature lifetime in seconds. Only meaningful if
        *expiration* is ``None``.
    :type lifetime: int or ``None``
    :param verify: If ``True``, signatures will be verified after creation.
        Default is ``False``.
    :type verify: bool
    :param policy: The policy to use. If ``None``, ``dns.dnssec.default_policy``
        is used (defaults to RFC 9904 policy).
    :type policy: :py:class:`dns.dnssec.Policy` or ``None``
    :param origin: If ``None`` (the default), all names must be absolute.
        Otherwise, this origin is used to make names absolute when signing.
    :type origin: :py:class:`dns.name.Name` or ``None``
    :param deterministic: If ``True`` (the default), use deterministic
        (reproducible) signatures when supported. Currently affects ECDSA.
    :type deterministic: bool
    :raises DeniedByPolicy: If the signature is denied by policy.
    """

    if policy is None:
        policy = default_policy
    if not policy.ok_to_sign(dnskey):
        raise DeniedByPolicy

    if isinstance(rrset, tuple):
        rdclass = rrset[1].rdclass
        rdtype = rrset[1].rdtype
        rrname = rrset[0]
        original_ttl = rrset[1].ttl
    else:
        rdclass = rrset.rdclass
        rdtype = rrset.rdtype
        rrname = rrset.name
        original_ttl = rrset.ttl

    if inception is not None:
        rrsig_inception = to_timestamp(inception)
    else:
        rrsig_inception = int(time.time())

    if expiration is not None:
        rrsig_expiration = to_timestamp(expiration)
    elif lifetime is not None:
        rrsig_expiration = rrsig_inception + lifetime
    else:
        raise ValueError("expiration or lifetime must be specified")

    # Derelativize now because we need a correct labels length for the
    # rrsig_template.
    if origin is not None:
        rrname = rrname.derelativize(origin)
    labels = len(rrname) - 1

    # Adjust labels appropriately for wildcards.
    if rrname.is_wild():
        labels -= 1

    rrsig_template = RRSIG(
        rdclass=rdclass,
        rdtype=dns.rdatatype.RRSIG,
        type_covered=rdtype,
        algorithm=dnskey.algorithm,
        labels=labels,
        original_ttl=original_ttl,
        expiration=rrsig_expiration,
        inception=rrsig_inception,
        key_tag=key_id(dnskey),
        signer=signer,
        signature=b"",
    )

    data = _make_rrsig_signature_data(rrset, rrsig_template, origin)

    # pylint: disable=possibly-used-before-assignment
    if isinstance(private_key, GenericPrivateKey):
        signing_key = private_key
    else:
        try:
            private_cls = get_algorithm_cls_from_dnskey(dnskey)
            signing_key = private_cls(key=private_key)
        except UnsupportedAlgorithm:
            raise TypeError("Unsupported key algorithm")

    signature = signing_key.sign(data, verify, deterministic)

    return rrsig_template.replace(signature=signature)


def _make_rrsig_signature_data(
    rrset: dns.rrset.RRset | tuple[dns.name.Name, dns.rdataset.Rdataset],
    rrsig: RRSIG,
    origin: dns.name.Name | None = None,
) -> bytes:
    """Create signature rdata.

    :param rrset: The RRset to sign/validate — a :py:class:`dns.rrset.RRset`
        or a (:py:class:`dns.name.Name`, :py:class:`dns.rdataset.Rdataset`)
        tuple.
    :param rrsig: The signature to validate, or the signature template used
        when signing.
    :type rrsig: :py:class:`dns.rdata.Rdata`
    :param origin: The origin to use for relative names.
    :type origin: :py:class:`dns.name.Name` or ``None``
    :raises UnsupportedAlgorithm: If the algorithm is recognized but not
        implemented.
    """

    if isinstance(origin, str):
        origin = dns.name.from_text(origin, dns.name.root)

    signer = rrsig.signer
    if not signer.is_absolute():
        if origin is None:
            raise ValidationFailure("relative RR name without an origin specified")
        signer = signer.derelativize(origin)

    # For convenience, allow the rrset to be specified as a (name,
    # rdataset) tuple as well as a proper rrset
    rrname, rdataset = _get_rrname_rdataset(rrset)

    data = b""
    wire = rrsig.to_wire(origin=signer)
    assert wire is not None  # for mypy
    data += wire[:18]
    data += rrsig.signer.to_digestable(signer)

    # Derelativize the name before considering labels.
    if not rrname.is_absolute():
        if origin is None:
            raise ValidationFailure("relative RR name without an origin specified")
        rrname = rrname.derelativize(origin)

    name_len = len(rrname)
    if rrname.is_wild() and rrsig.labels != name_len - 2:
        raise ValidationFailure("wild owner name has wrong label length")
    if name_len - 1 < rrsig.labels:
        raise ValidationFailure("owner name longer than RRSIG labels")
    elif rrsig.labels < name_len - 1:
        suffix = rrname.split(rrsig.labels + 1)[1]
        rrname = dns.name.from_text("*", suffix)
    rrnamebuf = rrname.to_digestable()
    rrfixed = struct.pack("!HHI", rdataset.rdtype, rdataset.rdclass, rrsig.original_ttl)
    rdatas = [rdata.to_digestable(origin) for rdata in rdataset]
    for rdata in sorted(rdatas):
        data += rrnamebuf
        data += rrfixed
        rrlen = struct.pack("!H", len(rdata))
        data += rrlen
        data += rdata

    return data


def _make_dnskey(
    public_key: PublicKey,
    algorithm: int | str,
    flags: int = Flag.ZONE,
    protocol: int = 3,
) -> DNSKEY:
    """Convert a public key to DNSKEY Rdata

    :param public_key: The public key to convert (a ``GenericPublicKey`` or
        ``cryptography.hazmat.primitives.asymmetric`` key).
    :param algorithm: The DNSKEY algorithm.
    :type algorithm: str or int
    :param flags: DNSKEY flags field.
    :type flags: int
    :param protocol: DNSKEY protocol field.
    :type protocol: int
    :raises ValueError: If the key algorithm parameters are unsupported.
    :raises TypeError: If the key type is unsupported.
    :raises UnsupportedAlgorithm: If the algorithm is unknown.
    :raises AlgorithmKeyMismatch: If the algorithm does not match the key type.
    :rtype: :py:class:`dns.rdtypes.ANY.DNSKEY.DNSKEY`
    """

    algorithm = Algorithm.make(algorithm)

    # pylint: disable=possibly-used-before-assignment
    if isinstance(public_key, GenericPublicKey):
        return public_key.to_dnskey(flags=flags, protocol=protocol)
    else:
        public_cls = get_algorithm_cls(algorithm).public_cls
        return public_cls(key=public_key).to_dnskey(flags=flags, protocol=protocol)


def _make_cdnskey(
    public_key: PublicKey,
    algorithm: int | str,
    flags: int = Flag.ZONE,
    protocol: int = 3,
) -> CDNSKEY:
    """Convert a public key to CDNSKEY Rdata

    :param public_key: The public key to convert
        (``cryptography.hazmat.primitives.asymmetric`` key for DNSSEC).
    :param algorithm: The DNSKEY algorithm.
    :type algorithm: str or int
    :param flags: DNSKEY flags field.
    :type flags: int
    :param protocol: DNSKEY protocol field.
    :type protocol: int
    :raises ValueError: If the key algorithm parameters are unsupported.
    :raises TypeError: If the key type is unsupported.
    :raises UnsupportedAlgorithm: If the algorithm is unknown.
    :raises AlgorithmKeyMismatch: If the algorithm does not match the key type.
    :rtype: :py:class:`dns.rdtypes.ANY.CDNSKEY.CDNSKEY`
    """

    dnskey = _make_dnskey(public_key, algorithm, flags, protocol)

    return CDNSKEY(
        rdclass=dnskey.rdclass,
        rdtype=dns.rdatatype.CDNSKEY,
        flags=dnskey.flags,
        protocol=dnskey.protocol,
        algorithm=dnskey.algorithm,
        key=dnskey.key,
    )


def nsec3_hash(
    domain: dns.name.Name | str,
    salt: str | bytes | None,
    iterations: int,
    algorithm: int | str,
) -> str:
    """
    Calculate the NSEC3 hash, according to
    https://tools.ietf.org/html/rfc5155#section-5

    :param domain: The name to hash.
    :type domain: :py:class:`dns.name.Name` or str
    :param salt: The hash salt. If a string, it is decoded as a hex string.
    :type salt: str, bytes, or ``None``
    :param iterations: The number of iterations.
    :type iterations: int
    :param algorithm: The hash algorithm. The only defined algorithm is SHA1.
    :type algorithm: str or int
    :rtype: str
    """

    try:
        if isinstance(algorithm, str):
            algorithm = NSEC3Hash[algorithm.upper()]
    except Exception:
        raise ValueError("Wrong hash algorithm (only SHA1 is supported)")

    if algorithm != NSEC3Hash.SHA1:
        raise ValueError("Wrong hash algorithm (only SHA1 is supported)")

    if salt is None:
        salt_encoded = b""
    elif isinstance(salt, str):
        if len(salt) % 2 == 0:
            salt_encoded = bytes.fromhex(salt)
        else:
            raise ValueError("Invalid salt length")
    else:
        salt_encoded = salt

    if not isinstance(domain, dns.name.Name):
        domain = dns.name.from_text(domain)
    domain_encoded = domain.canonicalize().to_wire()
    assert domain_encoded is not None

    digest = hashlib.sha1(domain_encoded + salt_encoded).digest()
    for _ in range(iterations):
        digest = hashlib.sha1(digest + salt_encoded).digest()

    return base64.b32hexencode(digest).decode("utf-8")


def make_ds_rdataset(
    rrset: dns.rrset.RRset | tuple[dns.name.Name, dns.rdataset.Rdataset],
    algorithms: set[DSDigest | str],
    origin: dns.name.Name | None = None,
) -> dns.rdataset.Rdataset:
    """Create a DS record from DNSKEY/CDNSKEY/CDS.

    :param rrset: The RRset — a :py:class:`dns.rrset.RRset` or a
        (:py:class:`dns.name.Name`, :py:class:`dns.rdataset.Rdataset`) tuple.
    :param algorithms: A set of hash algorithms. Currently supported:
        ``"SHA1"``, ``"SHA256"``, ``"SHA384"`` (case-insensitive). If the
        RRset is a CDS, only digest algorithms matching *algorithms* are
        accepted.
    :type algorithms: set of str or int
    :param origin: If the key name is relative, it will be made absolute
        using this origin.
    :type origin: :py:class:`dns.name.Name` or ``None``
    :raises UnsupportedAlgorithm: If any algorithm is unknown.
    :raises ValueError: If the given RRset is not usable.
    :rtype: :py:class:`dns.rdataset.Rdataset`
    """

    rrname, rdataset = _get_rrname_rdataset(rrset)

    if rdataset.rdtype not in (
        dns.rdatatype.DNSKEY,
        dns.rdatatype.CDNSKEY,
        dns.rdatatype.CDS,
    ):
        raise ValueError("rrset not a DNSKEY/CDNSKEY/CDS")

    _algorithms = set()
    for algorithm in algorithms:
        try:
            if isinstance(algorithm, str):
                algorithm = DSDigest[algorithm.upper()]
        except Exception:
            raise UnsupportedAlgorithm(f'unsupported algorithm "{algorithm}"')
        _algorithms.add(algorithm)

    if rdataset.rdtype == dns.rdatatype.CDS:
        res = []
        for rdata in cds_rdataset_to_ds_rdataset(rdataset):
            if rdata.digest_type in _algorithms:
                res.append(rdata)
        if len(res) == 0:
            raise ValueError("no acceptable CDS rdata found")
        return dns.rdataset.from_rdata_list(rdataset.ttl, res)

    res = []
    for algorithm in _algorithms:
        res.extend(dnskey_rdataset_to_cds_rdataset(rrname, rdataset, algorithm, origin))
    return dns.rdataset.from_rdata_list(rdataset.ttl, res)


def cds_rdataset_to_ds_rdataset(
    rdataset: dns.rdataset.Rdataset,
) -> dns.rdataset.Rdataset:
    """Create a CDS record from DS.

    :param rdataset: The CDS rdataset to convert to DS.
    :type rdataset: :py:class:`dns.rdataset.Rdataset`
    :raises ValueError: If the rdataset is not CDS.
    :rtype: :py:class:`dns.rdataset.Rdataset`
    """

    if rdataset.rdtype != dns.rdatatype.CDS:
        raise ValueError("rdataset not a CDS")
    res = []
    for rdata in rdataset:
        res.append(
            CDS(
                rdclass=rdata.rdclass,
                rdtype=dns.rdatatype.DS,
                key_tag=rdata.key_tag,
                algorithm=rdata.algorithm,
                digest_type=rdata.digest_type,
                digest=rdata.digest,
            )
        )
    return dns.rdataset.from_rdata_list(rdataset.ttl, res)


def dnskey_rdataset_to_cds_rdataset(
    name: dns.name.Name | str,
    rdataset: dns.rdataset.Rdataset,
    algorithm: DSDigest | str,
    origin: dns.name.Name | None = None,
) -> dns.rdataset.Rdataset:
    """Create a CDS record from DNSKEY/CDNSKEY.

    :param name: The owner name of the CDS record.
    :type name: :py:class:`dns.name.Name` or str
    :param rdataset: The DNSKEY/CDNSKEY rdataset to create CDS for.
    :type rdataset: :py:class:`dns.rdataset.Rdataset`
    :param algorithm: The hash algorithm. Currently supported: ``"SHA1"``,
        ``"SHA256"``, ``"SHA384"`` (case-insensitive).
    :type algorithm: str or int
    :param origin: If the key name is relative, it will be made absolute
        using this origin.
    :type origin: :py:class:`dns.name.Name` or ``None``
    :raises UnsupportedAlgorithm: If the algorithm is unknown.
    :raises ValueError: If the rdataset is not DNSKEY/CDNSKEY.
    :rtype: :py:class:`dns.rdataset.Rdataset`
    """

    if rdataset.rdtype not in (dns.rdatatype.DNSKEY, dns.rdatatype.CDNSKEY):
        raise ValueError("rdataset not a DNSKEY/CDNSKEY")
    res = []
    for rdata in rdataset:
        res.append(make_cds(name, rdata, algorithm, origin))
    return dns.rdataset.from_rdata_list(rdataset.ttl, res)


def dnskey_rdataset_to_cdnskey_rdataset(
    rdataset: dns.rdataset.Rdataset,
) -> dns.rdataset.Rdataset:
    """Create a CDNSKEY record from DNSKEY.

    :param rdataset: The DNSKEY rdataset to convert to CDNSKEY.
    :type rdataset: :py:class:`dns.rdataset.Rdataset`
    :rtype: :py:class:`dns.rdataset.Rdataset`
    """

    if rdataset.rdtype != dns.rdatatype.DNSKEY:
        raise ValueError("rdataset not a DNSKEY")
    res = []
    for rdata in rdataset:
        res.append(
            CDNSKEY(
                rdclass=rdataset.rdclass,
                rdtype=rdataset.rdtype,
                flags=rdata.flags,
                protocol=rdata.protocol,
                algorithm=rdata.algorithm,
                key=rdata.key,
            )
        )
    return dns.rdataset.from_rdata_list(rdataset.ttl, res)


def default_rrset_signer(
    txn: dns.transaction.Transaction,
    rrset: dns.rrset.RRset,
    signer: dns.name.Name,
    ksks: list[tuple[PrivateKey, DNSKEY]],
    zsks: list[tuple[PrivateKey, DNSKEY]],
    inception: datetime | str | int | float | None = None,
    expiration: datetime | str | int | float | None = None,
    lifetime: int | None = None,
    policy: Policy | None = None,
    origin: dns.name.Name | None = None,
    deterministic: bool = True,
) -> None:
    """Default RRset signer"""

    if rrset.rdtype in set(
        [
            dns.rdatatype.RdataType.DNSKEY,
            dns.rdatatype.RdataType.CDS,
            dns.rdatatype.RdataType.CDNSKEY,
        ]
    ):
        keys = ksks
    else:
        keys = zsks

    for private_key, dnskey in keys:
        rrsig = sign(
            rrset=rrset,
            private_key=private_key,
            dnskey=dnskey,
            inception=inception,
            expiration=expiration,
            lifetime=lifetime,
            signer=signer,
            policy=policy,
            origin=origin,
            deterministic=deterministic,
        )
        txn.add(rrset.name, rrset.ttl, rrsig)


def sign_zone(
    zone: dns.zone.Zone,
    txn: dns.transaction.Transaction | None = None,
    keys: list[tuple[PrivateKey, DNSKEY]] | None = None,
    add_dnskey: bool = True,
    dnskey_ttl: int | None = None,
    inception: datetime | str | int | float | None = None,
    expiration: datetime | str | int | float | None = None,
    lifetime: int | None = None,
    nsec3: NSEC3PARAM | None = None,
    rrset_signer: RRsetSigner | None = None,
    policy: Policy | None = None,
    deterministic: bool = True,
) -> None:
    """Sign zone.

    :param zone: The zone to sign.
    :type zone: :py:class:`dns.zone.Zone`
    :param txn: An optional transaction to use for signing.
    :type txn: :py:class:`dns.transaction.Transaction` or ``None``
    :param keys: A list of (``PrivateKey``, ``DNSKEY``) tuples to use for
        signing. KSK/ZSK roles are assigned automatically if the SEP flag is
        used; otherwise all RRsets are signed by all keys.
    :param add_dnskey: If ``True`` (the default), all specified DNSKEYs are
        automatically added to the zone on signing.
    :type add_dnskey: bool
    :param dnskey_ttl: The TTL for DNSKEY RRs. If not specified, uses the TTL
        of the existing DNSKEY RRset or the SOA RRset.
    :type dnskey_ttl: int or ``None``
    :param inception: The signature inception time. If ``None``, the current
        time is used. If a ``str``, the format is ``"YYYYMMDDHHMMSS"`` or
        seconds since UNIX epoch. ``int`` and ``float`` are seconds since epoch.
    :type inception: datetime, str, int, float, or ``None``
    :param expiration: The signature expiration time. If ``None``, the
        expiration is *inception* plus *lifetime*. Interpreted the same as
        *inception*.
    :type expiration: datetime, str, int, float, or ``None``
    :param lifetime: The signature lifetime in seconds. Only meaningful if
        *expiration* is ``None``.
    :type lifetime: int or ``None``
    :param nsec3: If specified, configures signing using NSEC3. Not yet
        implemented.
    :param rrset_signer: An optional function for signing RRsets, accepting
        two arguments: transaction and RRset. If not specified,
        ``dns.dnssec.default_rrset_signer`` is used.
    :param deterministic: If ``True`` (the default), use deterministic
        (reproducible) signatures when supported. Currently affects ECDSA.
    :type deterministic: bool
    """

    ksks = []
    zsks = []

    # if we have both KSKs and ZSKs, split by SEP flag. if not, sign all
    # records with all keys
    if keys:
        for key in keys:
            if key[1].flags & Flag.SEP:
                ksks.append(key)
            else:
                zsks.append(key)
        if not ksks:
            ksks = keys
        if not zsks:
            zsks = keys
    else:
        keys = []

    if txn:
        cm: contextlib.AbstractContextManager = contextlib.nullcontext(txn)
    else:
        cm = zone.writer()

    if zone.origin is None:
        raise ValueError("no zone origin")

    with cm as _txn:
        if add_dnskey:
            if dnskey_ttl is None:
                dnskey = _txn.get(zone.origin, dns.rdatatype.DNSKEY)
                if dnskey:
                    dnskey_ttl = dnskey.ttl
                else:
                    soa = _txn.get(zone.origin, dns.rdatatype.SOA)
                    if soa is None:
                        raise ValueError("zone does not have an SOA at the origin")
                    dnskey_ttl = soa.ttl
            for _, dnskey in keys:
                _txn.add(zone.origin, dnskey_ttl, dnskey)

        if nsec3:
            raise NotImplementedError("Signing with NSEC3 not yet implemented")
        else:
            _rrset_signer = rrset_signer or functools.partial(
                default_rrset_signer,
                signer=zone.origin,
                ksks=ksks,
                zsks=zsks,
                inception=inception,
                expiration=expiration,
                lifetime=lifetime,
                policy=policy,
                origin=zone.origin,
                deterministic=deterministic,
            )
            return _sign_zone_nsec(zone, _txn, _rrset_signer)


def _sign_zone_nsec(
    zone: dns.zone.Zone,
    txn: dns.transaction.Transaction,
    rrset_signer: RRsetSigner | None = None,
) -> None:
    """NSEC zone signer"""

    def _txn_add_nsec(
        txn: dns.transaction.Transaction,
        name: dns.name.Name,
        next_secure: dns.name.Name | None,
        rdclass: dns.rdataclass.RdataClass,
        ttl: int,
        rrset_signer: RRsetSigner | None = None,
    ) -> None:
        """NSEC zone signer helper"""
        mandatory_types = set(
            [dns.rdatatype.RdataType.RRSIG, dns.rdatatype.RdataType.NSEC]
        )
        node = txn.get_node(name)
        if node and next_secure:
            types = (
                set([rdataset.rdtype for rdataset in node.rdatasets]) | mandatory_types
            )
            windows = Bitmap.from_rdtypes(list(types))
            rrset = dns.rrset.from_rdata(
                name,
                ttl,
                NSEC(
                    rdclass=rdclass,
                    rdtype=dns.rdatatype.RdataType.NSEC,
                    next=next_secure,
                    windows=windows,
                ),
            )
            txn.add(rrset)
            if rrset_signer:
                rrset_signer(txn, rrset)

    # RFC 9077 section 3: the NSEC TTL is the lesser of the SOA MINIMUM field
    # and the TTL of the SOA itself.
    soa = zone.get_soa(txn)
    soa_rdataset = txn.get(zone.origin, dns.rdatatype.SOA)
    assert soa_rdataset is not None  # get_soa() raised NoSOA otherwise
    rrsig_ttl = min(soa.minimum, soa_rdataset.ttl)
    delegation = None
    last_secure = None

    for name in sorted(txn.iterate_names()):
        if delegation and name.is_subdomain(delegation):
            # names below delegations are not secure
            continue
        elif txn.get(name, dns.rdatatype.NS) and name != zone.origin:
            # inside delegation
            delegation = name
        else:
            # outside delegation
            delegation = None

        if rrset_signer:
            node = txn.get_node(name)
            if node:
                for rdataset in node.rdatasets:
                    if rdataset.rdtype == dns.rdatatype.RRSIG:
                        # do not sign RRSIGs
                        continue
                    elif delegation and rdataset.rdtype != dns.rdatatype.DS:
                        # do not sign delegations except DS records
                        continue
                    else:
                        rrset = dns.rrset.from_rdata(name, rdataset.ttl, *rdataset)
                        rrset_signer(txn, rrset)

        # We need "is not None" as the empty name is False because its length is 0.
        if last_secure is not None:
            _txn_add_nsec(txn, last_secure, name, zone.rdclass, rrsig_ttl, rrset_signer)
        last_secure = name

    if last_secure is not None:
        _txn_add_nsec(
            txn, last_secure, zone.origin, zone.rdclass, rrsig_ttl, rrset_signer
        )


def _need_pyca(*args, **kwargs):
    raise ImportError(
        "DNSSEC validation requires python cryptography"
    )  # pragma: no cover


if dns._features.have("dnssec"):
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives.asymmetric import (  # pylint: disable=W0611
        ec,  # pylint: disable=W0611
        ed448,  # pylint: disable=W0611
        ed25519,
        mldsa,  # pylint: disable=W0611
        rsa,  # pylint: disable=W0611  # pylint: disable=W0611
    )

    from dns.dnssecalgs import (  # pylint: disable=C0412
        get_algorithm_cls,
        get_algorithm_cls_from_dnskey,
    )
    from dns.dnssecalgs.base import GenericPrivateKey, GenericPublicKey

    validate = _validate  # pyright: ignore
    validate_rrsig = _validate_rrsig  # pyright: ignore
    evaluate_rrsig = _evaluate_rrsig  # pyright: ignore
    scan_rrsigs = _scan_rrsigs  # pyright: ignore
    sign = _sign
    make_dnskey = _make_dnskey
    make_cdnskey = _make_cdnskey
    _have_pyca = True
else:  # pragma: no cover
    validate = _need_pyca
    validate_rrsig = _need_pyca
    evaluate_rrsig = _need_pyca
    scan_rrsigs = _need_pyca
    sign = _need_pyca
    make_dnskey = _need_pyca
    make_cdnskey = _need_pyca
    _have_pyca = False

### BEGIN generated Algorithm constants

RSAMD5 = Algorithm.RSAMD5
DH = Algorithm.DH
DSA = Algorithm.DSA
ECC = Algorithm.ECC
RSASHA1 = Algorithm.RSASHA1
DSANSEC3SHA1 = Algorithm.DSANSEC3SHA1
RSASHA1NSEC3SHA1 = Algorithm.RSASHA1NSEC3SHA1
RSASHA256 = Algorithm.RSASHA256
RSASHA512 = Algorithm.RSASHA512
ECCGOST = Algorithm.ECCGOST
ECDSAP256SHA256 = Algorithm.ECDSAP256SHA256
ECDSAP384SHA384 = Algorithm.ECDSAP384SHA384
ED25519 = Algorithm.ED25519
ED448 = Algorithm.ED448
MLDSA44 = Algorithm.MLDSA44
INDIRECT = Algorithm.INDIRECT
PRIVATEDNS = Algorithm.PRIVATEDNS
PRIVATEOID = Algorithm.PRIVATEOID

### END generated Algorithm constants
