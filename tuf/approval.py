# Copyright 2026, TUF contributors
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Pre-deployment target approval and re-verification gate.

Downloading a target with :class:`tuf.ngclient.Updater` proves that the bytes
were authentic at download time.  Deploying those bytes is a separate
decision, often owned by a different service and requiring human approval.
This module provides the contract between the two services:

* the **publishing/download service** resolves a target with python-tuf and
  hands over a :class:`DiscoveryReceipt` (target path, byte digest and the
  verified TUF trust view);
* the **approval service** issues an :class:`Approval` that binds an explicit
  approver identity to that receipt;
* the **delivery/deployment service** calls :meth:`ApprovalGate.verify` (or
  :meth:`ApprovalGate.deploy`).  Every call performs a *fresh* TUF
  re-verification against current metadata, re-hashes the exact bytes that are
  about to be delivered and checks that the publishing policy rule is still
  active.

An approval is reused only when this run proves all three of:

1. the same bytes (length and hashes match the approval digest and the
   current signed ``TargetFile``);
2. the same target path;
3. the publishing rules are still valid (the refreshed TUF delegation
   chain verifies the target and the local approval policy still gates the
   path).

A changed delegated role with identical content is therefore reusable (the
trust chain is recorded and reported), while changed content under the same
name, a replaced or missing cache file, an expired/rolled-back metadata view
or a revoked policy rule are all rejected.  Target name, a historical
approval record or the mere presence of a disk file are never sufficient on
their own.
"""

from __future__ import annotations

import contextlib
import dataclasses
import fnmatch
import hashlib
import json
import os
import secrets
import shutil
import tempfile
import threading
from dataclasses import dataclass, field
from datetime import UTC, datetime
from enum import Enum
from pathlib import Path
from typing import TYPE_CHECKING, Any, Protocol, runtime_checkable

from tuf.api import exceptions as tuf_exceptions
from tuf.api.metadata import TargetFile
from tuf.ngclient import Updater
from tuf.ngclient.config import UpdaterConfig

if TYPE_CHECKING:
    from collections.abc import Mapping

    from tuf.ngclient.fetcher import FetcherInterface

PRIMARY_HASH_ALGORITHM = "sha256"

# Rejection codes returned in :class:`VerificationReport.rejection_code`.
APPROVAL_NOT_FOUND = "approval_not_found"
APPROVAL_REVOKED = "approval_revoked"
POLICY_RULE_MISSING = "policy_rule_missing"
POLICY_RULE_NOT_GATED = "policy_rule_not_approval_required"
POLICY_RULE_MISMATCH = "policy_rule_mismatch"
METADATA_REFRESH_FAILED = "metadata_refresh_failed"
TARGET_NOT_FOUND = "target_not_found_in_metadata"
TARGET_PATH_MISMATCH = "target_path_mismatch"
TARGET_IDENTITY_CHANGED = "target_identity_changed"
PENDING_FILE_MISSING = "pending_file_missing"
PENDING_BYTES_MISMATCH = "pending_bytes_mismatch"
VERIFIED_BYTES_MISMATCH = "verified_bytes_mismatch"
DOWNLOAD_FAILED = "download_failed"
DELIVERY_FAILED = "delivery_failed"

DELIVERED = "delivered"
REJECTED = "rejected"


def now_iso() -> str:
    """Return the current UTC time as an ISO-8601 string."""
    return datetime.now(UTC).replace(microsecond=0).isoformat()


def sha256_file(path: str | Path, chunk_size: int = 1024 * 1024) -> str:
    """Return the hexadecimal SHA-256 digest of the file at ``path``."""
    return _hash_file_with_algorithm(Path(path), PRIMARY_HASH_ALGORITHM)


def _hash_file_with_algorithm(path: Path, algorithm: str) -> str:
    digest = hashlib.new(algorithm)
    with open(path, "rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def hash_bytes(data: bytes, algorithm: str = PRIMARY_HASH_ALGORITHM) -> str:
    """Return the hexadecimal digest of ``data`` using ``algorithm``."""
    return hashlib.new(algorithm, data).hexdigest()


def path_matches_pattern(target_path: str, path_pattern: str) -> bool:
    """Match a TUF target path against a segment-aware glob pattern.

    The semantics mirror ``DelegatedRole.is_delegated_path``: ``"/"`` is a
    path separator and each path segment is matched independently with
    :func:`fnmatch.fnmatchcase`, so ``"app/*.bin"`` matches ``"app/a.bin"``
    but not ``"app/sub/a.bin"``.
    """
    target_parts = target_path.split("/")
    pattern_parts = path_pattern.split("/")
    if len(target_parts) != len(pattern_parts):
        return False
    return all(
        fnmatch.fnmatchcase(target_part, pattern_part)
        for target_part, pattern_part in zip(
            target_parts, pattern_parts, strict=True
        )
    )


def _atomic_write_json(path: Path, payload: dict[str, Any]) -> None:
    """Write ``payload`` as JSON atomically via a temporary file + rename."""
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_name(f".{path.name}.tmp-{secrets.token_hex(4)}")
    try:
        temporary.write_text(
            json.dumps(payload, indent=2, sort_keys=True) + "\n",
            encoding="utf-8",
        )
        os.replace(temporary, path)
    except BaseException:
        with contextlib.suppress(FileNotFoundError):
            temporary.unlink()
        raise


@dataclass(frozen=True)
class TargetFingerprint:
    """Content identity of a target: path, length and signed hashes.

    This is the digest an approval is bound to.  It is intentionally richer
    than a file name: two targets that share a path but have different bytes
    have different fingerprints.
    """

    path: str
    length: int
    hashes: Mapping[str, str]

    @property
    def digest(self) -> str:
        """Return a canonical ``"<algorithm>:<hex>"`` identity string."""
        algorithm = (
            PRIMARY_HASH_ALGORITHM
            if PRIMARY_HASH_ALGORITHM in self.hashes
            else next(iter(self.hashes))
        )
        return f"{algorithm}:{self.hashes[algorithm]}"

    @classmethod
    def from_targetfile(cls, target_file: TargetFile) -> TargetFingerprint:
        """Build a fingerprint from a verified TUF ``TargetFile``."""
        return cls(
            path=target_file.path,
            length=target_file.length,
            hashes=dict(target_file.hashes),
        )

    @classmethod
    def from_bytes(
        cls,
        target_path: str,
        data: bytes,
        algorithms: tuple[str, ...] = (PRIMARY_HASH_ALGORITHM,),
    ) -> TargetFingerprint:
        """Build a fingerprint from in-memory target bytes."""
        hashes = {
            algorithm: hash_bytes(data, algorithm) for algorithm in algorithms
        }
        return cls(path=target_path, length=len(data), hashes=hashes)

    @classmethod
    def from_file(
        cls,
        target_path: str,
        local_path: str | Path,
        algorithms: tuple[str, ...] = (PRIMARY_HASH_ALGORITHM,),
    ) -> TargetFingerprint:
        """Build a fingerprint by hashing the file at ``local_path``."""
        path = Path(local_path)
        hashes = {
            algorithm: _hash_file_with_algorithm(path, algorithm)
            for algorithm in algorithms
        }
        return cls(path=target_path, length=path.stat().st_size, hashes=hashes)

    def matches_targetfile(self, target_file: TargetFile) -> bool:
        """Return whether this fingerprint equals the signed ``TargetFile``."""
        return (
            target_file.path == self.path
            and target_file.length == self.length
            and dict(target_file.hashes) == dict(self.hashes)
        )

    def verify_file(self, local_path: str | Path) -> bool:
        """Return whether the file bytes at ``local_path`` match this record."""
        path = Path(local_path)
        if not path.is_file() or path.stat().st_size != self.length:
            return False
        try:
            for algorithm, expected in self.hashes.items():
                actual = _hash_file_with_algorithm(path, algorithm)
                if actual != expected:
                    return False
        except (OSError, ValueError):
            return False
        return True

    def to_dict(self) -> dict[str, Any]:
        """Serialize to a JSON-friendly dictionary."""
        return {
            "path": self.path,
            "length": self.length,
            "hashes": dict(self.hashes),
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> TargetFingerprint:
        """Deserialize from a dictionary."""
        return cls(
            path=str(data["path"]),
            length=int(data["length"]),
            hashes=dict(data["hashes"]),
        )


@dataclass(frozen=True)
class TrustEvidence:
    """Verified TUF trust view observed while resolving a target.

    Captures the metadata versions and the ordered delegation chain that
    authorized the target.  An approval records the view at approval time;
    each delivery re-verification produces a fresh view and reports whether
    the trust path changed (for example a delegated role rotation).
    """

    root_version: int
    timestamp_version: int
    snapshot_version: int
    targets_version: int
    delegation_chain: tuple[str, ...]
    role_versions: Mapping[str, int]
    consistent_snapshot: bool
    observed_at: str

    def to_dict(self) -> dict[str, Any]:
        """Serialize to a JSON-friendly dictionary."""
        return {
            "root_version": self.root_version,
            "timestamp_version": self.timestamp_version,
            "snapshot_version": self.snapshot_version,
            "targets_version": self.targets_version,
            "delegation_chain": list(self.delegation_chain),
            "role_versions": dict(self.role_versions),
            "consistent_snapshot": self.consistent_snapshot,
            "observed_at": self.observed_at,
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> TrustEvidence:
        """Deserialize from a dictionary."""
        return cls(
            root_version=int(data["root_version"]),
            timestamp_version=int(data["timestamp_version"]),
            snapshot_version=int(data["snapshot_version"]),
            targets_version=int(data["targets_version"]),
            delegation_chain=tuple(
                str(role) for role in data["delegation_chain"]
            ),
            role_versions={
                str(role): int(version)
                for role, version in data["role_versions"].items()
            },
            consistent_snapshot=bool(data["consistent_snapshot"]),
            observed_at=str(data["observed_at"]),
        )

    def changed_fields(self, current: TrustEvidence) -> list[str]:
        """Return human-readable descriptions of differences to ``current``."""
        changes: list[str] = []
        for field_name in (
            "root_version",
            "timestamp_version",
            "snapshot_version",
            "targets_version",
        ):
            old_value = getattr(self, field_name)
            new_value = getattr(current, field_name)
            if old_value != new_value:
                changes.append(f"{field_name}: {old_value} -> {new_value}")
        if self.delegation_chain != current.delegation_chain:
            changes.append(
                "delegation_chain: "
                f"{'/'.join(self.delegation_chain)} -> "
                f"{'/'.join(current.delegation_chain)}"
            )
        return changes


@dataclass(frozen=True)
class DiscoveryReceipt:
    """Evidence produced by the download/publishing service.

    The receipt is the only thing the approval service needs: it binds the
    discovered target to the exact verified bytes and trust view.  It does
    not grant deployment permission by itself.
    """

    target_path: str
    fingerprint: TargetFingerprint
    trust: TrustEvidence
    downloaded_path: str | None = None

    def to_dict(self) -> dict[str, Any]:
        """Serialize to a JSON-friendly dictionary."""
        return {
            "target_path": self.target_path,
            "fingerprint": self.fingerprint.to_dict(),
            "trust": self.trust.to_dict(),
            "downloaded_path": self.downloaded_path,
        }


@dataclass(frozen=True)
class PublishRule:
    """A deployment policy rule for a set of target paths.

    ``requires_approval=False`` marks targets that keep using the existing
    direct ``Updater`` download path without an approval record.
    """

    id: str
    version: int
    patterns: tuple[str, ...]
    requires_approval: bool = True
    enabled: bool = True
    description: str = ""

    def covers(self, target_path: str) -> bool:
        """Return whether this rule's patterns cover ``target_path``."""
        return any(
            path_matches_pattern(target_path, pattern)
            for pattern in self.patterns
        )

    def to_dict(self) -> dict[str, Any]:
        """Serialize to a JSON-friendly dictionary."""
        return {
            "id": self.id,
            "version": self.version,
            "patterns": list(self.patterns),
            "requires_approval": self.requires_approval,
            "enabled": self.enabled,
            "description": self.description,
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> PublishRule:
        """Deserialize from a dictionary."""
        return cls(
            id=str(data["id"]),
            version=int(data.get("version", 1)),
            patterns=tuple(str(pattern) for pattern in data["patterns"]),
            requires_approval=bool(data.get("requires_approval", True)),
            enabled=bool(data.get("enabled", True)),
            description=str(data.get("description", "")),
        )


@dataclass
class PublishPolicy:
    """Ordered collection of :class:`PublishRule` entries."""

    rules: list[PublishRule] = field(default_factory=list)
    version: int = 1

    def matching_rule(self, target_path: str) -> PublishRule | None:
        """Return the first enabled rule covering ``target_path``."""
        for rule in self.rules:
            if rule.enabled and rule.covers(target_path):
                return rule
        return None

    def to_dict(self) -> dict[str, Any]:
        """Serialize to a JSON-friendly dictionary."""
        return {
            "version": self.version,
            "rules": [rule.to_dict() for rule in self.rules],
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> PublishPolicy:
        """Deserialize from a dictionary."""
        return cls(
            version=int(data.get("version", 1)),
            rules=[PublishRule.from_dict(rule) for rule in data["rules"]],
        )

    def save(self, path: str | Path) -> None:
        """Persist the policy as JSON atomically."""
        _atomic_write_json(Path(path), self.to_dict())

    @classmethod
    def load(cls, path: str | Path) -> PublishPolicy:
        """Load a policy from a JSON file."""
        return cls.from_dict(json.loads(Path(path).read_text(encoding="utf-8")))


@runtime_checkable
class PolicyProvider(Protocol):
    """Provider of the current publishing policy (may be refreshed online)."""

    def current_policy(self) -> PublishPolicy:
        """Return the policy effective at verification time."""


@dataclass(frozen=True)
class StaticPolicyProvider:
    """Policy provider returning a fixed :class:`PublishPolicy`."""

    policy: PublishPolicy

    def current_policy(self) -> PublishPolicy:
        """Return the configured policy."""
        return self.policy


class FilePolicyProvider:
    """Policy provider re-reading a JSON policy file on every check.

    This models an approval/policy service whose rules can be refreshed while
    an approval is pending: each re-verification observes the current file.
    """

    def __init__(self, path: str | Path) -> None:
        self._path = Path(path)

    def current_policy(self) -> PublishPolicy:
        """Load and return the policy file contents."""
        return PublishPolicy.load(self._path)


@dataclass(frozen=True)
class RouteDecision:
    """Routing result for a target path."""

    target_path: str
    requires_approval: bool
    rule: PublishRule | None
    channel: str


def classify_target(policy: PublishPolicy, target_path: str) -> RouteDecision:
    """Decide whether ``target_path`` needs the approval gate or direct update.

    The default channel for targets without an approval-gating rule is the
    existing python-tuf ``Updater`` interface, preserving ordinary updates.
    """
    rule = policy.matching_rule(target_path)
    if rule is not None and rule.requires_approval:
        return RouteDecision(
            target_path=target_path,
            requires_approval=True,
            rule=rule,
            channel="approval_gate",
        )
    return RouteDecision(
        target_path=target_path,
        requires_approval=False,
        rule=rule,
        channel="existing_updater",
    )


@dataclass(frozen=True)
class Approval:
    """A grant of deployment permission bound to verified target identity.

    The record is issued by the approval service (human or automated
    approver) and is the artifact the delivery service presents to the gate.
    It is a claim, not proof: :class:`ApprovalGate` re-checks everything at
    deploy time.
    """

    approval_id: str
    approver: str
    issued_at: str
    target_path: str
    fingerprint: TargetFingerprint
    rule_id: str
    rule_version: int
    trust: TrustEvidence
    note: str = ""
    revoked: bool = False
    revocation_note: str = ""

    def to_dict(self) -> dict[str, Any]:
        """Serialize to a JSON-friendly dictionary."""
        return {
            "approval_id": self.approval_id,
            "approver": self.approver,
            "issued_at": self.issued_at,
            "target_path": self.target_path,
            "fingerprint": self.fingerprint.to_dict(),
            "rule_id": self.rule_id,
            "rule_version": self.rule_version,
            "trust": self.trust.to_dict(),
            "note": self.note,
            "revoked": self.revoked,
            "revocation_note": self.revocation_note,
        }

    def to_json(self) -> str:
        """Serialize to pretty JSON."""
        return json.dumps(self.to_dict(), indent=2, sort_keys=True) + "\n"

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> Approval:
        """Deserialize from a dictionary."""
        return cls(
            approval_id=str(data["approval_id"]),
            approver=str(data["approver"]),
            issued_at=str(data["issued_at"]),
            target_path=str(data["target_path"]),
            fingerprint=TargetFingerprint.from_dict(data["fingerprint"]),
            rule_id=str(data["rule_id"]),
            rule_version=int(data["rule_version"]),
            trust=TrustEvidence.from_dict(data["trust"]),
            note=str(data.get("note", "")),
            revoked=bool(data.get("revoked", False)),
            revocation_note=str(data.get("revocation_note", "")),
        )

    @classmethod
    def from_json(cls, text: str) -> Approval:
        """Deserialize from JSON text."""
        return cls.from_dict(json.loads(text))


class ApprovalNotFoundError(KeyError):
    """Raised when an approval id is unknown to the approval store."""


@runtime_checkable
class ApprovalStore(Protocol):
    """Read-side interface of the approval service store."""

    def get(self, approval_id: str) -> Approval:
        """Return the approval with ``approval_id`` or raise."""


class JsonApprovalRegistry:
    """File-backed approval registry used by the approval service.

    This is the trusted side of the two-service split: it issues and persists
    approval records atomically.  The delivery service only needs the
    :class:`ApprovalStore` read interface (in a real deployment this would be
    an HTTP/RPC API backed by the same store).
    """

    def __init__(self, path: str | Path) -> None:
        self._path = Path(path)
        self._lock = threading.RLock()
        self._approvals: dict[str, Approval] = {}
        if self._path.is_file():
            payload = json.loads(self._path.read_text(encoding="utf-8"))
            for record in payload.get("approvals", []):
                approval = Approval.from_dict(record)
                self._approvals[approval.approval_id] = approval

    def issue(
        self,
        *,
        approver: str,
        target_path: str,
        fingerprint: TargetFingerprint,
        rule: PublishRule,
        trust: TrustEvidence,
        note: str = "",
        approval_id: str | None = None,
        issued_at: str | None = None,
    ) -> Approval:
        """Issue and persist a new approval bound to the given evidence."""
        if not approver or not approver.strip():
            raise ValueError("approver identity must be non-empty")
        if not rule.id:
            raise ValueError("rule id must be non-empty")
        approval = Approval(
            approval_id=approval_id or f"apr_{secrets.token_hex(12)}",
            approver=approver.strip(),
            issued_at=issued_at or now_iso(),
            target_path=target_path,
            fingerprint=fingerprint,
            rule_id=rule.id,
            rule_version=rule.version,
            trust=trust,
            note=note,
        )
        with self._lock:
            if approval.approval_id in self._approvals:
                raise ValueError(
                    f"approval id already exists: {approval.approval_id}"
                )
            self._approvals[approval.approval_id] = approval
            self._persist_locked()
        return approval

    def issue_for_receipt(
        self,
        receipt: DiscoveryReceipt,
        rule: PublishRule,
        *,
        approver: str,
        note: str = "",
    ) -> Approval:
        """Issue an approval from a publisher :class:`DiscoveryReceipt`."""
        return self.issue(
            approver=approver,
            target_path=receipt.target_path,
            fingerprint=receipt.fingerprint,
            rule=rule,
            trust=receipt.trust,
            note=note,
        )

    def get(self, approval_id: str) -> Approval:
        """Return an approval or raise :class:`ApprovalNotFoundError`."""
        with self._lock:
            approval = self._approvals.get(approval_id)
        if approval is None:
            raise ApprovalNotFoundError(approval_id)
        return approval

    def list(self) -> list[Approval]:
        """Return all issued approvals."""
        with self._lock:
            return list(self._approvals.values())

    def revoke(self, approval_id: str, *, by: str, reason: str) -> Approval:
        """Mark an approval revoked and persist the change."""
        with self._lock:
            current = self.get(approval_id)
            updated = dataclasses.replace(
                current,
                revoked=True,
                revocation_note=f"{by}: {reason}",
            )
            self._approvals[approval_id] = updated
            self._persist_locked()
            return updated

    def _persist_locked(self) -> None:
        _atomic_write_json(
            self._path,
            {
                "version": 1,
                "approvals": [
                    approval.to_dict()
                    for approval in sorted(
                        self._approvals.values(),
                        key=lambda item: item.issued_at,
                    )
                ],
            },
        )


@dataclass
class ResolvedTarget:
    """A target resolved through a fresh, fully verified TUF walk."""

    targetinfo: TargetFile
    trust: TrustEvidence


class TufSource(Protocol):
    """Abstraction over the python-tuf download workflow used by the gate."""

    def resolve(self, target_path: str) -> ResolvedTarget:
        """Refresh metadata and resolve ``target_path`` with full verification."""

    def download_verified(
        self, target_file: TargetFile, destination: str | Path
    ) -> str:
        """Download ``target_file`` to ``destination`` and verify its hashes."""


class TufTargetNotFoundError(Exception):
    """Raised when current trusted metadata does not list the target."""


def build_trust_evidence(
    updater: Updater,
    target_path: str,
    target_file: TargetFile,
    *,
    observed_at: str | None = None,
) -> TrustEvidence:
    """Extract :class:`TrustEvidence` for a resolved target from an Updater.

    Uses the public ``Updater.trusted_set`` view and the verified delegation
    chain helper on ``TrustedMetadataSet``.
    """
    trusted_set = updater.trusted_set
    chain = trusted_set.delegation_chain(target_path, target_file)
    return TrustEvidence(
        root_version=trusted_set.root.version,
        timestamp_version=trusted_set.timestamp.version,
        snapshot_version=trusted_set.snapshot.version,
        targets_version=trusted_set.targets.version,
        delegation_chain=chain,
        role_versions={role: trusted_set[role].version for role in chain},
        consistent_snapshot=bool(trusted_set.root.consistent_snapshot),
        observed_at=observed_at or now_iso(),
    )


class NgclientTufSource:
    """:class:`TufSource` backed by a real :class:`tuf.ngclient.Updater`.

    Every :meth:`resolve` and :meth:`download_verified` call creates a fresh
    ``Updater`` with its own empty metadata cache seeded from the pinned
    trusted root bytes.  Each gate verification therefore refreshes metadata
    online from the repository and starts from the root trust anchor rather
    than reusing a possibly stale client cache.
    """

    def __init__(
        self,
        *,
        metadata_base_url: str,
        target_base_url: str,
        bootstrap_root: bytes,
        fetcher: FetcherInterface | None = None,
        config: UpdaterConfig | None = None,
        metadata_cache_root: str | Path | None = None,
    ) -> None:
        self._metadata_base_url = metadata_base_url
        self._target_base_url = target_base_url
        self._bootstrap_root = bootstrap_root
        self._fetcher = fetcher
        self._config = config
        self._metadata_cache_root = (
            Path(metadata_cache_root)
            if metadata_cache_root is not None
            else None
        )
        if self._metadata_cache_root is not None:
            self._metadata_cache_root.mkdir(parents=True, exist_ok=True)

    def _new_updater(self) -> Updater:
        if self._metadata_cache_root is not None:
            metadata_dir = tempfile.mkdtemp(
                prefix="approval-meta-", dir=str(self._metadata_cache_root)
            )
        else:
            metadata_dir = tempfile.mkdtemp(prefix="approval-meta-")
        return Updater(
            metadata_dir,
            self._metadata_base_url,
            None,
            self._target_base_url,
            self._fetcher,
            self._config,
            bootstrap=self._bootstrap_root,
        )

    def resolve(self, target_path: str) -> ResolvedTarget:
        """Resolve ``target_path`` using a fresh Updater and online refresh."""
        updater = self._new_updater()
        target_file = updater.get_targetinfo(target_path)
        if target_file is None:
            raise TufTargetNotFoundError(
                f"target {target_path!r} is not present in current trusted metadata"
            )
        trust = build_trust_evidence(updater, target_path, target_file)
        return ResolvedTarget(targetinfo=target_file, trust=trust)

    def download_verified(
        self, target_file: TargetFile, destination: str | Path
    ) -> str:
        """Download through an Updater; python-tuf verifies length and hashes."""
        updater = self._new_updater()
        return updater.download_target(target_file, filepath=str(destination))


class JobState(str, Enum):
    """Lifecycle state of a deployment job."""

    CREATED = "created"
    LOADING_APPROVAL = "loading_approval"
    CHECKING_POLICY = "checking_policy"
    REFRESHING_METADATA = "refreshing_metadata"
    RESOLVING_TARGET = "resolving_target"
    ACQUIRING_BYTES = "acquiring_bytes"
    VERIFYING_BYTES = "verifying_bytes"
    DELIVERING = "delivering"
    DELIVERED = "delivered"
    REJECTED = "rejected"
    FAILED = "failed"


@dataclass
class JobEvent:
    """One state-transition or observation event."""

    at: str
    state: str
    message: str


@dataclass
class DownloadAttempt:
    """Record of a single acquisition attempt (including failures)."""

    number: int
    started_at: str
    ok: bool
    error_code: str | None
    detail: str
    byte_count: int | None = None

    def to_dict(self) -> dict[str, Any]:
        """Serialize to a JSON-friendly dictionary."""
        return {
            "number": self.number,
            "started_at": self.started_at,
            "ok": self.ok,
            "error_code": self.error_code,
            "detail": self.detail,
            "byte_count": self.byte_count,
        }


@dataclass
class DeploymentJob:
    """Explicit state machine for one approval-to-delivery run.

    The only way to reach :attr:`JobState.DELIVERED` is to pass every
    verification check and atomically place the verified file.  Download
    retries append :class:`DownloadAttempt` records and never flip an
    unverified run to success.
    """

    approval_id: str
    state: JobState = JobState.CREATED
    events: list[JobEvent] = field(default_factory=list)
    attempts: list[DownloadAttempt] = field(default_factory=list)

    def transition(self, state: JobState, message: str = "") -> None:
        """Move the job to ``state`` and record an event."""
        self.state = state
        self.events.append(JobEvent(now_iso(), state.value, message))

    def record_attempt(self, attempt: DownloadAttempt) -> None:
        """Append a download attempt record."""
        self.attempts.append(attempt)

    @property
    def succeeded(self) -> bool:
        """Return True only when the job reached the delivered state."""
        return self.state is JobState.DELIVERED

    def event_log(self) -> list[dict[str, str]]:
        """Return the event log as plain dictionaries."""
        return [
            {"at": event.at, "state": event.state, "message": event.message}
            for event in self.events
        ]


@dataclass
class CheckResult:
    """Result of one verification check."""

    name: str
    passed: bool
    detail: str = ""
    code: str | None = None

    def to_dict(self) -> dict[str, Any]:
        """Serialize to a JSON-friendly dictionary."""
        return {
            "name": self.name,
            "passed": self.passed,
            "detail": self.detail,
            "code": self.code,
        }


@dataclass
class VerificationReport:
    """Structured result of the approval re-verification interface."""

    approval_id: str
    target_path: str
    checked_at: str
    ok: bool
    approval_digest: str | None
    current_digest: str | None
    approval_trust: dict[str, Any] | None
    current_trust: dict[str, Any] | None
    delegation_changed: bool
    trust_changed: bool
    approval_reusable: bool
    rejection_code: str | None
    reason: str
    checks: list[CheckResult]
    verified_file: str | None = None
    pending_path: str | None = None
    cache_was_tampered: bool = False
    recovered_by_redownload: bool = False
    attempts: list[dict[str, Any]] = field(default_factory=list)
    reuse_explanation: str = ""

    def to_dict(self) -> dict[str, Any]:
        """Serialize to a JSON-friendly dictionary."""
        return {
            "approval_id": self.approval_id,
            "target_path": self.target_path,
            "checked_at": self.checked_at,
            "ok": self.ok,
            "approval_digest": self.approval_digest,
            "current_digest": self.current_digest,
            "approval_trust": self.approval_trust,
            "current_trust": self.current_trust,
            "delegation_changed": self.delegation_changed,
            "trust_changed": self.trust_changed,
            "approval_reusable": self.approval_reusable,
            "rejection_code": self.rejection_code,
            "reason": self.reason,
            "reuse_explanation": self.reuse_explanation,
            "verified_file": self.verified_file,
            "pending_path": self.pending_path,
            "cache_was_tampered": self.cache_was_tampered,
            "recovered_by_redownload": self.recovered_by_redownload,
            "attempts": self.attempts,
            "checks": [check.to_dict() for check in self.checks],
        }

    def summary(self) -> str:
        """Return a one-line human-readable verdict."""
        if self.ok:
            reuse = (
                "approval reused" if self.approval_reusable else "new approval"
            )
            return (
                f"VERIFIED {self.target_path} ({self.current_digest}) - {reuse}; "
                f"{self.reuse_explanation}"
            )
        return f"REJECTED {self.target_path} [{self.rejection_code}]: {self.reason}"


@dataclass
class DeploymentOutcome:
    """Result of the deployment entry point :meth:`ApprovalGate.deploy`."""

    status: str
    approval_id: str
    report: VerificationReport
    job: DeploymentJob
    delivered_path: str | None = None
    approval_reused: bool = False

    @property
    def delivered(self) -> bool:
        """Return True when verified bytes were placed at the destination."""
        return self.status == DELIVERED

    def require_delivered(self) -> DeploymentOutcome:
        """Raise :class:`ApprovalRejectedError` unless deployment succeeded."""
        if not self.delivered:
            raise ApprovalRejectedError(self.report)
        return self


class ApprovalRejectedError(Exception):
    """Raised by strict callers when the gate rejects an approval."""

    def __init__(self, report: VerificationReport) -> None:
        self.report = report
        super().__init__(report.summary())


class ApprovalGate:
    """Delivery-side approval verification and deployment entry point.

    Args:
        source: TUF resolution/download backend (typically
            :class:`NgclientTufSource`).
        store: Approval record store (typically
            :class:`JsonApprovalRegistry`).
        policy: Current :class:`PublishPolicy` or a
            :class:`PolicyProvider` for online rule refresh.
        delivery_dir: Directory where verified artifacts are delivered.
        staging_dir: Directory for this-run verified staging copies. Defaults
            to ``delivery_dir/.approval-staging``.
        pending_dir: Default root for publisher hand-off files; the pending
            path for a target is ``pending_dir/<target_path>``.
    """

    def __init__(
        self,
        source: TufSource,
        store: ApprovalStore,
        policy: PublishPolicy | PolicyProvider,
        *,
        delivery_dir: str | Path,
        staging_dir: str | Path | None = None,
        pending_dir: str | Path | None = None,
    ) -> None:
        self._source = source
        self._store = store
        if isinstance(policy, PublishPolicy):
            self._policy_provider: PolicyProvider = StaticPolicyProvider(policy)
        else:
            self._policy_provider = policy
        self.delivery_dir = Path(delivery_dir)
        self.delivery_dir.mkdir(parents=True, exist_ok=True)
        self.staging_dir = Path(
            staging_dir or (self.delivery_dir / ".approval-staging")
        )
        self.staging_dir.mkdir(parents=True, exist_ok=True)
        self.pending_dir = (
            Path(pending_dir) if pending_dir is not None else None
        )

    def verify(
        self,
        approval_id: str,
        *,
        pending_path: str | Path | None = None,
        allow_cache: bool = True,
        allow_redownload: bool = True,
        max_download_attempts: int = 3,
    ) -> VerificationReport:
        """Run the explicit approval verification interface.

        Performs fresh metadata re-verification, identity/policy checks and
        this-run byte hashing (using the pending file or a verified
        re-download).  Does not place a file in the delivery directory.
        """
        outcome = self._run(
            approval_id,
            pending_path=pending_path,
            allow_cache=allow_cache,
            allow_redownload=allow_redownload,
            max_download_attempts=max_download_attempts,
            destination=None,
            deliver=False,
        )
        return outcome.report

    def deploy(
        self,
        approval_id: str,
        *,
        destination: str | Path | None = None,
        pending_path: str | Path | None = None,
        allow_cache: bool = True,
        allow_redownload: bool = True,
        max_download_attempts: int = 3,
    ) -> DeploymentOutcome:
        """Verify the approval this run and deliver the verified bytes.

        On success the exact bytes that passed this-run verification are
        atomically copied to ``destination`` (default
        ``delivery_dir/<target_path>``) and the outcome states whether the
        approval could be reused.  On rejection no destination file is
        written and the report carries the machine-readable reason.
        """
        return self._run(
            approval_id,
            pending_path=pending_path,
            allow_cache=allow_cache,
            allow_redownload=allow_redownload,
            max_download_attempts=max_download_attempts,
            destination=Path(destination) if destination is not None else None,
            deliver=True,
        )

    def deploy_or_raise(
        self,
        approval_id: str,
        *,
        destination: str | Path | None = None,
        pending_path: str | Path | None = None,
        allow_cache: bool = True,
        allow_redownload: bool = True,
        max_download_attempts: int = 3,
    ) -> DeploymentOutcome:
        """Like :meth:`deploy` but raise :class:`ApprovalRejectedError`."""
        return self.deploy(
            approval_id,
            destination=destination,
            pending_path=pending_path,
            allow_cache=allow_cache,
            allow_redownload=allow_redownload,
            max_download_attempts=max_download_attempts,
        ).require_delivered()

    def _run(
        self,
        approval_id: str,
        *,
        pending_path: str | Path | None,
        allow_cache: bool,
        allow_redownload: bool,
        max_download_attempts: int,
        destination: Path | None,
        deliver: bool,
    ) -> DeploymentOutcome:
        job = DeploymentJob(approval_id=approval_id)
        checks: list[CheckResult] = []
        checked_at = now_iso()

        def failure_outcome(
            code: str,
            reason: str,
            *,
            job_state: JobState = JobState.REJECTED,
            approval: Approval | None = None,
            current_fingerprint: TargetFingerprint | None = None,
            current_trust: TrustEvidence | None = None,
            delegation_changed: bool = False,
            trust_changed: bool = False,
            pending: Path | None = None,
            cache_tampered: bool = False,
            recovered: bool = False,
            verified_file: str | None = None,
            reuse_explanation: str = "",
        ) -> DeploymentOutcome:
            job.transition(job_state, f"{code}: {reason}")
            report = VerificationReport(
                approval_id=approval_id,
                target_path=approval.target_path
                if approval is not None
                else "",
                checked_at=checked_at,
                ok=False,
                approval_digest=approval.fingerprint.digest
                if approval is not None
                else None,
                current_digest=current_fingerprint.digest
                if current_fingerprint is not None
                else None,
                approval_trust=approval.trust.to_dict()
                if approval is not None
                else None,
                current_trust=current_trust.to_dict()
                if current_trust is not None
                else None,
                delegation_changed=delegation_changed,
                trust_changed=trust_changed,
                approval_reusable=False,
                rejection_code=code,
                reason=reason,
                checks=list(checks),
                verified_file=verified_file,
                pending_path=str(pending) if pending is not None else None,
                cache_was_tampered=cache_tampered,
                recovered_by_redownload=recovered,
                attempts=[attempt.to_dict() for attempt in job.attempts],
                reuse_explanation=reuse_explanation,
            )
            return DeploymentOutcome(
                status=REJECTED,
                approval_id=approval_id,
                report=report,
                job=job,
                approval_reused=False,
            )

        # 1. Load the historical approval claim.
        job.transition(JobState.LOADING_APPROVAL)
        try:
            approval = self._store.get(approval_id)
        except ApprovalNotFoundError:
            checks.append(
                CheckResult(
                    "approval_record",
                    False,
                    f"unknown approval {approval_id}",
                    APPROVAL_NOT_FOUND,
                )
            )
            return failure_outcome(
                APPROVAL_NOT_FOUND,
                f"No approval record with id {approval_id!r} exists",
            )

        pending = self._resolve_pending(approval, pending_path)
        checks.append(
            CheckResult(
                "approval_record",
                True,
                f"approval {approval.approval_id} issued by {approval.approver} "
                f"at {approval.issued_at}",
            )
        )
        if approval.revoked:
            checks.append(
                CheckResult(
                    "approval_revocation",
                    False,
                    approval.revocation_note,
                    APPROVAL_REVOKED,
                )
            )
            return failure_outcome(
                APPROVAL_REVOKED,
                f"approval {approval_id} was revoked: {approval.revocation_note}",
                approval=approval,
                pending=pending,
            )
        checks.append(
            CheckResult("approval_revocation", True, "approval is not revoked")
        )

        # 2. Check the current publishing policy rule.
        job.transition(JobState.CHECKING_POLICY)
        try:
            policy = self._policy_provider.current_policy()
        except Exception as exc:  # policy store outage must fail closed
            checks.append(
                CheckResult(
                    "publish_rule",
                    False,
                    f"could not load current policy: {exc}",
                    POLICY_RULE_MISSING,
                )
            )
            return failure_outcome(
                POLICY_RULE_MISSING,
                f"Could not load current publishing policy: {exc}",
                approval=approval,
                pending=pending,
            )
        rule = policy.matching_rule(approval.target_path)
        if rule is None:
            checks.append(
                CheckResult(
                    "publish_rule",
                    False,
                    f"no enabled policy rule covers target path {approval.target_path!r}",
                    POLICY_RULE_MISSING,
                )
            )
            return failure_outcome(
                POLICY_RULE_MISSING,
                f"Publishing rules no longer cover target path {approval.target_path!r}",
                approval=approval,
                pending=pending,
            )
        if not rule.requires_approval:
            checks.append(
                CheckResult(
                    "publish_rule",
                    False,
                    f"rule {rule.id} now routes this path to direct updates",
                    POLICY_RULE_NOT_GATED,
                )
            )
            return failure_outcome(
                POLICY_RULE_NOT_GATED,
                f"Rule {rule.id!r} no longer requires approval for "
                f"{approval.target_path!r}; use the existing Updater interface",
                approval=approval,
                pending=pending,
            )
        if rule.id != approval.rule_id:
            checks.append(
                CheckResult(
                    "publish_rule",
                    False,
                    f"approval bound to rule {approval.rule_id} v{approval.rule_version}, "
                    f"current covering rule is {rule.id} v{rule.version}",
                    POLICY_RULE_MISMATCH,
                )
            )
            return failure_outcome(
                POLICY_RULE_MISMATCH,
                f"Approval was issued under rule {approval.rule_id!r} but current "
                f"covering rule is {rule.id!r}",
                approval=approval,
                pending=pending,
            )
        checks.append(
            CheckResult(
                "publish_rule",
                True,
                f"rule {rule.id} v{rule.version} is active and requires approval "
                f"for {approval.target_path!r}",
            )
        )

        # 3. Fresh online TUF re-verification of metadata and target identity.
        job.transition(
            JobState.REFRESHING_METADATA, "refreshing trusted metadata"
        )
        try:
            resolved = self._source.resolve(approval.target_path)
        except TufTargetNotFoundError as exc:
            checks.append(
                CheckResult(
                    "tuf_reverification", False, str(exc), TARGET_NOT_FOUND
                )
            )
            return failure_outcome(
                TARGET_NOT_FOUND,
                str(exc),
                approval=approval,
                pending=pending,
            )
        except (
            tuf_exceptions.RepositoryError,
            tuf_exceptions.DownloadError,
            OSError,
        ) as exc:
            detail = f"{type(exc).__name__}: {exc}"
            checks.append(
                CheckResult(
                    "tuf_reverification",
                    False,
                    f"fresh metadata verification failed: {detail}",
                    METADATA_REFRESH_FAILED,
                )
            )
            return failure_outcome(
                METADATA_REFRESH_FAILED,
                f"Could not re-verify TUF metadata during delivery: {detail}",
                approval=approval,
                pending=pending,
            )

        current_target = resolved.targetinfo
        current_fingerprint = TargetFingerprint.from_targetfile(current_target)
        current_trust = resolved.trust
        checks.append(
            CheckResult(
                "tuf_reverification",
                True,
                "freshly refreshed metadata verified signatures, versions and "
                f"delegation constraints; chain={'/'.join(current_trust.delegation_chain)}",
            )
        )

        if current_target.path != approval.target_path:
            checks.append(
                CheckResult(
                    "target_path",
                    False,
                    f"metadata path {current_target.path!r} != approved path "
                    f"{approval.target_path!r}",
                    TARGET_PATH_MISMATCH,
                )
            )
            return failure_outcome(
                TARGET_PATH_MISMATCH,
                f"Target path changed: approved {approval.target_path!r}, current "
                f"metadata {current_target.path!r}",
                approval=approval,
                current_fingerprint=current_fingerprint,
                current_trust=current_trust,
                pending=pending,
            )

        identity_matches = approval.fingerprint.matches_targetfile(
            current_target
        )
        delegation_changed = (
            approval.trust.delegation_chain != current_trust.delegation_chain
        )
        trust_changes = approval.trust.changed_fields(current_trust)
        trust_changed = bool(trust_changes)
        if not identity_matches:
            checks.append(
                CheckResult(
                    "byte_identity",
                    False,
                    f"approved {approval.fingerprint.digest} "
                    f"(length {approval.fingerprint.length}) but current signed "
                    f"metadata says {current_fingerprint.digest} "
                    f"(length {current_fingerprint.length})",
                    TARGET_IDENTITY_CHANGED,
                )
            )
            return failure_outcome(
                TARGET_IDENTITY_CHANGED,
                f"Same target path {approval.target_path!r} now names different bytes: "
                f"{approval.fingerprint.digest} -> {current_fingerprint.digest}. "
                "The historical approval cannot be reused; a new approval for the "
                "new digest is required.",
                approval=approval,
                current_fingerprint=current_fingerprint,
                current_trust=current_trust,
                delegation_changed=delegation_changed,
                trust_changed=trust_changed,
                pending=pending,
            )

        checks.append(
            CheckResult(
                "byte_identity",
                True,
                f"same bytes identity in approval and current metadata: "
                f"{current_fingerprint.digest} ({current_fingerprint.length} bytes)",
            )
        )
        if delegation_changed:
            checks.append(
                CheckResult(
                    "trust_chain",
                    True,
                    "delegated role changed but the new signed chain still authorizes "
                    "the identical path and digest: "
                    f"{'/'.join(approval.trust.delegation_chain)} -> "
                    f"{'/'.join(current_trust.delegation_chain)}",
                )
            )
        else:
            checks.append(
                CheckResult(
                    "trust_chain",
                    True,
                    f"delegation chain unchanged: {'/'.join(current_trust.delegation_chain)}",
                )
            )

        # 4. Obtain bytes that are verified in THIS run.
        job.transition(JobState.ACQUIRING_BYTES)
        verified_staging: Path | None = None
        cache_tampered = False
        used_pending = False

        if allow_cache and pending is not None:
            job.transition(JobState.VERIFYING_BYTES)
            if not pending.is_file():
                checks.append(
                    CheckResult(
                        "pending_artifact",
                        False,
                        f"pending delivery file was cleaned up: {pending}",
                        PENDING_FILE_MISSING,
                    )
                )
            else:
                pending_digest = sha256_file(pending)
                pending_fingerprint = TargetFingerprint(
                    path=approval.target_path,
                    length=pending.stat().st_size,
                    hashes={PRIMARY_HASH_ALGORITHM: pending_digest},
                )
                if pending_fingerprint.matches_targetfile(current_target):
                    staging = self._staging_path(approval_id, "pending")
                    shutil.copyfile(pending, staging)
                    if self._verify_against_target(staging, current_target):
                        verified_staging = staging
                        used_pending = True
                        checks.append(
                            CheckResult(
                                "pending_artifact",
                                True,
                                "on-disk pending file re-hashed this run and matches "
                                f"{current_fingerprint.digest}",
                            )
                        )
                    else:  # pragma: no cover - copy of verified bytes cannot fail
                        checks.append(
                            CheckResult(
                                "pending_artifact",
                                False,
                                "staged copy failed verification",
                                VERIFIED_BYTES_MISMATCH,
                            )
                        )
                else:
                    cache_tampered = True
                    checks.append(
                        CheckResult(
                            "pending_artifact",
                            False,
                            f"pending file bytes {pending_digest[:24]}... do not match "
                            f"expected {current_fingerprint.digest[:31]}...; the disk "
                            "file was replaced or corrupted",
                            PENDING_BYTES_MISMATCH,
                        )
                    )

        recovered_by_redownload = False
        last_failure_code: str | None = None
        redownload_attempted = False
        if verified_staging is None and allow_redownload:
            redownload_attempted = True
            verified_staging, _attempts, last_failure_code = (
                self._download_with_retries(
                    job, current_target, approval_id, max_download_attempts
                )
            )
            if verified_staging is not None:
                recovered_by_redownload = True
                checks.append(
                    CheckResult(
                        "verified_redownload",
                        True,
                        "re-fetched target through python-tuf and independently "
                        f"re-hashed it: {verified_staging}",
                    )
                )

        if verified_staging is None:
            if redownload_attempted and last_failure_code == "hash_mismatch":
                code = VERIFIED_BYTES_MISMATCH
                reason = (
                    "A downloaded file failed TUF hash verification; unverified "
                    "bytes were not promoted to success."
                )
                job_state = JobState.REJECTED
            elif redownload_attempted and last_failure_code == "download_error":
                code = DOWNLOAD_FAILED
                reason = (
                    f"Could not obtain verified bytes after {max_download_attempts} "
                    f"download attempt(s): transport/download failures."
                )
                job_state = JobState.FAILED
            elif cache_tampered:
                code = PENDING_BYTES_MISMATCH
                reason = (
                    "The pending cache file has bytes different from the approved "
                    "digest and redownload was disabled or unavailable; the "
                    "replaced file is not delivered."
                )
                job_state = JobState.REJECTED
            elif pending is not None and not pending.is_file():
                code = PENDING_FILE_MISSING
                reason = (
                    f"The pending file {pending} is missing and redownload was "
                    "disabled or unavailable."
                )
                job_state = JobState.REJECTED
            else:
                code = DOWNLOAD_FAILED
                reason = (
                    f"Could not obtain verified bytes after {max_download_attempts} "
                    f"attempt(s): {last_failure_code or 'unknown error'}"
                )
                job_state = JobState.FAILED
            checks.append(CheckResult("acquisition", False, reason, code))
            return failure_outcome(
                code,
                reason,
                job_state=job_state,
                approval=approval,
                current_fingerprint=current_fingerprint,
                current_trust=current_trust,
                delegation_changed=delegation_changed,
                trust_changed=trust_changed,
                pending=pending,
                cache_tampered=cache_tampered,
                recovered=False,
            )

        # 5. Final this-run verification of the exact deliverable bytes
        #    against the approval-bound fingerprint (equal to current
        #    metadata here because identity_matches passed).
        job.transition(JobState.VERIFYING_BYTES)
        deliverable_digest = sha256_file(verified_staging)
        if (
            f"{PRIMARY_HASH_ALGORITHM}:{deliverable_digest}"
            != approval.fingerprint.digest
        ):
            checks.append(
                CheckResult(
                    "delivery_bytes",
                    False,
                    f"deliverable hash {deliverable_digest} != approval digest "
                    f"{approval.fingerprint.digest}",
                    VERIFIED_BYTES_MISMATCH,
                )
            )
            return failure_outcome(
                VERIFIED_BYTES_MISMATCH,
                "Final deliverable bytes do not match the approval-bound digest.",
                approval=approval,
                current_fingerprint=current_fingerprint,
                current_trust=current_trust,
                delegation_changed=delegation_changed,
                trust_changed=trust_changed,
                pending=pending,
                cache_tampered=cache_tampered,
                recovered=recovered_by_redownload,
                verified_file=str(verified_staging),
            )
        checks.append(
            CheckResult(
                "delivery_bytes",
                True,
                f"exact bytes to deliver re-hashed as {deliverable_digest} and match "
                "the approval",
            )
        )

        reuse_explanation = self._reuse_explanation(
            approval=approval,
            current_trust=current_trust,
            delegation_changed=delegation_changed,
            trust_changes=trust_changes,
            rule=rule,
            pending_used=used_pending,
            recovered=recovered_by_redownload,
            cache_tampered=cache_tampered,
        )

        report = VerificationReport(
            approval_id=approval.approval_id,
            target_path=approval.target_path,
            checked_at=checked_at,
            ok=True,
            approval_digest=approval.fingerprint.digest,
            current_digest=current_fingerprint.digest,
            approval_trust=approval.trust.to_dict(),
            current_trust=current_trust.to_dict(),
            delegation_changed=delegation_changed,
            trust_changed=trust_changed,
            approval_reusable=True,
            rejection_code=None,
            reason="All this-run checks passed.",
            checks=checks,
            verified_file=str(verified_staging),
            pending_path=str(pending) if pending is not None else None,
            cache_was_tampered=cache_tampered,
            recovered_by_redownload=recovered_by_redownload,
            attempts=[attempt.to_dict() for attempt in job.attempts],
            reuse_explanation=reuse_explanation,
        )

        # verify() callers ask for the report only: no delivery destination.
        if not deliver:
            job.transition(
                JobState.DELIVERED, "verification succeeded (report only)"
            )
            return DeploymentOutcome(
                status=DELIVERED,
                approval_id=approval_id,
                report=report,
                job=job,
                delivered_path=str(verified_staging),
                approval_reused=True,
            )

        # 6. Atomically place the verified bytes at the deployment destination.
        job.transition(JobState.DELIVERING, "delivering verified bytes")
        target_destination = destination or (
            self.delivery_dir / approval.target_path
        )
        if target_destination.is_dir():
            target_destination = target_destination / approval.target_path
        target_destination.parent.mkdir(parents=True, exist_ok=True)
        temporary_destination = target_destination.with_name(
            f".{target_destination.name}.tmp-{secrets.token_hex(4)}"
        )
        try:
            shutil.copyfile(verified_staging, temporary_destination)
            os.replace(temporary_destination, target_destination)
        except OSError as exc:
            with contextlib.suppress(FileNotFoundError):
                temporary_destination.unlink()
            checks.append(
                CheckResult("delivery", False, str(exc), DELIVERY_FAILED)
            )
            report.ok = False
            report.approval_reusable = False
            report.rejection_code = DELIVERY_FAILED
            report.reason = (
                f"Failed to place artifact at {target_destination}: {exc}"
            )
            job.transition(JobState.FAILED, DELIVERY_FAILED)
            return DeploymentOutcome(
                status=REJECTED,
                approval_id=approval_id,
                report=report,
                job=job,
                approval_reused=False,
            )

        job.transition(JobState.DELIVERED, f"delivered {target_destination}")
        return DeploymentOutcome(
            status=DELIVERED,
            approval_id=approval_id,
            report=report,
            job=job,
            delivered_path=str(target_destination),
            approval_reused=True,
        )

    def _resolve_pending(
        self, approval: Approval, pending_path: str | Path | None
    ) -> Path | None:
        if pending_path is not None:
            return Path(pending_path)
        if self.pending_dir is not None:
            return self.pending_dir / approval.target_path
        return None

    def _staging_path(self, approval_id: str, tag: str) -> Path:
        directory = self.staging_dir / approval_id
        directory.mkdir(parents=True, exist_ok=True)
        return directory / f"verified-{tag}-{secrets.token_hex(6)}.bin"

    @staticmethod
    def _verify_against_target(path: Path, target_file: TargetFile) -> bool:
        try:
            with open(path, "rb") as handle:
                target_file.verify_length_and_hashes(handle)
            return True
        except (OSError, tuf_exceptions.LengthOrHashMismatchError):
            return False

    def _download_with_retries(
        self,
        job: DeploymentJob,
        target_file: TargetFile,
        approval_id: str,
        max_attempts: int,
    ) -> tuple[Path | None, list[DownloadAttempt], str | None]:
        attempts: list[DownloadAttempt] = []
        last_code: str | None = None
        for number in range(1, max_attempts + 1):
            started = now_iso()
            staging = self._staging_path(approval_id, f"attempt-{number}")
            try:
                downloaded = self._source.download_verified(
                    target_file, staging
                )
                staging_path = Path(downloaded)
                if not self._verify_against_target(staging_path, target_file):
                    raise tuf_exceptions.LengthOrHashMismatchError(
                        "post-download independent hash verification failed"
                    )
                size = staging_path.stat().st_size
                attempt = DownloadAttempt(
                    number=number,
                    started_at=started,
                    ok=True,
                    error_code=None,
                    detail="downloaded and verified against signed TargetFile",
                    byte_count=size,
                )
                attempts.append(attempt)
                job.record_attempt(attempt)
                return staging_path, attempts, None
            except tuf_exceptions.LengthOrHashMismatchError as exc:
                last_code = "hash_mismatch"
                attempt = DownloadAttempt(
                    number=number,
                    started_at=started,
                    ok=False,
                    error_code=last_code,
                    detail=f"{type(exc).__name__}: {exc}",
                )
                attempts.append(attempt)
                job.record_attempt(attempt)
                with contextlib.suppress(FileNotFoundError):
                    staging.unlink()
                # A content/hash verification failure is not a transient
                # transport failure: retrying against the same authenticated
                # metadata cannot make unverified bytes become valid.
                return None, attempts, last_code
            except (tuf_exceptions.DownloadError, OSError) as exc:
                last_code = "download_error"
                attempt = DownloadAttempt(
                    number=number,
                    started_at=started,
                    ok=False,
                    error_code=last_code,
                    detail=f"{type(exc).__name__}: {exc}",
                )
                attempts.append(attempt)
                job.record_attempt(attempt)
                with contextlib.suppress(FileNotFoundError):
                    staging.unlink()
                message = f"attempt {number} failed: {exc}"
                if number < max_attempts:
                    message += "; retrying"
                job.transition(JobState.ACQUIRING_BYTES, message)
                continue
        return None, attempts, last_code

    @staticmethod
    def _reuse_explanation(
        *,
        approval: Approval,
        current_trust: TrustEvidence,
        delegation_changed: bool,
        trust_changes: list[str],
        rule: PublishRule,
        pending_used: bool,
        recovered: bool,
        cache_tampered: bool,
    ) -> str:
        digest = approval.fingerprint.digest
        acquisition = (
            "this-run re-hashed pending file"
            if pending_used
            else "TUF-verified re-download"
        )
        if delegation_changed:
            return (
                "Approval reusable: delegation chain changed "
                f"{'/'.join(approval.trust.delegation_chain)} -> "
                f"{'/'.join(current_trust.delegation_chain)} during the approval "
                "window, but this fresh TUF re-verification proves the same target "
                f"path and same bytes ({digest}); the new signed chain passes "
                "signature, version and path-constraint checks and rule "
                f"{rule.id} v{rule.version} is still active. Role rotation does "
                "not change content identity."
            )
        details = [
            f"same path {approval.target_path!r}",
            f"same bytes {digest}",
            f"rule {rule.id} v{rule.version} still active",
            f"bytes verified via {acquisition}",
        ]
        if trust_changes:
            details.append(
                "metadata refreshed (" + "; ".join(trust_changes) + ")"
            )
        if cache_tampered:
            details.append(
                "replaced/missing pending cache detected and bypassed"
            )
        if recovered:
            details.append("authentic bytes re-fetched through python-tuf")
        return "Approval reusable: " + "; ".join(details) + "."


__all__ = [
    "APPROVAL_NOT_FOUND",
    "APPROVAL_REVOKED",
    "POLICY_RULE_MISSING",
    "POLICY_RULE_NOT_GATED",
    "POLICY_RULE_MISMATCH",
    "METADATA_REFRESH_FAILED",
    "TARGET_NOT_FOUND",
    "TARGET_PATH_MISMATCH",
    "TARGET_IDENTITY_CHANGED",
    "PENDING_FILE_MISSING",
    "PENDING_BYTES_MISMATCH",
    "VERIFIED_BYTES_MISMATCH",
    "DOWNLOAD_FAILED",
    "DELIVERY_FAILED",
    "DELIVERED",
    "REJECTED",
    "Approval",
    "ApprovalGate",
    "ApprovalNotFoundError",
    "ApprovalRejectedError",
    "ApprovalStore",
    "CheckResult",
    "DeploymentJob",
    "DeploymentOutcome",
    "DiscoveryReceipt",
    "DownloadAttempt",
    "FilePolicyProvider",
    "JobEvent",
    "JobState",
    "JsonApprovalRegistry",
    "NgclientTufSource",
    "PolicyProvider",
    "PublishPolicy",
    "PublishRule",
    "ResolvedTarget",
    "RouteDecision",
    "StaticPolicyProvider",
    "TargetFingerprint",
    "TrustEvidence",
    "TufSource",
    "TufTargetNotFoundError",
    "VerificationReport",
    "classify_target",
    "hash_bytes",
    "now_iso",
    "path_matches_pattern",
    "sha256_file",
]
