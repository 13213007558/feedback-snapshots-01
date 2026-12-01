# Copyright 2026, TUF contributors
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Tests for the pre-deployment approval verification gate (tuf.approval).

The tests cover the security contract of the approval interface:

* approval is bound to path + byte digest + TUF trust view + approver;
* delivery re-runs fresh TUF verification and re-hashes the exact bytes;
* delegated role change with identical content is reusable;
* same-path content change, tampered/missing cache and revoked policy are
  rejected;
* download retries never promote unverified bytes to success;
* ordinary no-approval targets route to the existing Updater interface.

An in-memory fake TUF source exercises gate logic deterministically; an
on-disk two-release repository built with the example helper exercises the
real ``Updater`` + ``DirectoryFetcher`` integration.
"""

from __future__ import annotations

import importlib.util
import json
import tempfile
import unittest
from pathlib import Path
from types import ModuleType

from tuf.api import exceptions as tuf_exceptions
from tuf.api.metadata import TargetFile
from tuf.approval import (
    APPROVAL_NOT_FOUND,
    APPROVAL_REVOKED,
    DOWNLOAD_FAILED,
    PENDING_BYTES_MISMATCH,
    PENDING_FILE_MISSING,
    POLICY_RULE_MISMATCH,
    POLICY_RULE_MISSING,
    POLICY_RULE_NOT_GATED,
    TARGET_IDENTITY_CHANGED,
    TARGET_NOT_FOUND,
    VERIFIED_BYTES_MISMATCH,
    ApprovalGate,
    ApprovalRejectedError,
    FilePolicyProvider,
    JsonApprovalRegistry,
    NgclientTufSource,
    PublishPolicy,
    PublishRule,
    ResolvedTarget,
    TargetFingerprint,
    TrustEvidence,
    TufTargetNotFoundError,
    build_trust_evidence,
    classify_target,
    path_matches_pattern,
)
from tuf.ngclient import DirectoryFetcher, Updater, UpdaterConfig

WORKSPACE = Path(__file__).resolve().parents[1]
RELEASE_REPO_PATH = (
    WORKSPACE / "examples" / "approval_workflow" / "release_repo.py"
)


def _load_release_repo() -> ModuleType:
    spec = importlib.util.spec_from_file_location(
        "approval_workflow_release_repo", RELEASE_REPO_PATH
    )
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


RELEASE_REPO = _load_release_repo()


def make_trust(
    chain: tuple[str, ...] = ("targets", "builder-a"),
    *,
    targets_version: int = 1,
) -> TrustEvidence:
    return TrustEvidence(
        root_version=1,
        timestamp_version=1,
        snapshot_version=1,
        targets_version=targets_version,
        delegation_chain=chain,
        role_versions={role: 1 for role in chain},
        consistent_snapshot=True,
        observed_at="2026-01-01T00:00:00+00:00",
    )


def make_targetfile(path: str, data: bytes) -> TargetFile:
    return TargetFile.from_data(path, data, ["sha256"])


def make_policy(*, gated: bool = True) -> PublishPolicy:
    return PublishPolicy(
        version=1,
        rules=[
            PublishRule(
                id="release-bin",
                version=1,
                patterns=("app/*.bin",),
                requires_approval=gated,
                enabled=True,
            ),
            PublishRule(
                id="auto-config",
                version=1,
                patterns=("app/auto/*",),
                requires_approval=False,
                enabled=True,
            ),
        ],
    )


class FakeTufSource:
    """Configurable TufSource stand-in for gate unit tests."""

    def __init__(
        self,
        resolved: ResolvedTarget | Exception,
        *,
        download_bytes: bytes | None = None,
        download_error: Exception | None = None,
        fail_downloads: int = 0,
        write_wrong_bytes: bool = False,
    ) -> None:
        self._resolved = resolved
        self._download_bytes = download_bytes
        self._download_error = download_error
        self._fail_downloads = fail_downloads
        self._write_wrong_bytes = write_wrong_bytes
        self.download_calls = 0
        self.resolve_calls = 0

    def resolve(self, target_path: str) -> ResolvedTarget:
        self.resolve_calls += 1
        if isinstance(self._resolved, Exception):
            raise self._resolved
        return self._resolved

    def download_verified(
        self, target_file: TargetFile, destination: str | Path
    ) -> str:
        self.download_calls += 1
        if self.download_calls <= self._fail_downloads and self._download_error:
            raise self._download_error
        destination_path = Path(destination)
        destination_path.parent.mkdir(parents=True, exist_ok=True)
        if self._write_wrong_bytes:
            destination_path.write_bytes(b"wrong-bytes-that-fail-hash")
            return str(destination_path)
        data = self._download_bytes or b"authentic bytes"
        destination_path.write_bytes(data)
        return str(destination_path)


class ApprovalGateTestBase(unittest.TestCase):
    def setUp(self) -> None:
        self.temp_dir = tempfile.TemporaryDirectory()
        self.root = Path(self.temp_dir.name)
        self.delivery_dir = self.root / "deploy"
        self.staging_dir = self.root / "staging"
        self.pending_dir = self.root / "pending"
        self.pending_dir.mkdir()
        self.registry_path = self.root / "approvals.json"
        self.registry = JsonApprovalRegistry(self.registry_path)
        self.policy = make_policy()
        self.rule = self.policy.matching_rule("app/stable.bin")
        assert self.rule is not None
        self.target_path = "app/stable.bin"
        self.content = b"stable artifact bytes\n" * 4
        self.target_info = make_targetfile(self.target_path, self.content)
        self.fingerprint = TargetFingerprint.from_targetfile(self.target_info)
        self.trust_v1 = make_trust(("targets", "builder-a"), targets_version=1)
        self.approval = self.registry.issue(
            approval_id="apr-test-1",
            approver="approver:alice",
            target_path=self.target_path,
            fingerprint=self.fingerprint,
            rule=self.rule,
            trust=self.trust_v1,
        )

    def tearDown(self) -> None:
        self.temp_dir.cleanup()

    def make_gate(
        self, source: FakeTufSource, policy: PublishPolicy | None = None
    ) -> ApprovalGate:
        return ApprovalGate(
            source,
            self.registry,
            policy if policy is not None else self.policy,
            delivery_dir=self.delivery_dir,
            staging_dir=self.staging_dir,
            pending_dir=self.pending_dir,
        )

    def write_pending(self, data: bytes, relative: str | None = None) -> Path:
        path = self.pending_dir / (relative or self.target_path)
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data)
        return path


class TestFingerprintAndMatching(unittest.TestCase):
    def test_digest_canonical(self) -> None:
        fp = TargetFingerprint.from_bytes("a/b.bin", b"abc")
        self.assertEqual(
            fp.digest,
            f"sha256:{__import__('hashlib').sha256(b'abc').hexdigest()}",
        )

    def test_matches_targetfile(self) -> None:
        tf = make_targetfile("app/x.bin", b"data")
        fp = TargetFingerprint.from_targetfile(tf)
        self.assertTrue(fp.matches_targetfile(tf))
        other = make_targetfile("app/x.bin", b"different")
        self.assertFalse(fp.matches_targetfile(other))

    def test_json_roundtrip(self) -> None:
        fp = TargetFingerprint.from_bytes("a/b.bin", b"abc")
        restored = TargetFingerprint.from_dict(
            json.loads(json.dumps(fp.to_dict()))
        )
        self.assertEqual(restored, fp)

    def test_path_pattern_segment_semantics(self) -> None:
        self.assertTrue(path_matches_pattern("app/stable.bin", "app/*.bin"))
        self.assertTrue(path_matches_pattern("app/x.bin", "app/x.bin"))
        self.assertFalse(
            path_matches_pattern("app/sub/stable.bin", "app/*.bin")
        )
        self.assertFalse(path_matches_pattern("other/stable.bin", "app/*.bin"))
        self.assertFalse(path_matches_pattern("app/stable.txt", "app/*.bin"))

    def test_classify_target_routing(self) -> None:
        policy = make_policy()
        gated = classify_target(policy, "app/stable.bin")
        self.assertTrue(gated.requires_approval)
        self.assertEqual(gated.channel, "approval_gate")
        direct = classify_target(policy, "app/auto/agent.conf")
        self.assertFalse(direct.requires_approval)
        self.assertEqual(direct.channel, "existing_updater")
        unmatched = classify_target(policy, "etc/unknown.dat")
        self.assertFalse(unmatched.requires_approval)
        self.assertEqual(unmatched.channel, "existing_updater")


class TestRegistryAndPolicy(unittest.TestCase):
    def setUp(self) -> None:
        self.temp_dir = tempfile.TemporaryDirectory()
        self.path = Path(self.temp_dir.name) / "approvals.json"
        self.registry = JsonApprovalRegistry(self.path)
        self.rule = make_policy().rules[0]
        self.trust = make_trust()
        self.fp = TargetFingerprint.from_bytes("app/x.bin", b"x")

    def tearDown(self) -> None:
        self.temp_dir.cleanup()

    def test_issue_get_persist_and_reload(self) -> None:
        approval = self.registry.issue(
            approver="approver:alice",
            target_path="app/x.bin",
            fingerprint=self.fp,
            rule=self.rule,
            trust=self.trust,
            approval_id="apr-fixed",
        )
        self.assertEqual(approval.approver, "approver:alice")
        reloaded = JsonApprovalRegistry(self.path)
        self.assertEqual(reloaded.get("apr-fixed"), approval)

    def test_unknown_approval_raises(self) -> None:
        with self.assertRaises(KeyError):
            self.registry.get("nope")

    def test_empty_approver_rejected(self) -> None:
        with self.assertRaises(ValueError):
            self.registry.issue(
                approver="   ",
                target_path="app/x.bin",
                fingerprint=self.fp,
                rule=self.rule,
                trust=self.trust,
            )

    def test_revoke_persists(self) -> None:
        approval = self.registry.issue(
            approver="alice",
            target_path="app/x.bin",
            fingerprint=self.fp,
            rule=self.rule,
            trust=self.trust,
        )
        revoked = self.registry.revoke(
            approval.approval_id, by="admin", reason="incident"
        )
        self.assertTrue(revoked.revoked)
        self.assertIn("incident", revoked.revocation_note)
        self.assertTrue(
            JsonApprovalRegistry(self.path).get(approval.approval_id).revoked
        )

    def test_file_policy_provider_refresh(self) -> None:
        policy_path = Path(self.temp_dir.name) / "policy.json"
        make_policy().save(policy_path)
        provider = FilePolicyProvider(policy_path)
        self.assertIsNotNone(
            provider.current_policy().matching_rule("app/stable.bin")
        )
        revoked_policy = PublishPolicy(
            rules=[
                PublishRule(
                    id="release-bin",
                    version=2,
                    patterns=("app/*.bin",),
                    enabled=False,
                )
            ]
        )
        revoked_policy.save(policy_path)
        self.assertIsNone(
            provider.current_policy().matching_rule("app/stable.bin")
        )


class TestGateHappyPath(ApprovalGateTestBase):
    def test_deploy_uses_this_run_verified_pending_bytes(self) -> None:
        self.write_pending(self.content)
        resolved = ResolvedTarget(self.target_info, self.trust_v1)
        gate = self.make_gate(FakeTufSource(resolved))

        outcome = gate.deploy(self.approval.approval_id)

        self.assertTrue(outcome.delivered, outcome.report.reason)
        self.assertEqual(outcome.status, "delivered")
        self.assertTrue(outcome.approval_reused)
        self.assertTrue(outcome.report.ok)
        self.assertEqual(outcome.job.state.value, "delivered")
        assert outcome.delivered_path is not None
        self.assertEqual(
            Path(outcome.delivered_path).read_bytes(), self.content
        )
        # The gate re-resolved metadata exactly once.
        self.assertEqual(gate._source.resolve_calls, 1)

    def test_verify_returns_report_without_delivery(self) -> None:
        self.write_pending(self.content)
        gate = self.make_gate(
            FakeTufSource(ResolvedTarget(self.target_info, self.trust_v1))
        )
        report = gate.verify(self.approval.approval_id)
        self.assertTrue(report.ok, report.reason)
        self.assertTrue(report.approval_reusable)
        self.assertFalse(
            self.delivery_dir.exists() and any(self.delivery_dir.iterdir())
        )

    def test_deploy_or_raise_returns_outcome(self) -> None:
        self.write_pending(self.content)
        gate = self.make_gate(
            FakeTufSource(ResolvedTarget(self.target_info, self.trust_v1))
        )
        outcome = gate.deploy_or_raise(self.approval.approval_id)
        self.assertTrue(outcome.delivered)

    def test_unknown_approval_rejected(self) -> None:
        gate = self.make_gate(
            FakeTufSource(ResolvedTarget(self.target_info, self.trust_v1))
        )
        outcome = gate.deploy("apr-missing")
        self.assertFalse(outcome.delivered)
        self.assertEqual(outcome.report.rejection_code, APPROVAL_NOT_FOUND)
        with self.assertRaises(ApprovalRejectedError):
            gate.deploy_or_raise("apr-missing")


class TestGateIdentityAndTrust(ApprovalGateTestBase):
    def test_delegation_role_change_same_content_reuses(self) -> None:
        self.write_pending(self.content)
        trust_v2 = make_trust(("targets", "builder-b"), targets_version=2)
        gate = self.make_gate(
            FakeTufSource(ResolvedTarget(self.target_info, trust_v2))
        )

        outcome = gate.deploy(self.approval.approval_id)

        self.assertTrue(outcome.delivered, outcome.report.reason)
        self.assertTrue(outcome.approval_reused)
        self.assertTrue(outcome.report.delegation_changed)
        self.assertTrue(outcome.report.trust_changed)
        self.assertIn("builder-a", outcome.report.reuse_explanation)
        self.assertIn("builder-b", outcome.report.reuse_explanation)
        assert outcome.delivered_path is not None
        self.assertEqual(
            Path(outcome.delivered_path).read_bytes(), self.content
        )

    def test_same_path_content_changed_rejected(self) -> None:
        new_content = b"completely different release bytes\n" * 4
        new_target = make_targetfile(self.target_path, new_content)
        new_trust = make_trust(("targets", "builder-b"), targets_version=2)
        # Pending file still holds the old approved bytes.
        self.write_pending(self.content)
        gate = self.make_gate(
            FakeTufSource(ResolvedTarget(new_target, new_trust))
        )

        outcome = gate.deploy(self.approval.approval_id)

        self.assertFalse(outcome.delivered)
        self.assertEqual(outcome.report.rejection_code, TARGET_IDENTITY_CHANGED)
        self.assertFalse(outcome.approval_reused)
        self.assertFalse((self.delivery_dir / self.target_path).exists())
        # The report carries both digests for the audit trail.
        self.assertNotEqual(
            outcome.report.approval_digest, outcome.report.current_digest
        )

    def test_path_mismatch_rejected(self) -> None:
        other_target = make_targetfile("app/other.bin", self.content)
        gate = self.make_gate(
            FakeTufSource(ResolvedTarget(other_target, self.trust_v1))
        )
        outcome = gate.deploy(self.approval.approval_id)
        self.assertFalse(outcome.delivered)
        self.assertEqual(outcome.report.rejection_code, "target_path_mismatch")

    def test_revoked_approval_rejected(self) -> None:
        self.registry.revoke(
            self.approval.approval_id, by="admin", reason="key incident"
        )
        self.write_pending(self.content)
        gate = self.make_gate(
            FakeTufSource(ResolvedTarget(self.target_info, self.trust_v1))
        )
        outcome = gate.deploy(self.approval.approval_id)
        self.assertEqual(outcome.report.rejection_code, APPROVAL_REVOKED)
        self.assertFalse(outcome.delivered)

    def test_policy_rule_missing_rejected(self) -> None:
        policy = PublishPolicy(
            rules=[
                PublishRule(
                    id="other",
                    version=1,
                    patterns=("other/*",),
                    requires_approval=True,
                )
            ]
        )
        gate = self.make_gate(
            FakeTufSource(ResolvedTarget(self.target_info, self.trust_v1)),
            policy,
        )
        outcome = gate.deploy(self.approval.approval_id)
        self.assertEqual(outcome.report.rejection_code, POLICY_RULE_MISSING)

    def test_policy_now_direct_only_rejected_for_gate(self) -> None:
        policy = make_policy(gated=False)
        gate = self.make_gate(
            FakeTufSource(ResolvedTarget(self.target_info, self.trust_v1)),
            policy,
        )
        outcome = gate.deploy(self.approval.approval_id)
        self.assertEqual(outcome.report.rejection_code, POLICY_RULE_NOT_GATED)

    def test_policy_rule_id_mismatch_rejected(self) -> None:
        policy = PublishPolicy(
            rules=[
                PublishRule(
                    id="different-rule",
                    version=1,
                    patterns=("app/*.bin",),
                    requires_approval=True,
                )
            ]
        )
        gate = self.make_gate(
            FakeTufSource(ResolvedTarget(self.target_info, self.trust_v1)),
            policy,
        )
        outcome = gate.deploy(self.approval.approval_id)
        self.assertEqual(outcome.report.rejection_code, POLICY_RULE_MISMATCH)

    def test_metadata_refresh_failure_fails_closed(self) -> None:
        source = FakeTufSource(
            tuf_exceptions.RepositoryError("signature verification failed")
        )
        gate = self.make_gate(source)
        outcome = gate.deploy(self.approval.approval_id)
        self.assertEqual(
            outcome.report.rejection_code, "metadata_refresh_failed"
        )
        self.assertFalse(outcome.delivered)

    def test_target_not_found_in_metadata(self) -> None:
        source = FakeTufSource(TufTargetNotFoundError("missing"))
        gate = self.make_gate(source)
        outcome = gate.deploy(self.approval.approval_id)
        self.assertEqual(outcome.report.rejection_code, TARGET_NOT_FOUND)


class TestGateBytesAndRetries(ApprovalGateTestBase):
    def test_tampered_pending_strict_rejected_and_not_delivered(self) -> None:
        tampered = self.write_pending(b"evil replaced cache bytes\n")
        gate = self.make_gate(
            FakeTufSource(ResolvedTarget(self.target_info, self.trust_v1))
        )
        destination = self.root / "deploy-out" / "stable.bin"
        outcome = gate.deploy(
            self.approval.approval_id,
            pending_path=tampered,
            allow_redownload=False,
            destination=destination,
        )
        self.assertFalse(outcome.delivered)
        self.assertEqual(outcome.report.rejection_code, PENDING_BYTES_MISMATCH)
        self.assertTrue(outcome.report.cache_was_tampered)
        self.assertFalse(destination.exists())
        # The tampered file itself is untouched.
        self.assertEqual(tampered.read_bytes(), b"evil replaced cache bytes\n")

    def test_missing_pending_strict_rejected(self) -> None:
        missing = self.pending_dir / "gone.bin"
        gate = self.make_gate(
            FakeTufSource(ResolvedTarget(self.target_info, self.trust_v1))
        )
        outcome = gate.deploy(
            self.approval.approval_id,
            pending_path=missing,
            allow_redownload=False,
        )
        self.assertEqual(outcome.report.rejection_code, PENDING_FILE_MISSING)
        self.assertFalse(outcome.delivered)

    def test_tampered_pending_recovered_by_verified_redownload(self) -> None:
        tampered = self.write_pending(b"evil bytes\n")
        source = FakeTufSource(
            ResolvedTarget(self.target_info, self.trust_v1),
            download_bytes=self.content,
        )
        gate = self.make_gate(source)
        destination = self.root / "recovered" / "stable.bin"
        outcome = gate.deploy(
            self.approval.approval_id,
            pending_path=tampered,
            destination=destination,
        )
        self.assertTrue(outcome.delivered, outcome.report.reason)
        self.assertTrue(outcome.report.cache_was_tampered)
        self.assertTrue(outcome.report.recovered_by_redownload)
        self.assertEqual(destination.read_bytes(), self.content)
        self.assertEqual(source.download_calls, 1)

    def test_download_failures_then_success_records_attempts(self) -> None:
        source = FakeTufSource(
            ResolvedTarget(self.target_info, self.trust_v1),
            download_bytes=self.content,
            download_error=tuf_exceptions.DownloadError("connection reset"),
            fail_downloads=2,
        )
        gate = self.make_gate(source)
        # No pending file: acquisition must go through the retry path.
        outcome = gate.deploy(
            self.approval.approval_id,
            pending_path=self.pending_dir / "absent.bin",
            max_download_attempts=4,
            destination=self.root / "retry-ok.bin",
        )
        self.assertTrue(outcome.delivered, outcome.report.reason)
        self.assertEqual(
            [attempt.ok for attempt in outcome.job.attempts],
            [False, False, True],
        )
        self.assertTrue(outcome.job.succeeded)
        assert outcome.delivered_path is not None
        self.assertEqual(
            Path(outcome.delivered_path).read_bytes(), self.content
        )

    def test_all_downloads_fail_never_succeeds(self) -> None:
        source = FakeTufSource(
            ResolvedTarget(self.target_info, self.trust_v1),
            download_error=tuf_exceptions.DownloadError("network down"),
            fail_downloads=10,
        )
        gate = self.make_gate(source)
        destination = self.root / "never.bin"
        outcome = gate.deploy(
            self.approval.approval_id,
            pending_path=self.pending_dir / "absent.bin",
            max_download_attempts=3,
            destination=destination,
        )
        self.assertFalse(outcome.delivered)
        self.assertEqual(outcome.report.rejection_code, DOWNLOAD_FAILED)
        self.assertFalse(outcome.job.succeeded)
        self.assertFalse(destination.exists())
        self.assertEqual(len(outcome.job.attempts), 3)
        self.assertTrue(all(not attempt.ok for attempt in outcome.job.attempts))

    def test_hash_mismatch_on_retry_is_hard_rejection(self) -> None:
        # Source returns wrong bytes (as a misbehaving/unverified fetch would);
        # the gate's independent hash check must reject without retrying.
        source = FakeTufSource(
            ResolvedTarget(self.target_info, self.trust_v1),
            write_wrong_bytes=True,
        )
        gate = self.make_gate(source)
        destination = self.root / "poison.bin"
        outcome = gate.deploy(
            self.approval.approval_id,
            pending_path=self.pending_dir / "absent.bin",
            max_download_attempts=4,
            destination=destination,
        )
        self.assertFalse(outcome.delivered)
        self.assertEqual(outcome.report.rejection_code, VERIFIED_BYTES_MISMATCH)
        self.assertFalse(destination.exists())
        self.assertEqual(len(outcome.job.attempts), 1)
        self.assertFalse(outcome.job.succeeded)


class TestOnDiskTwoReleaseIntegration(unittest.TestCase):
    """Real Updater + DirectoryFetcher against the two-release helper repo."""

    def setUp(self) -> None:
        self.temp_dir = tempfile.TemporaryDirectory()
        self.root = Path(self.temp_dir.name) / "run"
        self.repo = RELEASE_REPO.LocalReleaseRepo(self.root / "lab")
        self.repo.publish_v1()
        self.fetcher = DirectoryFetcher(
            self.repo.metadata_dir, self.repo.targets_dir
        )
        self.config = UpdaterConfig(prefix_targets_with_hash=False)
        self.policy = RELEASE_REPO.default_policy()
        self.policy_path = self.root / "policy.json"
        self.policy.save(self.policy_path)
        self.registry = JsonApprovalRegistry(self.root / "approvals.json")
        self.pending = self.root / "pending"
        self.pending.mkdir(parents=True)

    def tearDown(self) -> None:
        self.temp_dir.cleanup()

    def _publisher_updater(self, name: str) -> Updater:
        metadata_dir = self.root / name
        metadata_dir.mkdir(parents=True, exist_ok=True)
        return Updater(
            str(metadata_dir),
            self.repo.metadata_base_url,
            None,
            self.repo.target_base_url,
            self.fetcher,
            self.config,
            bootstrap=self.repo.root_bytes,
        )

    def _gate(self, delivery: str = "deploy") -> ApprovalGate:
        source = NgclientTufSource(
            metadata_base_url=self.repo.metadata_base_url,
            target_base_url=self.repo.target_base_url,
            bootstrap_root=self.repo.root_bytes,
            fetcher=self.fetcher,
            config=self.config,
            metadata_cache_root=self.root / "gate-meta",
        )
        return ApprovalGate(
            source,
            self.registry,
            FilePolicyProvider(self.policy_path),
            delivery_dir=self.root / delivery,
            staging_dir=self.root / f"{delivery}-staging",
            pending_dir=self.pending,
        )

    def test_role_change_same_content_reuses_approval(self) -> None:
        updater = self._publisher_updater("publisher-v1")
        info = updater.get_targetinfo(RELEASE_REPO.STABLE_PATH)
        assert info is not None
        updater.download_target(
            info, filepath=str(self.pending / RELEASE_REPO.STABLE_PATH)
        )
        trust_v1 = build_trust_evidence(updater, RELEASE_REPO.STABLE_PATH, info)
        rule = self.policy.matching_rule(RELEASE_REPO.STABLE_PATH)
        assert rule is not None
        approval = self.registry.issue(
            approver="integration-tester",
            target_path=RELEASE_REPO.STABLE_PATH,
            fingerprint=TargetFingerprint.from_targetfile(info),
            rule=rule,
            trust=trust_v1,
        )

        self.repo.publish_v2()
        outcome = self._gate().deploy(approval.approval_id)

        self.assertTrue(outcome.delivered, outcome.report.reason)
        self.assertTrue(outcome.approval_reused)
        self.assertTrue(outcome.report.delegation_changed)
        assert outcome.delivered_path is not None
        self.assertEqual(
            Path(outcome.delivered_path).read_bytes(), RELEASE_REPO.STABLE_BYTES
        )

    def test_same_name_content_change_and_cache_tamper(self) -> None:
        updater = self._publisher_updater("publisher-v1-b")
        info_v1 = updater.get_targetinfo(RELEASE_REPO.VERSIONED_PATH)
        assert info_v1 is not None
        updater.download_target(
            info_v1, filepath=str(self.pending / RELEASE_REPO.VERSIONED_PATH)
        )
        trust_v1 = build_trust_evidence(
            updater, RELEASE_REPO.VERSIONED_PATH, info_v1
        )
        rule = self.policy.matching_rule(RELEASE_REPO.VERSIONED_PATH)
        assert rule is not None
        old_approval = self.registry.issue(
            approver="integration-tester",
            target_path=RELEASE_REPO.VERSIONED_PATH,
            fingerprint=TargetFingerprint.from_targetfile(info_v1),
            rule=rule,
            trust=trust_v1,
        )

        self.repo.publish_v2()
        gate = self._gate()

        # Same name, changed bytes: old approval rejected.
        rejected = gate.deploy(old_approval.approval_id)
        self.assertEqual(
            rejected.report.rejection_code, TARGET_IDENTITY_CHANGED
        )
        self.assertFalse(
            (self.root / "deploy" / RELEASE_REPO.VERSIONED_PATH).exists()
        )

        # Tampered cache for the stable target is detected and not delivered
        # in strict mode; recovery mode delivers authentic bytes.
        tampered = self.root / "tamper" / RELEASE_REPO.STABLE_PATH
        tampered.parent.mkdir(parents=True)
        tampered.write_bytes(RELEASE_REPO.TAMPERED_BYTES)
        stable_resolved = gate._source.resolve(RELEASE_REPO.STABLE_PATH)
        stable_approval = self.registry.issue(
            approver="integration-tester",
            target_path=RELEASE_REPO.STABLE_PATH,
            fingerprint=TargetFingerprint.from_targetfile(
                stable_resolved.targetinfo
            ),
            rule=rule,
            trust=stable_resolved.trust,
        )
        strict_gate = self._gate("deploy-strict")
        strict_outcome = strict_gate.deploy(
            stable_approval.approval_id,
            pending_path=tampered,
            allow_redownload=False,
            destination=self.root / "strict-out" / "stable.bin",
        )
        self.assertEqual(
            strict_outcome.report.rejection_code, PENDING_BYTES_MISMATCH
        )
        self.assertFalse((self.root / "strict-out" / "stable.bin").exists())

        recovered = gate.deploy(
            stable_approval.approval_id,
            pending_path=tampered,
            destination=self.root / "recovered" / "stable.bin",
        )
        self.assertTrue(recovered.delivered, recovered.report.reason)
        assert recovered.delivered_path is not None
        self.assertEqual(
            Path(recovered.delivered_path).read_bytes(),
            RELEASE_REPO.STABLE_BYTES,
        )


if __name__ == "__main__":
    unittest.main()
