#!/usr/bin/env python3
# Copyright 2026, TUF contributors
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Local end-to-end demonstration of the pre-deployment approval gate.

This script builds **two trusted TUF release versions** on disk (same trusted
root key) and exercises the exact acceptance scenarios from the task:

1. Delegated role changed (``builder-a`` -> ``builder-b``) while the target
   bytes at ``app/stable.bin`` are unchanged -> the approval is reused after
   this-run re-verification, and the report explains the trust-chain change.
2. Same target path ``app/versioned.bin`` carries changed bytes in release v2
   -> the v1 approval is rejected (``target_identity_changed``); a new
   approval bound to the new digest is required and then succeeds.
3. The approved pending cache file is replaced (and separately cleaned up)
   after approval -> the tampered/missing file is never delivered; the gate
   detects it by re-hashing and, when allowed, recovers through a fresh
   python-tuf verified download.
4. Download failures followed by retries never promote an unverified file to
   success: failed attempts are recorded in the job state machine; a hash
   mismatch on a retry is a hard rejection.
5. Ordinary no-approval updates (``app/auto/agent.conf``) keep using the
   existing ``Updater`` interface directly.

Transport is a local filesystem fetcher (no network ports); the same
``ApprovalGate``/``NgclientTufSource`` works unchanged with HTTP fetchers.

Usage:
    .venv/bin/python examples/approval_workflow/demo.py [--workdir DIR]

The script exits non-zero if any assertion fails and writes
``demo-report.json`` into the run directory.
"""

from __future__ import annotations

import argparse
import contextlib
import json
import shutil
import sys
import tempfile
from pathlib import Path
from typing import TYPE_CHECKING, Any

REPO_ROOT = Path(__file__).resolve().parents[2]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))
SCRIPT_DIR = Path(__file__).resolve().parent
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))

from release_repo import (  # noqa: E402
    AUTO_BYTES,
    AUTO_PATH,
    STABLE_BYTES,
    STABLE_PATH,
    TAMPERED_BYTES,
    VERSIONED_PATH,
    VERSIONED_V1_BYTES,
    VERSIONED_V2_BYTES,
    LocalReleaseRepo,
    default_policy,
)

from tuf.api import exceptions as tuf_exceptions  # noqa: E402
from tuf.approval import (  # noqa: E402
    APPROVAL_NOT_FOUND,
    DOWNLOAD_FAILED,
    PENDING_BYTES_MISMATCH,
    PENDING_FILE_MISSING,
    TARGET_IDENTITY_CHANGED,
    VERIFIED_BYTES_MISMATCH,
    ApprovalGate,
    FilePolicyProvider,
    JsonApprovalRegistry,
    NgclientTufSource,
    TargetFingerprint,
    build_trust_evidence,
    classify_target,
)
from tuf.ngclient import DirectoryFetcher, Updater, UpdaterConfig  # noqa: E402

if TYPE_CHECKING:
    from collections.abc import Iterator

    from tuf.ngclient.fetcher import FetcherInterface

_reconfigure_stdout = getattr(sys.stdout, "reconfigure", None)
if callable(_reconfigure_stdout):
    with contextlib.suppress(AttributeError, OSError):
        _reconfigure_stdout(encoding="utf-8")


class CheckRecorder:
    """Collects demo assertions and prints a readable transcript."""

    def __init__(self) -> None:
        self.passed = 0
        self.failed = 0
        self.scenarios: list[dict[str, Any]] = []
        self._current: dict[str, Any] | None = None

    def banner(self, title: str) -> None:
        print()
        print("=" * 78)
        print(title)
        print("=" * 78)

    def scenario(self, name: str) -> None:
        self._current = {"name": name, "checks": [], "passed": 0, "failed": 0}
        self.scenarios.append(self._current)
        print(f"\n--- 场景: {name} ---")

    def check(self, condition: bool, label: str, detail: str = "") -> bool:
        marker = "[PASS]" if condition else "[FAIL]"
        print(f"  {marker} {label}")
        if detail:
            for line in detail.splitlines():
                print(f"         {line}")
        if condition:
            self.passed += 1
            if self._current is not None:
                self._current["passed"] += 1
        else:
            self.failed += 1
            if self._current is not None:
                self._current["failed"] += 1
        if self._current is not None:
            self._current["checks"].append(
                {"label": label, "passed": condition, "detail": detail}
            )
        return condition

    def info(self, message: str) -> None:
        print(f"  [i] {message}")


class FlakyTargetFetcher(DirectoryFetcher):
    """Fail the first ``fail_times`` fetches of a target URL with transport errors."""

    def __init__(
        self,
        metadata_dir: Path,
        targets_dir: Path,
        *,
        match_suffix: str,
        fail_times: int,
        error: Exception | None = None,
    ) -> None:
        super().__init__(metadata_dir, targets_dir)
        self.match_suffix = match_suffix
        self.fail_times = fail_times
        self.calls = 0
        self.error = error or tuf_exceptions.DownloadError(
            "simulated connection reset while downloading target"
        )

    def _fetch(self, url: str) -> Iterator[bytes]:
        if url.endswith(self.match_suffix) or self.match_suffix in url:
            self.calls += 1
            if self.calls <= self.fail_times:
                raise self.error
        yield from super()._fetch(url)


class PoisonTargetFetcher(DirectoryFetcher):
    """Fail once, then serve attacker bytes for the matched target."""

    def __init__(
        self,
        metadata_dir: Path,
        targets_dir: Path,
        *,
        match_suffix: str,
        poison_bytes: bytes,
    ) -> None:
        super().__init__(metadata_dir, targets_dir)
        self.match_suffix = match_suffix
        self.poison_bytes = poison_bytes
        self.calls = 0

    def _fetch(self, url: str) -> Iterator[bytes]:
        if self.match_suffix in url:
            self.calls += 1
            if self.calls == 1:
                raise tuf_exceptions.DownloadError(
                    "simulated transient download failure"
                )
            if self.calls >= 2:
                yield self.poison_bytes
                return
        yield from super()._fetch(url)


def make_gate(
    run_dir: Path,
    repo: LocalReleaseRepo,
    registry: JsonApprovalRegistry,
    policy_provider: FilePolicyProvider,
    *,
    fetcher: FetcherInterface | None = None,
    delivery_name: str = "deploy",
    pending_name: str = "pending",
    meta_cache_name: str = "gate-meta",
) -> ApprovalGate:
    """Construct the delivery-side gate wired to the local repository."""
    active_fetcher = fetcher or DirectoryFetcher(
        repo.metadata_dir, repo.targets_dir
    )
    source = NgclientTufSource(
        metadata_base_url=repo.metadata_base_url,
        target_base_url=repo.target_base_url,
        bootstrap_root=repo.root_bytes,
        fetcher=active_fetcher,
        config=UpdaterConfig(prefix_targets_with_hash=False),
        metadata_cache_root=run_dir / meta_cache_name,
    )
    return ApprovalGate(
        source,
        registry,
        policy_provider,
        delivery_dir=run_dir / delivery_name,
        staging_dir=run_dir / f"{delivery_name}-staging",
        pending_dir=run_dir / pending_name,
    )


def publisher_download_v1(
    run_dir: Path, repo: LocalReleaseRepo
) -> tuple[Updater, DirectoryFetcher, Path]:
    """Run the publishing/download service on release v1 via the stock API."""
    fetcher = DirectoryFetcher(repo.metadata_dir, repo.targets_dir)
    metadata_dir = run_dir / "publisher-metadata-v1"
    metadata_dir.mkdir(parents=True, exist_ok=True)
    pending = run_dir / "pending"
    pending.mkdir(parents=True, exist_ok=True)
    updater = Updater(
        str(metadata_dir),
        repo.metadata_base_url,
        None,
        repo.target_base_url,
        fetcher,
        UpdaterConfig(prefix_targets_with_hash=False),
        bootstrap=repo.root_bytes,
    )
    for target_path in (STABLE_PATH, VERSIONED_PATH, AUTO_PATH):
        target_info = updater.get_targetinfo(target_path)
        assert target_info is not None, f"v1 target missing: {target_path}"
        destination = pending / target_path
        destination.parent.mkdir(parents=True, exist_ok=True)
        updater.download_target(target_info, filepath=str(destination))
    return updater, fetcher, pending


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--workdir",
        type=Path,
        default=None,
        help="Parent directory for the demo run (a unique run subdir is created). "
        "Defaults to a fresh temporary directory.",
    )
    args = parser.parse_args(argv)

    if args.workdir is not None:
        args.workdir.mkdir(parents=True, exist_ok=True)
        run_dir = args.workdir / "approval-demo-run"
        shutil.rmtree(run_dir, ignore_errors=True)
        run_dir.mkdir(parents=True)
    else:
        run_dir = Path(tempfile.mkdtemp(prefix="tuf-approval-demo-"))

    recorder = CheckRecorder()
    print("TUF 目标批准校验接口 — 本地端到端演示")
    print(f"运行目录(run directory): {run_dir}")

    # ------------------------------------------------------------------ #
    # Setup: two trusted releases, policy and approval store
    # ------------------------------------------------------------------ #
    recorder.banner("0. 环境：两个受信任的发布版本 + 两个服务边界")
    repo = LocalReleaseRepo(run_dir / "lab")
    repo.publish_v1()
    recorder.check(
        (repo.metadata_dir / "1.root.json").is_file(),
        "发布仓库 v1 已签名（root 信任锚 + targets/snapshot/timestamp + 委托 builder-a）",
        f"metadata: {repo.metadata_dir}",
    )

    policy = default_policy()
    policy_path = run_dir / "policy.json"
    policy.save(policy_path)
    registry = JsonApprovalRegistry(run_dir / "approvals.json")
    policy_provider = FilePolicyProvider(policy_path)
    recorder.info(
        "批准服务: JsonApprovalRegistry(approvals.json)；交付端只依赖 ApprovalStore.get() 接口"
    )
    recorder.info(
        "发布规则: release-bin-approval 覆盖 app/*.bin（需审批）；auto-config-direct 覆盖 app/auto/*（免审批）"
    )

    # ------------------------------------------------------------------ #
    # Publishing service downloads at v1 using the EXISTING python-tuf API
    # ------------------------------------------------------------------ #
    recorder.banner(
        "1. 发布端下载服务：python-tuf Updater 在发布 v1 解析并下载"
    )
    updater_v1, _fetcher_v1, pending = publisher_download_v1(run_dir, repo)

    stable_info_v1 = updater_v1.get_targetinfo(STABLE_PATH)
    versioned_info_v1 = updater_v1.get_targetinfo(VERSIONED_PATH)
    assert stable_info_v1 is not None and versioned_info_v1 is not None
    stable_trust_v1 = build_trust_evidence(
        updater_v1, STABLE_PATH, stable_info_v1
    )
    versioned_trust_v1 = build_trust_evidence(
        updater_v1, VERSIONED_PATH, versioned_info_v1
    )
    stable_fp_v1 = TargetFingerprint.from_targetfile(stable_info_v1)
    versioned_fp_v1 = TargetFingerprint.from_targetfile(versioned_info_v1)

    recorder.check(
        (pending / STABLE_PATH).read_bytes() == STABLE_BYTES,
        "v1 下载并经 TUF 哈希校验: app/stable.bin",
        f"digest={stable_fp_v1.digest} chain={'/'.join(stable_trust_v1.delegation_chain)}",
    )
    recorder.check(
        (pending / VERSIONED_PATH).read_bytes() == VERSIONED_V1_BYTES,
        "v1 下载并经 TUF 哈希校验: app/versioned.bin",
        f"digest={versioned_fp_v1.digest} chain={'/'.join(versioned_trust_v1.delegation_chain)}",
    )
    recorder.check(
        (pending / AUTO_PATH).read_bytes() == AUTO_BYTES,
        "v1 下载并经 TUF 哈希校验: app/auto/agent.conf（免审批目标）",
    )

    rule_bin = policy.matching_rule(STABLE_PATH)
    assert rule_bin is not None
    approval_stable_v1 = registry.issue(
        approval_id="apr-stable-v1",
        approver="approver:alice@release-team",
        target_path=STABLE_PATH,
        fingerprint=stable_fp_v1,
        rule=rule_bin,
        trust=stable_trust_v1,
        note="Release v1 approval for stable.bin (delegated role builder-a)",
    )
    approval_versioned_v1 = registry.issue(
        approval_id="apr-versioned-v1",
        approver="approver:bob@release-team",
        target_path=VERSIONED_PATH,
        fingerprint=versioned_fp_v1,
        rule=rule_bin,
        trust=versioned_trust_v1,
        note="Release v1 approval for versioned.bin content v1",
    )
    recorder.check(
        len(registry.list()) == 2,
        "批准服务签发两条批准，绑定审批身份、目标路径、字节摘要与 v1 信任视图",
        f"approvers: {approval_stable_v1.approver}, {approval_versioned_v1.approver}",
    )

    gate = make_gate(run_dir, repo, registry, policy_provider)

    # ------------------------------------------------------------------ #
    # Approval window: metadata refreshes online to trusted release v2
    # ------------------------------------------------------------------ #
    recorder.banner("2. 审批期间元数据在线刷新：发布受信任版本 v2")
    repo.publish_v2()
    recorder.info(
        "v2 变更: 委托角色 builder-a -> builder-b（新密钥/新角色元数据）；"
        "app/stable.bin 字节不变；app/versioned.bin 同路径内容改为 v2"
    )
    v2_source = NgclientTufSource(
        metadata_base_url=repo.metadata_base_url,
        target_base_url=repo.target_base_url,
        bootstrap_root=repo.root_bytes,
        fetcher=DirectoryFetcher(repo.metadata_dir, repo.targets_dir),
        config=UpdaterConfig(prefix_targets_with_hash=False),
        metadata_cache_root=run_dir / "probe-meta",
    )
    stable_v2 = v2_source.resolve(STABLE_PATH)
    versioned_v2 = v2_source.resolve(VERSIONED_PATH)
    recorder.check(
        stable_v2.trust.delegation_chain == ("targets", "builder-b")
        and stable_v2.trust.targets_version == 2,
        "本次重新解析得到 v2 信任视图: chain=targets/builder-b, targets v2",
        f"stable digest={TargetFingerprint.from_targetfile(stable_v2.targetinfo).digest}",
    )
    recorder.check(
        TargetFingerprint.from_targetfile(stable_v2.targetinfo) == stable_fp_v1,
        "app/stable.bin 在 v1/v2 的长度与哈希完全相同（内容没变）",
    )
    recorder.check(
        TargetFingerprint.from_targetfile(versioned_v2.targetinfo)
        != versioned_fp_v1,
        "app/versioned.bin 同一路径在 v2 的哈希与 v1 不同（内容改变）",
        f"v1={versioned_fp_v1.digest}\n         v2={TargetFingerprint.from_targetfile(versioned_v2.targetinfo).digest}",
    )

    # ------------------------------------------------------------------ #
    # Scenario 1: delegated role changed, content unchanged -> reuse
    # ------------------------------------------------------------------ #
    recorder.scenario("1. 委托角色变了、目标内容没变 -> 批准可复用")
    out1 = gate.deploy(approval_stable_v1.approval_id)
    recorder.check(
        out1.delivered,
        "Gate.deploy 返回 delivered（本次验证通过并交付）",
        out1.report.reason,
    )
    recorder.check(
        out1.approval_reused and out1.report.approval_reusable,
        "结论: 批准可以复用 (approval_reused=True)",
    )
    recorder.check(
        out1.report.delegation_changed is True
        and "builder-a" in out1.report.reuse_explanation
        and "builder-b" in out1.report.reuse_explanation,
        "报告明确记录委托链变化 builder-a -> builder-b，并说明为何仍可复用",
    )
    delivered_stable = (
        Path(out1.delivered_path) if out1.delivered_path else None
    )
    recorder.check(
        delivered_stable is not None
        and delivered_stable.read_bytes() == STABLE_BYTES,
        "实际部署入口交付的文件就是本次验证的字节（== STABLE_BYTES）",
        f"delivered_path={delivered_stable}",
    )
    recorder.check(
        out1.job.succeeded and out1.job.state.value == "delivered",
        "作业状态机到达 DELIVERED（唯一成功终态）",
    )
    recorder.info("批准复用说明: " + out1.report.reuse_explanation)

    # ------------------------------------------------------------------ #
    # Scenario 2: same name target content changed -> old approval rejected
    # ------------------------------------------------------------------ #
    recorder.scenario("2. 同名目标内容改变 -> 历史批准不可复用")
    out2 = gate.deploy(approval_versioned_v1.approval_id)
    recorder.check(not out2.delivered, "旧批准的部署被拒绝（无交付文件）")
    recorder.check(
        out2.report.rejection_code == TARGET_IDENTITY_CHANGED,
        f"拒绝码正确: {out2.report.rejection_code}（期望 {TARGET_IDENTITY_CHANGED}）",
        out2.report.reason,
    )
    recorder.check(
        not (run_dir / "deploy" / VERSIONED_PATH).exists(),
        "部署目录中没有交付 app/versioned.bin（旧摘要不得放行新内容）",
    )
    recorder.check(
        out2.report.approval_reusable is False,
        "报告明确: 该批准不能复用 (approval_reusable=False)",
    )

    # Correct closure: publisher rediscovers v2 content, re-downloads,
    # approver issues a NEW approval bound to the new digest.
    recorder.info(
        "补救流程: 发布端按 v2 元数据重新下载 versioned.bin 并由批准服务签发新批准"
    )
    publisher_v2_meta = run_dir / "publisher-metadata-v2"
    publisher_v2_meta.mkdir(parents=True, exist_ok=True)
    updater_v2 = Updater(
        str(publisher_v2_meta),
        repo.metadata_base_url,
        None,
        repo.target_base_url,
        DirectoryFetcher(repo.metadata_dir, repo.targets_dir),
        UpdaterConfig(prefix_targets_with_hash=False),
        bootstrap=repo.root_bytes,
    )
    versioned_info_v2 = updater_v2.get_targetinfo(VERSIONED_PATH)
    assert versioned_info_v2 is not None
    updater_v2.download_target(
        versioned_info_v2, filepath=str(pending / VERSIONED_PATH)
    )
    versioned_trust_v2 = build_trust_evidence(
        updater_v2, VERSIONED_PATH, versioned_info_v2
    )
    approval_versioned_v2 = registry.issue(
        approval_id="apr-versioned-v2",
        approver="approver:bob@release-team",
        target_path=VERSIONED_PATH,
        fingerprint=TargetFingerprint.from_targetfile(versioned_info_v2),
        rule=rule_bin,
        trust=versioned_trust_v2,
        note="New approval for release v2 content digest",
    )
    out2b = gate.deploy(approval_versioned_v2.approval_id)
    recorder.check(
        out2b.delivered, "新批准（绑定 v2 新摘要）部署成功", out2b.report.reason
    )
    recorder.check(
        Path(out2b.delivered_path).read_bytes() == VERSIONED_V2_BYTES
        if out2b.delivered_path
        else False,
        "交付的是 v2 新字节 VERSIONED_V2_BYTES",
    )
    recorder.check(
        out2b.approval_reused is True
        and approval_versioned_v2.approval_id
        != approval_versioned_v1.approval_id,
        "新批准独立生效；旧批准 apr-versioned-v1 始终未被复用",
    )

    # ------------------------------------------------------------------ #
    # Scenario 3: cache file replaced / cleaned after approval
    # ------------------------------------------------------------------ #
    recorder.scenario("3. 批准后缓存文件被替换或清理 -> 本次重新哈希拦截")
    cache_res = v2_source.resolve(STABLE_PATH)
    approval_cache = registry.issue(
        approval_id="apr-cache-tamper",
        approver="approver:carol@release-team",
        target_path=STABLE_PATH,
        fingerprint=TargetFingerprint.from_targetfile(cache_res.targetinfo),
        rule=rule_bin,
        trust=cache_res.trust,
        note="Approval used for cache-tamper demonstration",
    )

    tamper_pending = run_dir / "pending-tamper" / STABLE_PATH
    tamper_pending.parent.mkdir(parents=True, exist_ok=True)
    tamper_pending.write_bytes(STABLE_BYTES)  # authentic file first...
    tamper_pending.write_bytes(
        TAMPERED_BYTES
    )  # ...then replaced after approval

    # Vulnerable contrast: name-only / disk-only delivery would ship evil bytes.
    naive_dest = run_dir / "naive-deploy" / STABLE_PATH
    naive_dest.parent.mkdir(parents=True, exist_ok=True)
    shutil.copyfile(tamper_pending, naive_dest)
    recorder.check(
        naive_dest.read_bytes() == TAMPERED_BYTES,
        "对照(危险模式): 仅按目标名复制磁盘文件会把被替换的恶意字节交付出去",
        "这正是“单独比对目标名/磁盘文件”不足的原因；真实入口不采用此路径",
    )

    gate_strict = make_gate(
        run_dir, repo, registry, policy_provider, delivery_name="deploy-strict"
    )
    out3a = gate_strict.deploy(
        approval_cache.approval_id,
        pending_path=tamper_pending,
        allow_redownload=False,
        destination=run_dir / "deploy-tamper-reject" / "stable.bin",
    )
    recorder.check(not out3a.delivered, "严格模式下被替换的缓存被拒绝交付")
    recorder.check(
        out3a.report.rejection_code == PENDING_BYTES_MISMATCH,
        f"拒绝码正确: {out3a.report.rejection_code}（期望 {PENDING_BYTES_MISMATCH}）",
        out3a.report.reason,
    )
    recorder.check(
        not (run_dir / "deploy-tamper-reject" / "stable.bin").exists(),
        "拒绝时目标部署路径上没有任何文件（恶意字节未落盘到交付目录）",
    )

    cleaned_pending = run_dir / "pending-clean" / STABLE_PATH
    cleaned_pending.parent.mkdir(parents=True, exist_ok=True)
    cleaned_pending.write_bytes(STABLE_BYTES)
    cleaned_pending.unlink()  # cleaned up after approval
    out3b = gate_strict.deploy(
        approval_cache.approval_id,
        pending_path=cleaned_pending,
        allow_redownload=False,
        destination=run_dir / "deploy-clean-reject" / "stable.bin",
    )
    recorder.check(
        not out3b.delivered
        and out3b.report.rejection_code == PENDING_FILE_MISSING,
        f"缓存被清理时拒绝并报告 {PENDING_FILE_MISSING}",
    )

    # Safe recovery: default gate re-fetches through verified TUF channel.
    out3c = gate.deploy(
        approval_cache.approval_id,
        pending_path=tamper_pending,
        allow_redownload=True,
        destination=run_dir / "deploy-recovered" / "stable.bin",
    )
    recorder.check(
        out3c.delivered,
        "允许重新下载时，Gate 绕过被替换缓存并恢复交付",
        out3c.report.reason,
    )
    recorder.check(
        out3c.report.cache_was_tampered
        and out3c.report.recovered_by_redownload,
        "报告标记 cache_was_tampered=True 且 recovered_by_redownload=True",
    )
    recorder.check(
        Path(out3c.delivered_path).read_bytes() == STABLE_BYTES
        if out3c.delivered_path
        else False,
        "恢复交付的字节是经本次 TUF 验证的原始 STABLE_BYTES（不是被替换内容）",
    )
    recorder.check(
        out3c.approval_reused,
        "同一批准在重新验证仍证明同字节/同路径/规则有效后可复用",
    )

    # ------------------------------------------------------------------ #
    # Scenario 4: retry semantics
    # ------------------------------------------------------------------ #
    recorder.scenario("4. 下载失败后的重试不得把未验证文件变成成功状态")
    retry_fetcher = FlakyTargetFetcher(
        repo.metadata_dir,
        repo.targets_dir,
        match_suffix=f"/{STABLE_PATH}",
        fail_times=2,
    )
    gate_retry = make_gate(
        run_dir,
        repo,
        registry,
        policy_provider,
        fetcher=retry_fetcher,
        delivery_name="deploy-retry",
        pending_name="pending-retry",
    )
    approval_retry = registry.issue(
        approval_id="apr-retry-stable",
        approver="approver:alice@release-team",
        target_path=STABLE_PATH,
        fingerprint=TargetFingerprint.from_targetfile(cache_res.targetinfo),
        rule=rule_bin,
        trust=cache_res.trust,
        note="Retry semantics demonstration",
    )
    out4 = gate_retry.deploy(
        approval_retry.approval_id,
        pending_path=run_dir / "pending-retry" / STABLE_PATH,
        max_download_attempts=4,
        destination=run_dir / "deploy-retry" / "stable.bin",
    )
    recorder.check(
        out4.delivered,
        "前两次传输失败、第三次成功后，作业最终交付",
        out4.report.reason,
    )
    recorder.check(
        [a.ok for a in out4.job.attempts] == [False, False, True],
        f"重试记录为 失败/失败/成功（实际: {[(a.ok, a.error_code) for a in out4.job.attempts]}）",
    )
    recorder.check(
        out4.job.succeeded and out4.job.state.value == "delivered",
        "只有全部校验通过后状态才是 DELIVERED；失败尝试期间从未进入成功态",
    )
    recorder.check(
        Path(out4.delivered_path).read_bytes() == STABLE_BYTES
        if out4.delivered_path
        else False,
        "重试成功后交付的仍是哈希校验通过的 STABLE_BYTES",
    )

    # All-failing download must never succeed.
    always_fail = FlakyTargetFetcher(
        repo.metadata_dir,
        repo.targets_dir,
        match_suffix=f"/{STABLE_PATH}",
        fail_times=10_000,
    )
    gate_fail = make_gate(
        run_dir,
        repo,
        registry,
        policy_provider,
        fetcher=always_fail,
        delivery_name="deploy-always-fail",
        pending_name="pending-always",
    )
    out4b = gate_fail.deploy(
        approval_retry.approval_id,
        pending_path=run_dir / "pending-always" / STABLE_PATH,
        max_download_attempts=3,
        destination=run_dir / "deploy-always-fail" / "stable.bin",
    )
    recorder.check(
        not out4b.delivered and out4b.report.rejection_code == DOWNLOAD_FAILED,
        f"持续下载失败时终态为拒绝/失败 ({out4b.report.rejection_code})",
    )
    recorder.check(
        not out4b.job.succeeded
        and not (run_dir / "deploy-always-fail" / "stable.bin").exists(),
        "重试耗尽后作业不是成功状态，且没有交付文件",
    )

    # Poisoned retry: a retry that returns wrong bytes fails hash verification.
    poison = PoisonTargetFetcher(
        repo.metadata_dir,
        repo.targets_dir,
        match_suffix=f"/{STABLE_PATH}",
        poison_bytes=TAMPERED_BYTES,
    )
    gate_poison = make_gate(
        run_dir,
        repo,
        registry,
        policy_provider,
        fetcher=poison,
        delivery_name="deploy-poison",
        pending_name="pending-poison",
    )
    out4c = gate_poison.deploy(
        approval_retry.approval_id,
        pending_path=run_dir / "pending-poison" / STABLE_PATH,
        max_download_attempts=4,
        destination=run_dir / "deploy-poison" / "stable.bin",
    )
    recorder.check(
        not out4c.delivered
        and out4c.report.rejection_code == VERIFIED_BYTES_MISMATCH,
        f"重试返回被污染字节时哈希校验硬拒绝 ({out4c.report.rejection_code})",
    )
    recorder.check(
        not (run_dir / "deploy-poison" / "stable.bin").exists(),
        "未经验证/验证失败的重试文件没有被标记成功或交付",
    )

    # Unknown approval id is a clean rejection at the interface boundary.
    out_unknown = gate.verify("apr-does-not-exist")
    recorder.check(
        not out_unknown.ok and out_unknown.rejection_code == APPROVAL_NOT_FOUND,
        "交付端校验接口对未知批准返回 approval_not_found（fail-closed）",
    )

    # ------------------------------------------------------------------ #
    # Scenario 5: ordinary no-approval update keeps the existing interface
    # ------------------------------------------------------------------ #
    recorder.scenario("5. 普通无需审批更新仍走现有接口（Updater 直连）")
    route = classify_target(policy, AUTO_PATH)
    recorder.check(
        route.channel == "existing_updater" and not route.requires_approval,
        "策略路由将 app/auto/agent.conf 判为免审批 -> existing_updater",
    )
    direct_dest = run_dir / "deploy-direct" / AUTO_PATH
    direct_dest.parent.mkdir(parents=True, exist_ok=True)
    # Stock Updater API used directly, exactly as before this feature.
    direct_updater = Updater(
        str(run_dir / "publisher-metadata-auto"),
        repo.metadata_base_url,
        None,
        repo.target_base_url,
        DirectoryFetcher(repo.metadata_dir, repo.targets_dir),
        UpdaterConfig(prefix_targets_with_hash=False),
        bootstrap=repo.root_bytes,
    )
    auto_info = direct_updater.get_targetinfo(AUTO_PATH)
    assert auto_info is not None
    direct_updater.download_target(auto_info, filepath=str(direct_dest))
    recorder.check(
        direct_dest.read_bytes() == AUTO_BYTES,
        "现有 Updater.get_targetinfo + download_target 直接交付免审批更新成功",
        f"delivered={direct_dest}",
    )

    # ------------------------------------------------------------------ #
    # Report artifact + summary
    # ------------------------------------------------------------------ #
    report_path = run_dir / "demo-report.json"
    report_path.write_text(
        json.dumps(
            {
                "run_dir": str(run_dir),
                "passed": recorder.passed,
                "failed": recorder.failed,
                "scenarios": recorder.scenarios,
            },
            indent=2,
            ensure_ascii=False,
        ),
        encoding="utf-8",
    )

    recorder.banner("演示总结")
    print(f"检查项通过: {recorder.passed}；失败: {recorder.failed}")
    print(f"结构化报告: {report_path}")
    print(f"运行目录(含仓库/缓存/交付物/批准记录): {run_dir}")
    if recorder.failed == 0:
        print("\nDEMO PASSED: 三类元数据/磁盘变更与重试语义均符合预期。")
        return 0
    print("\nDEMO FAILED: 存在未通过的检查项。")
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
