"""Plan-vs-registry reconciliation and gated enablement.

``review_receipt`` is the single decision point used by both the demo worker
and the tests. For every signed plan line it:

1. verifies the receipt signature (fail closed);
2. rediscovers the live registration (crossing discovery caches);
3. matches the stable display coordinates (distribution + group + name);
4. compares the signed per-entry fingerprint with the freshly computed one;
5. only for exact matches performs the real ``EntryPoint.load()`` and records
   the module file and local marker.

A drifted entry is never enabled under the old receipt. When requested, the
live new target may additionally be probe-loaded as explicit, unauthorized
re-review evidence.
"""

from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Mapping, Sequence

from . import registry
from .audit import AuditLog, utc_now_iso
from .model import (
    DEFAULT_GROUP,
    EntryReview,
    ReviewReport,
    VERDICT_DRIFT,
    VERDICT_MISSING,
    VERDICT_RECEIPT_INVALID,
    VERDICT_MATCH,
    VERDICT_UNREGISTERED,
    short_fp,
)
from .signing import verify_receipt


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")


def review_receipt(
    receipt: Mapping[str, Any],
    admin_key: bytes,
    *,
    group: str = DEFAULT_GROUP,
    paths: Sequence[str | Path] = (),
    audit: AuditLog | None = None,
    label: str = "review",
    enable_matches: bool = True,
    probe_drift: bool = False,
) -> ReviewReport:
    """Re-verify a signed plan against the live registry and enable matches."""

    paths = [str(Path(path)) for path in paths]
    registry.ensure_import_path(paths)

    receipt_valid = verify_receipt(receipt, admin_key)
    plan_id = receipt.get("plan_id")
    manifest_id = receipt.get("manifest_id")
    approver = receipt.get("approver")
    receipt_group = str(receipt.get("group", group))
    effective_group = group or receipt_group

    if audit is not None:
        audit.event(
            "review_started",
            label=label,
            plan_id=plan_id,
            manifest_id=manifest_id,
            group=effective_group,
            paths=paths,
            backend=registry.active_backend(),
        )
        audit.event(
            "receipt_verified",
            plan_id=plan_id,
            valid=receipt_valid,
            key_id=receipt.get("key_id"),
        )

    discovered = registry.discover_registered(effective_group, paths)
    live_by_identity: dict[tuple[str, str, str], registry.DiscoveredEntry] = {
        item.record.identity_key(): item for item in discovered
    }

    if audit is not None:
        audit.event(
            "discovery_performed",
            label=label,
            plan_id=plan_id,
            entries=[
                {
                    "distribution": item.record.distribution,
                    "version": item.record.distribution_version,
                    "group": item.record.group,
                    "name": item.record.name,
                    "value": item.record.value,
                    "fingerprint": item.record.fingerprint(),
                    "metadata_path": item.record.metadata_path,
                    "module": item.record.module,
                }
                for item in discovered
            ],
        )

    reviews: list[EntryReview] = []
    covered_identities: set[tuple[str, str, str]] = set()

    for line in receipt.get("entries", []):
        name = str(line["name"])
        distribution = str(line["distribution"])
        line_group = str(line.get("group", effective_group))
        identity = (distribution, line_group, name)
        covered_identities.add(identity)
        key = f"{line_group}:{distribution}:{name}"
        plan_fingerprint = str(line.get("fingerprint", ""))
        plan_target = str(line.get("target", ""))

        live = live_by_identity.get(identity)
        if not receipt_valid:
            review = EntryReview(
                key=key,
                name=name,
                distribution=distribution,
                group=line_group,
                verdict=VERDICT_RECEIPT_INVALID,
                reason="签收回执 HMAC 校验失败，计划不可信，拒绝一切启用。",
                plan_target=plan_target,
                plan_fingerprint=plan_fingerprint or None,
                receipt_signature_valid=False,
            )
            reviews.append(review)
            if audit is not None:
                audit.event("entry_reviewed", **_review_audit_fields(review))
            continue

        if live is None:
            review = EntryReview(
                key=key,
                name=name,
                distribution=distribution,
                group=line_group,
                verdict=VERDICT_MISSING,
                reason=(
                    "按稳定显示坐标（分发包名/组/入口名）未在当前实际登记中找到该条目；"
                    "不能仅凭名称相似放行。"
                ),
                plan_target=plan_target,
                plan_fingerprint=plan_fingerprint or None,
                receipt_signature_valid=True,
            )
            reviews.append(review)
            if audit is not None:
                audit.event("entry_reviewed", **_review_audit_fields(review))
            continue

        record = live.record
        live_fingerprint = record.fingerprint()
        fingerprints_match = plan_fingerprint == live_fingerprint
        targets_match = plan_target == record.value

        if fingerprints_match:
            reason = (
                "重新发现的实际登记指纹与管理员签收回执中绑定的逐项证明完全一致"
                f"（{short_fp(plan_fingerprint)}）：分发包、声明版本、组、显示名与入口文本均未变；"
                "旧计划的该项证明继续有效，可按原签收授权启用。"
            )
            review = EntryReview(
                key=key,
                name=name,
                distribution=distribution,
                group=line_group,
                verdict=VERDICT_MATCH,
                reason=reason,
                plan_target=plan_target,
                live_target=record.value,
                plan_fingerprint=plan_fingerprint,
                live_fingerprint=live_fingerprint,
                proof_continues=True,
                receipt_signature_valid=True,
            )
            if enable_matches:
                evidence = registry.authorized_load(live)
                review.authorized_load = evidence
                if audit is not None:
                    audit.event(
                        "entry_enabled",
                        plan_id=plan_id,
                        key=key,
                        name=name,
                        distribution=distribution,
                        fingerprint=live_fingerprint,
                        module_name=evidence.module_name,
                        module_file=evidence.module_file,
                        marker=evidence.marker,
                        authorized=True,
                    )
        else:
            changed_fields = _describe_changes(line, record, targets_match)
            reason = (
                "显示名与分发包名保持不变，但实际登记的绑定信息与旧签收证明不一致："
                f"{changed_fields}。旧计划对该条目不再覆盖，必须重新审阅并重新签收后才能启用。"
            )
            review = EntryReview(
                key=key,
                name=name,
                distribution=distribution,
                group=line_group,
                verdict=VERDICT_DRIFT,
                reason=reason,
                plan_target=plan_target,
                live_target=record.value,
                plan_fingerprint=plan_fingerprint,
                live_fingerprint=live_fingerprint,
                proof_continues=False,
                receipt_signature_valid=True,
            )
            if probe_drift:
                probe = registry.diagnostic_probe(live)
                review.diagnostic_probe = probe
                if audit is not None:
                    audit.event(
                        "drift_probe_loaded",
                        plan_id=plan_id,
                        key=key,
                        name=name,
                        distribution=distribution,
                        live_fingerprint=live_fingerprint,
                        module_name=probe.module_name,
                        module_file=probe.module_file,
                        marker=probe.marker,
                        authorized=False,
                        purpose=probe.purpose,
                    )

        reviews.append(review)
        if audit is not None:
            audit.event("entry_reviewed", **_review_audit_fields(review))

    for identity, live in live_by_identity.items():
        if identity in covered_identities:
            continue
        record = live.record
        review = EntryReview(
            key=f"{record.group}:{record.distribution}:{record.name}",
            name=record.name,
            distribution=record.distribution,
            group=record.group,
            verdict=VERDICT_UNREGISTERED,
            reason="当前注册表中存在该入口，但旧签收回执没有对应证明；不得按旧计划启用。",
            live_target=record.value,
            live_fingerprint=record.fingerprint(),
            receipt_signature_valid=receipt_valid,
        )
        reviews.append(review)
        if audit is not None:
            audit.event("entry_reviewed", **_review_audit_fields(review))

    reviews.sort(key=lambda item: item.key)
    report = ReviewReport(
        label=label,
        group=effective_group,
        generated_at=_now_iso(),
        backend=registry.active_backend(),
        search_paths=paths,
        receipt_valid=receipt_valid,
        plan_id=plan_id if isinstance(plan_id, str) else None,
        manifest_id=manifest_id if isinstance(manifest_id, str) else None,
        approver=approver if isinstance(approver, str) else None,
        live_entries=[
            {**item.record.to_dict(), "fingerprint": item.record.fingerprint()}
            for item in discovered
        ],
        reviews=reviews,
    )
    if audit is not None:
        audit.event(
            "review_finished",
            label=label,
            plan_id=plan_id,
            summary=report.summary(),
        )
    return report


def _review_audit_fields(review: EntryReview) -> dict[str, Any]:
    return {
        "key": review.key,
        "name": review.name,
        "distribution": review.distribution,
        "verdict": review.verdict,
        "proof_continues": review.proof_continues,
        "plan_fingerprint": review.plan_fingerprint,
        "live_fingerprint": review.live_fingerprint,
        "authorized_loaded": review.authorized_load is not None,
        "diagnostic_probed": review.diagnostic_probe is not None,
    }


def _describe_changes(plan_line: Mapping[str, Any], record: Any, targets_match: bool) -> str:
    changes: list[str] = []
    registered = plan_line.get("registered") or {}
    if str(registered.get("distribution_version", "")) != record.distribution_version:
        changes.append(
            f"声明版本 {registered.get('distribution_version')!r} -> {record.distribution_version!r}"
        )
    if not targets_match:
        changes.append(f"入口指向文本 {plan_line.get('target')!r} -> {record.value!r}")
    plan_module = registered.get("module")
    if plan_module and plan_module != record.module:
        changes.append(f"解析模块 {plan_module!r} -> {record.module!r}")
    if not changes:
        changes.append("指纹输入发生变化（见 plan/live fingerprint）")
    return "；".join(changes)
