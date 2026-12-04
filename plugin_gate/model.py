"""Data models and tamper-evident fingerprints for the plugin gate.

The gate reconciles two views of the same plugin contract:

* the **signed plan** (the manifest the administrator accepted, with the
  registration coordinates observed at sign-off time);
* the **live registration** (the entry points currently discoverable from
  the distribution metadata on ``sys.path``).

A per-entry fingerprint binds the exact registered text that an approval
relies on: distribution name, declared version, entry group, entry display
name and the raw entry-point target. Display names alone are never enough.
"""

from __future__ import annotations

import hashlib
import json
from dataclasses import asdict, dataclass
from typing import Any

SCHEMA_REGISTRATION = "plugin-gate/registration/v1"
SCHEMA_RECEIPT = "plugin-gate/plan-receipt/v1"
SCHEMA_MANIFEST = "plugin-gate/manifest/v1"

DEFAULT_GROUP = "demo.plugins"

# Verdict codes. They are stable identifiers written to the audit trail and
# to reports so that "old plan still usable" vs "needs re-review" is
# distinguishable after the fact.
VERDICT_MATCH = "OLD_PLAN_STILL_VALID"
VERDICT_DRIFT = "NEEDS_RE_REVIEW"
VERDICT_MISSING = "MISSING_FROM_REGISTRY"
VERDICT_UNREGISTERED = "NOT_COVERED_BY_SIGNED_PLAN"
VERDICT_RECEIPT_INVALID = "SIGNATURE_INVALID"

VERDICT_LABELS_ZH: dict[str, str] = {
    VERDICT_MATCH: "旧计划证明与实际登记一致，原签收仍可继续授权",
    VERDICT_DRIFT: "显示名未变但登记指向已变更，旧计划对该项失效，需重新审阅签收",
    VERDICT_MISSING: "旧计划登记的条目在当前注册表中不存在",
    VERDICT_UNREGISTERED: "当前发现的条目不在已签收计划内",
    VERDICT_RECEIPT_INVALID: "签收回执签名校验失败，按失败关闭处理",
}

PURPOSE_AUTHORIZED = "authorized_enablement"
PURPOSE_DIAGNOSTIC = "post-change_diagnostic_probe_unauthorized"


def canonical_json(value: Any) -> str:
    """Deterministic JSON encoding used for fingerprints and signatures."""

    return json.dumps(
        value,
        ensure_ascii=False,
        sort_keys=True,
        separators=(",", ":"),
        allow_nan=False,
    )


def sha256_hex(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def fingerprint_payload(payload: dict[str, Any]) -> str:
    return "sha256:" + sha256_hex(canonical_json(payload))


def registration_fingerprint(
    *,
    distribution: str,
    distribution_version: str,
    group: str,
    name: str,
    value: str,
) -> str:
    """Fingerprint of one registered entry point's binding coordinates."""

    return fingerprint_payload(
        {
            "schema": SCHEMA_REGISTRATION,
            "distribution": distribution,
            "distribution_version": distribution_version,
            "group": group,
            "entry_name": name,
            "entry_value": value,
        }
    )


def short_fp(fingerprint: str | None, length: int = 16) -> str:
    if not fingerprint:
        return "-"
    digest = fingerprint.split(":", 1)[-1]
    return f"sha256:{digest[:length]}"


@dataclass(frozen=True)
class RegisteredEntry:
    """One entry point as actually parsed from installed distribution metadata."""

    distribution: str
    distribution_version: str
    group: str
    name: str
    value: str
    module: str
    attr: str | None
    metadata_path: str
    backend: str

    def identity_key(self) -> tuple[str, str, str]:
        """Stable display coordinates that survive a target-pointer update."""

        return (self.distribution, self.group, self.name)

    def fingerprint(self) -> str:
        return registration_fingerprint(
            distribution=self.distribution,
            distribution_version=self.distribution_version,
            group=self.group,
            name=self.name,
            value=self.value,
        )

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class LoadEvidence:
    """Proof that an entry point's module was really imported and invoked."""

    target_value: str
    module_name: str
    module_file: str | None
    marker: Any
    marker_repr: str
    authorized: bool
    purpose: str
    loaded_object: str
    in_sys_modules: bool

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class EntryReview:
    """Item-by-item reconciliation result between one plan line and live data."""

    key: str
    name: str
    distribution: str
    group: str
    verdict: str
    reason: str
    plan_target: str | None = None
    live_target: str | None = None
    plan_fingerprint: str | None = None
    live_fingerprint: str | None = None
    proof_continues: bool = False
    receipt_signature_valid: bool = True
    authorized_load: LoadEvidence | None = None
    diagnostic_probe: LoadEvidence | None = None

    @property
    def verdict_zh(self) -> str:
        return VERDICT_LABELS_ZH.get(self.verdict, self.verdict)

    def to_dict(self) -> dict[str, Any]:
        data = asdict(self)
        data["verdict_zh"] = self.verdict_zh
        return data


@dataclass
class ReviewReport:
    label: str
    group: str
    generated_at: str
    backend: str
    search_paths: list[str]
    receipt_valid: bool
    plan_id: str | None
    manifest_id: str | None
    approver: str | None
    live_entries: list[dict[str, Any]]
    reviews: list[EntryReview]

    def summary(self) -> dict[str, int]:
        counts: dict[str, int] = {}
        for review in self.reviews:
            counts[review.verdict] = counts.get(review.verdict, 0) + 1
        counts["authorized_loaded"] = sum(
            1 for review in self.reviews if review.authorized_load is not None
        )
        counts["diagnostic_probes"] = sum(
            1 for review in self.reviews if review.diagnostic_probe is not None
        )
        return counts

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema": "plugin-gate/review-report/v1",
            "label": self.label,
            "group": self.group,
            "generated_at": self.generated_at,
            "backend": self.backend,
            "search_paths": self.search_paths,
            "receipt_valid": self.receipt_valid,
            "plan_id": self.plan_id,
            "manifest_id": self.manifest_id,
            "approver": self.approver,
            "summary": self.summary(),
            "live_entries": self.live_entries,
            "reviews": [review.to_dict() for review in self.reviews],
        }
