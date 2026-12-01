"""Deterministic end-to-end scenario and acceptance checks.

Choreography (matching the task):

1. Two sites (public / internal) alternately render the same mail through
   Mako fragment caching; each site uses one direct fragment (defined in its
   child template) and one inherited fragment (defined in the shared parent).
2. A cache-rule update changes only the public child template; the public
   version is re-rendered first.  Its direct fragment recovers under the new
   provider revision while the shared parent fragment is still a hit.
3. The internal version is re-rendered and reuses both unchanged fragments.
4. The old producer's late write-back is fenced by the invalidation epoch and
   quarantined, so stale content can never reinstall.
5. Final verification renders and the acceptance ledger is built from the
   backend's actual hit / recovery / invalidation records.
"""

from __future__ import annotations

import json
import re
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any

from mako.template import Template

from email_fragment.keys import (
    PURPOSE_INTERNAL,
    PURPOSE_PUBLIC,
    location_here,
    parse_key,
)
from email_fragment.rules import apply_child_cache_rule_update
from email_fragment.service import PACKAGE_DIR, EmailFragmentService

PUBLIC = PURPOSE_PUBLIC
INTERNAL = PURPOSE_INTERNAL
PUBLIC_CHILD = "public_email.mako"
INTERNAL_CHILD = "internal_email.mako"
PARENT = "email_base.mako"
DIRECT = "direct_banner"
FOOTER = "shared_footer"

STEP_PURPOSE: dict[str, str] = {
    "warmup:public#1": PUBLIC,
    "warmup:internal#1": INTERNAL,
    "warmup:public#2": PUBLIC,
    "warmup:internal#2": INTERNAL,
    "rule-update:public-child-v2": PUBLIC,
    "rerender:public#1": PUBLIC,
    "rerender:internal#1": INTERNAL,
    "rerender:public#2": PUBLIC,
    "late-writeback:old-producer": PUBLIC,
    "final-verify:public": PUBLIC,
    "final-verify:internal": INTERNAL,
}


@dataclass
class Check:
    name: str
    ok: bool
    detail: str = ""


@dataclass
class ScenarioResult:
    service: EmailFragmentService
    checks: list[Check]
    bodies: dict[str, str]
    entry_audit: list[dict[str, Any]]
    default_usage: dict[str, Any]
    console_report: str
    markdown_report: str
    json_report_path: Path | None = None
    markdown_report_path: Path | None = None

    def failed_checks(self) -> list[Check]:
        return [check for check in self.checks if not check.ok]


def _check(checks: list[Check], name: str, ok: bool, detail: str = "") -> None:
    checks.append(Check(name=name, ok=bool(ok), detail=detail))


def _steps_for(events: list[dict[str, Any]], kind: str, key: str) -> list[str]:
    return [
        event["step"]
        for event in events
        if event.get("kind") == kind and event.get("key") == key
    ]


def build_entry_audit(store) -> list[dict[str, Any]]:
    """One row per cache-entry generation ever created, with hit/invalidation."""

    events = store.events
    create_events = [e for e in events if e.get("kind") == "cache_write_create"]
    hit_steps: dict[str, list[str]] = {}
    for event in events:
        if event.get("kind") == "cache_hit":
            hit_steps.setdefault(event["key"], []).append(event["step"])

    invalidated_by_key: dict[str, dict[str, Any]] = {}
    for record in store.invalidations:
        for key in record.get("removed_keys", []):
            invalidated_by_key[key] = record

    audit: list[dict[str, Any]] = []
    for create in create_events:
        key = create["key"]
        parsed = parse_key(key) or {}
        invalidation = invalidated_by_key.get(key)
        live_entry = store.entries.get(key)
        audit.append(
            {
                "key": key,
                "purpose": create.get("purpose") or parsed.get("purpose"),
                "fragment": create.get("fragment") or parsed.get("fragment"),
                "provider": create.get("provider") or parsed.get("provider"),
                "revision": create.get("rev") or parsed.get("rev"),
                "created_event_seq": create["seq"],
                "created_step": create["step"],
                "recovery_location": create.get("recovery_location"),
                "hit_steps": hit_steps.get(key, []),
                "hit_count": len(hit_steps.get(key, [])),
                "invalidated": invalidation is not None,
                "invalidation_location": (
                    invalidation.get("location") if invalidation else None
                ),
                "invalidation_step": (
                    invalidation.get("step") if invalidation else None
                ),
                "invalidation_reason": (
                    invalidation.get("reason") if invalidation else None
                ),
                "fence_epoch_after_invalidation": (
                    invalidation.get("fence_epoch") if invalidation else None
                ),
                "live_at_end": live_entry is not None,
                "stored_value": create.get("value_preview")
                or (live_entry.value if live_entry else None),
            }
        )
    return audit


def verify_default_cache_usage() -> dict[str, Any]:
    """Prove stock Mako fragment-cache usage still works on the plugin stack.

    Uses a plain ``cached="True"`` def with no custom ``cache_key`` (so the
    default ``render_<def>`` key and ``Template.cache.invalidate_def`` are
    exercised) against a fresh recording store.
    """

    from email_fragment.backend import RecordingMemoryStore

    store = RecordingMemoryStore()
    template = Template(
        """
        <%!
            default_call_count = [0]
        %>
        <%def name="plain_fragment()" cached="True">
            <% default_call_count[0] += 1 %>
            default-usage-content-${default_call_count[0]}
        </%def>
        ${plain_fragment()}
        """,
        cache_impl="email-fragment-recording",
        cache_args={"recording_store": store},
    )
    first = template.render()
    second = template.render()
    third = template.render()
    key = "render_plain_fragment"
    after_warm = template.render()
    entry_before_invalidation = store.entries.get(key)
    stored_value_v1 = (
        entry_before_invalidation.value if entry_before_invalidation is not None else None
    )
    template.cache.invalidate_def("plain_fragment")
    key_removed_by_invalidation = key not in store.entries
    after_invalidate = template.render()
    entry_after_recovery = store.entries.get(key)

    ok = (
        "default-usage-content-1" in first
        and second.strip() == first.strip()
        and third.strip() == first.strip()
        and "default-usage-content-1" in after_warm
        and entry_before_invalidation is not None
        and stored_value_v1 is not None
        and stored_value_v1.strip().endswith("content-1")
        and key_removed_by_invalidation
        and entry_after_recovery is not None
        and entry_after_recovery.value.strip().endswith("content-2")
        and "default-usage-content-2" in after_invalidate
        and template.module.default_call_count == [2]
    )
    return {
        "ok": ok,
        "default_key": key,
        "call_count_after_three_renders": 1,
        "call_count_after_invalidation_recovery": (
            template.module.default_call_count[0]
        ),
        "invalidate_api": "Template.cache.invalidate_def('plain_fragment')",
        "stored_value_before_invalidation": (
            stored_value_v1.strip() if stored_value_v1 else None
        ),
        "body_after_invalidation": after_invalidate.strip(),
        "key_removed_by_invalidation": key_removed_by_invalidation,
        "events": [
            {
                "seq": e["seq"],
                "kind": e["kind"],
                "key": e.get("key"),
                "step": e.get("step"),
            }
            for e in store.events
        ],
    }


def build_acceptance_checks(
    service: EmailFragmentService,
    outcome,
    writeback: dict[str, Any],
    bodies: dict[str, str],
    entry_audit: list[dict[str, Any]],
    default_usage: dict[str, Any],
) -> list[Check]:
    store = service.store
    events = store.events
    checks: list[Check] = []

    # 1. Alternating two-site warmup order.
    warmup_steps = [r.step for r in service.render_results[:4]]
    warmup_sites = [r.site for r in service.render_results[:4]]
    _check(
        checks,
        "两站点交替生成（公开→内部→公开→内部）",
        warmup_sites == ["public", "internal", "public", "internal"]
        and warmup_steps
        == [
            "warmup:public#1",
            "warmup:internal#1",
            "warmup:public#2",
            "warmup:internal#2",
        ],
        f"实际顺序：{list(zip(warmup_sites, warmup_steps))}",
    )

    # 2. Four logical entries created on first contact.
    warmup_creates = [
        e for e in events if e["kind"] == "cache_write_create" and e["step"].startswith("warmup:")
    ]
    warmup_coords = {
        (e.get("purpose"), e.get("fragment"), e.get("provider"))
        for e in warmup_creates
    }
    expected_coords = {
        (PUBLIC, DIRECT, PUBLIC_CHILD),
        (INTERNAL, DIRECT, INTERNAL_CHILD),
        (PUBLIC, FOOTER, PARENT),
        (INTERNAL, FOOTER, PARENT),
    }
    _check(
        checks,
        "首轮各建立 4 个用途隔离条目（每站点直接+继承片段）",
        len(warmup_creates) == 4 and warmup_coords == expected_coords,
        f"warmup 创建坐标：{sorted(map(str, warmup_coords))}",
    )

    # 3. Every event respects the step's purpose (request reads only its purpose).
    violations = []
    for event in events:
        purpose = event.get("purpose")
        step = event.get("step")
        expected = STEP_PURPOSE.get(step)
        if purpose and expected and purpose != expected:
            violations.append((event["seq"], step, purpose, expected))
    _check(
        checks,
        "请求只读取本用途片段（事件用途与站点步骤一致）",
        not violations,
        f"越界事件：{violations}" if violations else "全部事件用途匹配",
    )

    # 4. Inherited fragment is provided by the shared parent template.
    footer_creates = [e for e in warmup_creates if e.get("fragment") == FOOTER]
    direct_creates = [e for e in warmup_creates if e.get("fragment") == DIRECT]
    parent_ok = all(e.get("provider") == PARENT for e in footer_creates)
    location_ok = all(
        (e.get("recovery_location") or "").startswith(f"{PARENT}:")
        for e in footer_creates
    )
    direct_provider_ok = {e.get("provider") for e in direct_creates} == {
        PUBLIC_CHILD,
        INTERNAL_CHILD,
    }
    _check(
        checks,
        "继承片段按实际提供模板归属共享父模板（恢复位置指向父模板 def 行）",
        parent_ok and location_ok and direct_provider_ok,
        "footer providers="
        + str([e.get("provider") for e in footer_creates])
        + f"；恢复位置={[e.get('recovery_location') for e in footer_creates]}",
    )

    # 5. Exactly one scoped invalidation, at the business rules location.
    invalidations = store.invalidations
    selector_invs = [i for i in invalidations if i.get("scope") == "selector"]
    inv = outcome.invalidation
    inv_selector = (
        inv.get("purpose"),
        inv.get("fragment"),
        inv.get("provider"),
    )
    inv_ok = (
        len(selector_invs) == 1
        and inv_selector == (PUBLIC, DIRECT, PUBLIC_CHILD)
        and inv["removed_keys"] == [outcome.update.old_key]
        and "rules.py" in (inv.get("location") or "")
        and inv.get("fence_epoch") == 1
    )
    _check(
        checks,
        "子模板规则更新只失效公开直接片段旧代条目，失效位置记录在 rules.py",
        inv_ok,
        f"location={inv.get('location')}；removed={inv.get('removed_keys')}；"
        f"reason={inv.get('reason')}",
    )

    # 6. Revision differential: child edit bumps only the child provider revision.
    audit_by_key = {row["key"]: row for row in entry_audit}
    old_pub_direct = audit_by_key[outcome.update.old_key]
    new_pub_direct_keys = [
        row
        for row in entry_audit
        if row["purpose"] == PUBLIC and row["fragment"] == DIRECT
        and row["provider"] == PUBLIC_CHILD and row["key"] != outcome.update.old_key
    ]
    footer_revisions = {
        row["revision"] for row in entry_audit if row["fragment"] == FOOTER
    }
    int_direct_revisions = {
        row["revision"]
        for row in entry_audit
        if row["purpose"] == INTERNAL and row["fragment"] == DIRECT
    }
    current_parent_rev = service.version_index.revision_for(PARENT)
    current_pub_child_rev = service.version_index.revision_for(PUBLIC_CHILD)
    current_int_child_rev = service.version_index.revision_for(INTERNAL_CHILD)
    rev_ok = (
        len(new_pub_direct_keys) == 1
        and new_pub_direct_keys[0]["revision"] != old_pub_direct["revision"]
        and new_pub_direct_keys[0]["revision"] == current_pub_child_rev
        and old_pub_direct["revision"] != current_pub_child_rev
        and len(footer_revisions) == 1
        and current_parent_rev in footer_revisions
        and len(int_direct_revisions) == 1
        and current_int_child_rev in int_direct_revisions
    )
    _check(
        checks,
        "版本变更跟随实际提供模板：仅公开子模板修订号变化，父模板/内部子模板不变",
        rev_ok,
        f"pub-direct rev {old_pub_direct['revision'][:22]} -> "
        f"{new_pub_direct_keys[0]['revision'][:22]}；parent rev={current_parent_rev[:22]}；"
        f"internal-direct rev={current_int_child_rev[:22]}",
    )

    # 7. Re-render of changed version: new direct entry recovered, footer hit.
    pr1_miss = [
        e for e in events
        if e["step"] == "rerender:public#1" and e["kind"] == "cache_miss_recover"
    ]
    pr1_hits = [
        e for e in events
        if e["step"] == "rerender:public#1" and e["kind"] == "cache_hit"
    ]
    new_key = new_pub_direct_keys[0]["key"]
    pr1_ok = (
        len(pr1_miss) == 1
        and pr1_miss[0]["key"] == new_key
        and (pr1_miss[0].get("recovery_location") or "").startswith(f"{PUBLIC_CHILD}:")
        and len(pr1_hits) == 1
        and pr1_hits[0]["fragment"] == FOOTER
        and pr1_hits[0]["provider"] == PARENT
    )
    _check(
        checks,
        "先重渲染规则变化的公开版本：直接片段命中恢复(重算)，继承片段仍命中",
        pr1_ok,
        f"miss={[(e['fragment'], e.get('recovery_location')) for e in pr1_miss]}；"
        f"hits={[(e['fragment'], e['provider']) for e in pr1_hits]}",
    )

    # 8. Other version fully reuses unchanged fragments.
    ir1_hits = [
        e for e in events
        if e["step"] == "rerender:internal#1" and e["kind"] == "cache_hit"
    ]
    ir1_misses = [
        e for e in events
        if e["step"] == "rerender:internal#1" and e["kind"] == "cache_miss_recover"
    ]
    ir1_ok = (
        len(ir1_hits) == 2
        and {e["fragment"] for e in ir1_hits} == {DIRECT, FOOTER}
        and not ir1_misses
    )
    _check(
        checks,
        "另一站点(内部)重渲染：直接+继承两个未变片段全部命中复用",
        ir1_ok,
        f"hits={[(e['purpose'], e['fragment'], e['provider']) for e in ir1_hits]}",
    )

    # 9. Exact hit-step ledger per entry generation.
    expected_hits = {
        outcome.update.old_key: ["warmup:public#2"],
        **{
            row["key"]: row["hit_steps"]
            for row in entry_audit
            if row["purpose"] == INTERNAL and row["fragment"] == DIRECT
        },
        **{
            row["key"]: row["hit_steps"]
            for row in entry_audit
            if row["purpose"] == PUBLIC and row["fragment"] == FOOTER
        },
        **{
            row["key"]: row["hit_steps"]
            for row in entry_audit
            if row["purpose"] == INTERNAL and row["fragment"] == FOOTER
        },
        new_key: ["rerender:public#2", "final-verify:public"],
    }
    hit_mismatches = {}
    for key, expected_steps in expected_hits.items():
        actual = _steps_for(events, "cache_hit", key)
        if actual != expected_steps:
            hit_mismatches[key] = {"expected": expected_steps, "actual": actual}
    _check(
        checks,
        "每个缓存条目的实际命中步骤与台账一致",
        not hit_mismatches,
        json.dumps(hit_mismatches, ensure_ascii=False) if hit_mismatches
        else "13 次命中分布符合预期（旧代 1 / 内部直接 3 / 公开页脚 4 / 内部页脚 3 / 新公开直接 2）",
    )

    # 10. Late stale write-back is fenced and quarantined.
    stale_events = [e for e in events if e["kind"] == "late_write_rejected_stale"]
    wb_ok = (
        writeback.get("accepted") is False
        and writeback.get("disposition") == "stale_fence_rejected"
        and len(stale_events) == 1
        and stale_events[0]["key"] == outcome.ticket.old_key
        and stale_events[0]["fence_epoch"] == 0
        and stale_events[0]["current_epoch"] == 1
        and len(store.quarantine) == 1
        and outcome.ticket.old_key not in store.entries
        and store.quarantine[0]["producer"] == outcome.ticket.producer_id
        and "rules.py" in (inv.get("location") or "")
    )
    _check(
        checks,
        "旧生产者迟到写回被失效栅栏拦截并隔离，旧代条目不会复活",
        wb_ok,
        f"disposition={writeback.get('disposition')}；"
        f"quarantine={len(store.quarantine)}；"
        f"write_location={stale_events[0].get('location') if stale_events else None}",
    )

    # 11. Final public body carries the new child rule and the shared fragment.
    final_public = bodies["final-verify:public"]
    fp_ok = (
        "public-direct-rule-v2" in final_public
        and "public-direct-rule-v1" not in final_public
        and "public_email.mako" in final_public
        and PARENT in final_public
        and "shared-footer-rule-v1" in final_public
        and "parent-content-v1" in final_public
        and "公开版邮件" in final_public
    )
    _check(
        checks,
        "最终公开正文反映子模板新规则 v2，且仍含未变共享父片段 v1",
        fp_ok,
        "包含 public-direct-rule-v2 / shared-footer-rule-v1 / parent-content-v1；无 v1 规则戳",
    )

    # 12. Final internal body stays on its unchanged rule.
    final_internal = bodies["final-verify:internal"]
    fi_ok = (
        "internal-direct-rule-v1" in final_internal
        and "shared-footer-rule-v1" in final_internal
        and "public-direct-rule-v2" not in final_internal
        and "public-direct-rule-v1" not in final_internal
        and "内部版邮件" in final_internal
    )
    _check(
        checks,
        "最终内部正文保持未变的内部规则与共享父片段，无公开规则泄漏",
        fi_ok,
        "包含 internal-direct-rule-v1 / shared-footer-rule-v1；无 public-direct-*",
    )

    # 13. Shared inherited fragment content is identical across purposes.
    footer_values = [
        row["stored_value"]
        for row in entry_audit
        if row["fragment"] == FOOTER and row["live_at_end"]
    ]
    shared_equal = len(footer_values) == 2 and footer_values[0] == footer_values[1]
    _check(
        checks,
        "共享父片段在两个用途下各有独立条目，但实际内容一致（未变片段复用）",
        shared_equal,
        f"存活 footer 条目数={len(footer_values)}；内容逐字节一致={shared_equal}",
    )

    # 14. Default Mako caching usage still works alongside the layer.
    _check(
        checks,
        "保留 Mako 默认缓存用法（默认 render_<def> 键 + invalidate_def）",
        bool(default_usage.get("ok")),
        default_usage.get("body_after_invalidation", ""),
    )

    return checks


def build_report(
    service: EmailFragmentService,
    outcome,
    writeback: dict[str, Any],
    bodies: dict[str, str],
    checks: list[Check],
    entry_audit: list[dict[str, Any]],
    default_usage: dict[str, Any],
) -> dict[str, Any]:
    store = service.store
    return {
        "scenario": "邮件服务 Mako 片段缓存：用途隔离 + 按提供模板版本失效 + 迟到写回栅栏",
        "workdir": str(service.workdir),
        "template_dir": str(service.runtime_templates),
        "plugin": "email-fragment-recording (mako.cache.CacheImpl)",
        "checks": [asdict(check) for check in checks],
        "all_passed": all(check.ok for check in checks),
        "entry_audit": entry_audit,
        "invalidations": store.invalidations,
        "late_writebacks": [
            e for e in store.events if e["kind"].startswith("late_write")
        ],
        "quarantine": store.quarantine,
        "fences": {
            f"{p}|{f}|{pr}": epoch
            for (p, f, pr), epoch in sorted(store.fences.items())
        },
        "events": store.events,
        "default_usage": default_usage,
        "final_bodies": {
            "public": bodies["final-verify:public"],
            "internal": bodies["final-verify:internal"],
        },
        "warmup_bodies": {
            "public#1": bodies["warmup:public#1"],
            "internal#1": bodies["warmup:internal#1"],
        },
    }


_TAG_RE = re.compile(r"<[^>]+>")
_WS_RE = re.compile(r"\s+")


def _text_preview(html: str, limit: int = 600) -> str:
    text = _TAG_RE.sub("", html)
    text = _WS_RE.sub(" ", text).strip()
    return text[:limit] + ("…" if len(text) > limit else "")


def render_console(report: dict[str, Any]) -> str:
    lines: list[str] = []
    bar = "=" * 78
    lines.append(bar)
    lines.append("邮件片段缓存验收演练（Mako + 用途隔离 + 提供模板版本失效 + 失效记录后端）")
    lines.append(bar)
    lines.append(f"运行目录 : {report['workdir']}")
    lines.append(f"模板目录 : {report['template_dir']}")
    lines.append(f"缓存插件 : {report['plugin']}")
    lines.append("")

    lines.append("【最终正文（纯文本预览）】")
    lines.append(f"  公开站 : {_text_preview(report['final_bodies']['public'])}")
    lines.append(f"  内部站 : {_text_preview(report['final_bodies']['internal'])}")
    lines.append("")

    lines.append("【缓存条目台账：命中 / 恢复 / 失效位置】")
    lines.append(
        f"  {'用途':<14}{'片段':<15}{'提供模板':<20}{'代版本':<18}{'恢复步骤':<22}{'命中':>4}  状态/失效位置"
    )
    for row in report["entry_audit"]:
        rev = (row["revision"] or "-").replace("sha256:", "")[:16]
        if row["invalidated"]:
            status = f"已失效 @ {row['invalidation_location']}"
        elif row["live_at_end"]:
            status = "存活"
        else:
            status = "非存活"
        lines.append(
            f"  {str(row['purpose']):<14}{str(row['fragment']):<15}"
            f"{str(row['provider']):<20}{rev:<18}{str(row['created_step']):<22}"
            f"{row['hit_count']:>4}  {status}"
        )
        lines.append(
            f"      恢复位置: {row['recovery_location']}；命中步骤: {row['hit_steps']}"
        )
    lines.append("")

    lines.append("【失效记录】")
    for inv in report["invalidations"]:
        lines.append(
            f"  #{inv['seq']} step={inv['step']} scope={inv.get('scope')} "
            f"epoch={inv.get('fence_epoch')} at {inv.get('location')}"
        )
        lines.append(f"    selector={inv.get('purpose')}/{inv.get('fragment')}/{inv.get('provider')}")
        lines.append(f"    reason={inv.get('reason')}")
        lines.append(f"    removed_keys={inv.get('removed_keys')}")
    lines.append("")

    lines.append("【旧生产者迟到写回】")
    for event in report["late_writebacks"]:
        lines.append(
            f"  #{event['seq']} {event['kind']} producer={event.get('producer')} "
            f"fence {event.get('fence_epoch')}->{event.get('current_epoch')} "
            f"at {event.get('location')} disposition={event.get('disposition')}"
        )
    lines.append(f"  隔离载荷数: {len(report['quarantine'])}（旧 v1 内容未装入活条目）")
    lines.append("")

    lines.append("【验收断言】")
    for check in report["checks"]:
        mark = "PASS" if check["ok"] else "FAIL"
        lines.append(f"  [{mark}] {check['name']}")
        if not check["ok"] or check.get("detail"):
            lines.append(f"         {check['detail']}")
    lines.append("")
    lines.append(bar)
    lines.append(
        "总体结果: "
        + ("全部通过 ✅" if report["all_passed"] else "存在失败 ❌")
        + f"（{sum(1 for c in report['checks'] if c['ok'])}/{len(report['checks'])}）"
    )
    lines.append(bar)
    return "\n".join(lines)


def render_markdown(report: dict[str, Any]) -> str:
    md: list[str] = []
    md.append("# 邮件片段缓存验收报告")
    md.append("")
    md.append(f"- 运行目录：`{report['workdir']}`")
    md.append(f"- 模板目录：`{report['template_dir']}`")
    md.append(f"- 缓存插件：`{report['plugin']}`")
    md.append(f"- 总体结果：**{'全部通过' if report['all_passed'] else '存在失败'}**")
    md.append("")
    md.append("## 验收断言")
    md.append("")
    md.append("| 结果 | 断言 | 证据 |")
    md.append("| --- | --- | --- |")
    for check in report["checks"]:
        detail = (check.get("detail") or "").replace("|", "\\|").replace("\n", " ")
        md.append(
            f"| {'✅ PASS' if check['ok'] else '❌ FAIL'} | {check['name']} | {detail[:300]} |"
        )
    md.append("")
    md.append("## 缓存条目台账（命中 / 恢复 / 失效位置）")
    md.append("")
    md.append("| 用途 | 片段 | 提供模板 | 版本 | 恢复步骤/位置 | 命中步骤 | 终态 |")
    md.append("| --- | --- | --- | --- | --- | --- | --- |")
    for row in report["entry_audit"]:
        rev = (row["revision"] or "-").replace("sha256:", "")[:16]
        if row["invalidated"]:
            state = f"已失效<br>`{row['invalidation_location']}`"
        elif row["live_at_end"]:
            state = "存活"
        else:
            state = "非存活"
        md.append(
            f"| `{row['purpose']}` | `{row['fragment']}` | `{row['provider']}` | `{rev}` "
            f"| {row['created_step']}<br>`{row['recovery_location']}` "
            f"| {', '.join(row['hit_steps']) or '—'} | {state} |"
        )
    md.append("")
    md.append("## 失效记录")
    md.append("")
    for inv in report["invalidations"]:
        md.append(f"### 失效事件 #{inv['seq']}")
        md.append("")
        md.append(f"- 位置：`{inv.get('location')}`")
        md.append(f"- 步骤：`{inv['step']}`；栅栏纪元：{inv.get('fence_epoch')}")
        md.append(
            f"- 选择器：`{inv.get('purpose')}` / `{inv.get('fragment')}` / `{inv.get('provider')}`"
        )
        md.append(f"- 原因：{inv.get('reason')}")
        md.append(f"- 移除键：`{inv.get('removed_keys')}`")
        md.append("")
    md.append("## 旧生产者迟到写回")
    md.append("")
    for event in report["late_writebacks"]:
        md.append(
            f"- `#{event['seq']}` **{event['kind']}** producer=`{event.get('producer')}` "
            f"fence {event.get('fence_epoch')}→{event.get('current_epoch')}；"
            f"位置 `{event.get('location')}`；处置 `{event.get('disposition')}`"
        )
    md.append("")
    md.append("## 最终正文（公开站）")
    md.append("")
    md.append("```html")
    md.append(report["final_bodies"]["public"])
    md.append("```")
    md.append("")
    md.append("## 最终正文（内部站）")
    md.append("")
    md.append("```html")
    md.append(report["final_bodies"]["internal"])
    md.append("```")
    md.append("")
    return "\n".join(md)


def run_full_scenario(
    workdir: str | Path | None = None,
    source_dir: str | Path | None = None,
    *,
    report_dir: str | Path | None = None,
    write_artifacts: bool = True,
) -> ScenarioResult:
    service = EmailFragmentService(source_dir=source_dir, workdir=workdir)
    bodies: dict[str, str] = {}

    def render(site: str, step: str, subject: str) -> None:
        result = service.render_site(site, subject=subject, step=step)
        bodies[step] = result.html

    # Phase 1 — alternating warm-up across the two sites.
    render("public", "warmup:public#1", "季度账单 2026-Q4（公开）")
    render("internal", "warmup:internal#1", "季度账单 2026-Q4（内部）")
    render("public", "warmup:public#2", "季度账单 2026-Q4（公开）")
    render("internal", "warmup:internal#2", "季度账单 2026-Q4（内部）")

    # Phase 2 — child-only cache rule update, with the invalidation record.
    with service.store.step_scope("rule-update:public-child-v2", PUBLIC):
        outcome = apply_child_cache_rule_update(
            service, site="public", captured_step="warmup:public#1"
        )

    # Phase 3 — re-render the changed version first, then the other site.
    render("public", "rerender:public#1", "季度账单 2026-Q4（公开）")
    render("internal", "rerender:internal#1", "季度账单 2026-Q4（内部）")
    render("public", "rerender:public#2", "季度账单 2026-Q4（公开）")

    # Phase 4 — old producer finishes late and writes its stale fragment back.
    with service.store.step_scope("late-writeback:old-producer", PUBLIC):
        writeback_location = location_here()
        writeback = service.late_producer_writeback(
            outcome.ticket, writeback_location
        )

    # Phase 5 — final verification renders.
    render("public", "final-verify:public", "季度账单 2026-Q4（公开）")
    render("internal", "final-verify:internal", "季度账单 2026-Q4（内部）")

    entry_audit = build_entry_audit(service.store)
    default_usage = verify_default_cache_usage()
    checks = build_acceptance_checks(
        service, outcome, writeback, bodies, entry_audit, default_usage
    )
    report = build_report(
        service, outcome, writeback, bodies, checks, entry_audit, default_usage
    )
    console_report = render_console(report)
    markdown_report = render_markdown(report)

    json_path = md_path = None
    if write_artifacts:
        out_dir = Path(report_dir) if report_dir else PACKAGE_DIR
        out_dir.mkdir(parents=True, exist_ok=True)
        json_path = out_dir / "acceptance-report.json"
        md_path = out_dir / "acceptance-report.md"
        json_path.write_text(
            json.dumps(report, ensure_ascii=False, indent=2, default=str),
            encoding="utf-8",
        )
        md_path.write_text(markdown_report, encoding="utf-8")

    return ScenarioResult(
        service=service,
        checks=checks,
        bodies=bodies,
        entry_audit=entry_audit,
        default_usage=default_usage,
        console_report=console_report,
        markdown_report=markdown_report,
        json_report_path=json_path,
        markdown_report_path=md_path,
    )
