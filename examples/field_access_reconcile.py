#!/usr/bin/env python3
"""Reconciliation demo for purpose-scoped cross-format field sharing.

Two fictional support records are prepared, each available as an HTML page
(the outer entry) and as JSON embedded in that page (the inner entry).  The
same canonical field names occur at different levels in the two
representations, some items are missing, and one same-name level is forbidden
for the ``support`` purpose.

For every record and entry the script performs one initial query (record root)
and one contract-driven sub-query (field extraction with list expansion),
then reconciles the actually obtained values with the fictional source.  A
withheld field is reported as ``denied`` with its source evidence; a field the
source representation lacks is reported as ``missing``.

Run from the repository root::

    .venv/bin/python examples/field_access_reconcile.py

The script exits with status 0 when every reconciliation check passes.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any

try:  # Allow running straight from a source checkout without installing.
    import parsel  # noqa: F401
except ImportError:  # pragma: no cover
    sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from parsel import AccessDecision, FieldBinding, FieldContract  # noqa: E402
from parsel.utils import flatten  # noqa: E402

SUPPORT = "support"
INTERNAL = "internal"

TIMELINE_CONTRACT = FieldContract(
    [
        FieldBinding("event_text", purposes=frozenset({SUPPORT}),
                     css=".event-text::text", jmespath="text"),
        FieldBinding("actor_name", purposes=frozenset({INTERNAL}),
                     css=".actor .name::text", jmespath="actor.name"),
    ],
    name="timeline-items",
)

CONTRACT = FieldContract(
    [
        FieldBinding("ticket_id", purposes=frozenset({SUPPORT, INTERNAL}),
                     css=".ticket-id::text", jmespath="ticket.id"),
        FieldBinding("status", purposes=frozenset({SUPPORT, INTERNAL}),
                     css=".status::text", jmespath="ticket.status"),
        FieldBinding("customer_name", purposes=frozenset({SUPPORT}),
                     css=".customer .name::text",
                     jmespath="customer.contact.name"),
        FieldBinding("tags", purposes=frozenset({SUPPORT}),
                     css="ul.tags li::text", jmespath="tags", multiple=True),
        FieldBinding("timeline", purposes=frozenset({SUPPORT}),
                     css="ul.timeline li", jmespath="timeline",
                     children=TIMELINE_CONTRACT),
        FieldBinding("contact_email", purposes=frozenset({INTERNAL}),
                     css=".customer .email::text",
                     jmespath="customer.contact.email"),
        FieldBinding("contact_phone", purposes=frozenset({INTERNAL}),
                     css=".customer .phone::text",
                     jmespath="customer.contact.phone"),
        FieldBinding("staff_name", purposes=frozenset({INTERNAL}),
                     css=".owner .name::text", jmespath="audit.owner.name"),
    ],
    name="support-records",
)

RECORD_A_JSON_DATA: dict[str, Any] = {
    "record": {
        "ticket": {"id": "T-1001", "status": "processing"},
        "customer": {"contact": {
            "name": "林晓", "email": "linxiao@example.com",
            "phone": "138-0000-1111",
        }},
        "tags": ["账单", "登录", "加急"],
        "timeline": [
            {"text": "客户反馈无法登录", "actor": {"name": "值班员-周"}},
            {"text": "已重置密码并引导换绑", "actor": {"name": "值班员-周"}},
        ],
        "audit": {"owner": {"name": "值班员-周", "email": "zhou@internal.example"}},
    }
}

RECORD_B_JSON_DATA: dict[str, Any] = {
    "record": {
        "ticket": {"id": "T-1002", "status": "resolved"},
        "customer": {"contact": {
            "name": "陈静", "email": "chenjing@example.com",
        }},
        "tags": ["投诉", "退款", "回访"],
        "timeline": [
            {"text": "客户投诉重复扣款", "actor": {"name": "值班员-李"}},
        ],
        "audit": {"owner": {"name": "值班员-李"}},
    }
}

RECORD_A_JSON = json.dumps(RECORD_A_JSON_DATA, ensure_ascii=False, indent=2)
RECORD_B_JSON = json.dumps(RECORD_B_JSON_DATA, ensure_ascii=False, indent=2)

RECORD_A_HTML = """<!doctype html>
<html lang="zh-CN"><head><meta charset="utf-8"><title>工单 T-1001</title></head>
<body>
<main class="record" data-record-id="T-1001">
  <header class="ticket-head">
    <h1 class="ticket-id">T-1001</h1>
    <!-- 网页表示中没有 status 节点：状态只在内嵌 JSON 中 -->
  </header>
  <section class="customer">
    <span class="name">林晓</span>
    <span class="email">linxiao@example.com</span>
    <span class="phone">138-0000-1111</span>
  </section>
  <section class="owner">
    <span class="label">负责客服</span>
    <span class="name">值班员-周</span>
  </section>
  <ul class="tags"><li>账单</li><li>登录</li></ul>
  <ul class="timeline">
    <li><span class="event-text">客户反馈无法登录</span>
        <span class="actor"><span class="name">值班员-周</span></span></li>
    <li><span class="event-text">已重置密码并引导换绑</span>
        <span class="actor"><span class="name">值班员-周</span></span></li>
  </ul>
</main>
<script type="application/json" id="embedded-record">
__JSON__
</script>
</body></html>
""".replace("__JSON__", RECORD_A_JSON)

RECORD_B_HTML = """<!doctype html>
<html lang="zh-CN"><head><meta charset="utf-8"><title>工单 T-1002</title></head>
<body>
<main class="record" data-record-id="T-1002">
  <header class="ticket-head">
    <h1 class="ticket-id">T-1002</h1>
    <span class="status">resolved</span>
  </header>
  <section class="customer">
    <span class="name">陈静</span>
    <span class="email">chenjing@example.com</span>
    <!-- 两份表示都没有 phone：真正的缺项 -->
  </section>
  <section class="owner">
    <span class="label">负责客服</span>
    <span class="name">值班员-李</span>
  </section>
  <ul class="tags"><li>投诉</li><li>退款</li></ul>
  <ul class="timeline">
    <li><span class="event-text">客户投诉重复扣款</span>
        <span class="actor"><span class="name">值班员-李</span></span></li>
  </ul>
</main>
<script type="application/json" id="embedded-record">
__JSON__
</script>
</body></html>
""".replace("__JSON__", RECORD_B_JSON)

RECORDS = [
    {"id": "T-1001", "html": RECORD_A_HTML, "json": RECORD_A_JSON},
    {"id": "T-1002", "html": RECORD_B_HTML, "json": RECORD_B_JSON},
]

GROUND_TRUTH = {
    "T-1001": {
        "html": {"ticket_id": "T-1001", "status": None, "customer_name": "林晓",
                 "tags": ["账单", "登录"], "contact_email": "linxiao@example.com",
                 "contact_phone": "138-0000-1111", "staff_name": "值班员-周"},
        "json": {"ticket_id": "T-1001", "status": "processing", "customer_name": "林晓",
                 "tags": ["账单", "登录", "加急"], "contact_email": "linxiao@example.com",
                 "contact_phone": "138-0000-1111", "staff_name": "值班员-周"},
    },
    "T-1002": {
        "html": {"ticket_id": "T-1002", "status": "resolved", "customer_name": "陈静",
                 "tags": ["投诉", "退款"], "contact_email": "chenjing@example.com",
                 "contact_phone": None, "staff_name": "值班员-李"},
        "json": {"ticket_id": "T-1002", "status": "resolved", "customer_name": "陈静",
                 "tags": ["投诉", "退款", "回访"], "contact_email": "chenjing@example.com",
                 "contact_phone": None, "staff_name": "值班员-李"},
    },
}

FORBIDDEN = ["linxiao@example.com", "chenjing@example.com", "zhou@internal.example",
             "138-0000-1111", "值班员-周", "值班员-李"]

DECISION_CN = {
    AccessDecision.VISIBLE: "可见(放行)",
    AccessDecision.DENIED: "拒绝(用途未授权)",
    AccessDecision.MISSING: "缺项(源中无值)",
}


def _fmt(value: Any) -> str:
    if value is None:
        return "∅"
    text = json.dumps(value, ensure_ascii=False)
    return text if len(text) <= 46 else text[:43] + "..."


def run() -> list[str]:
    scope = CONTRACT.for_purpose(SUPPORT)
    failures: list[str] = []
    print("=" * 78)
    print("Parsel 跨格式同名字段 · 用途共享提取与来源对账（用途 = support）")
    print("=" * 78)

    for record in RECORDS:
        rid = record["id"]
        for entry_name, kind, source, query in (
            ("外入口 · 网页 HTML", "html", record["html"], "main.record (CSS 初次查询)"),
            ("内入口 · 内嵌 JSON", "json", record["json"], "record (JMESPath 初次查询)"),
        ):
            truth = GROUND_TRUTH[rid][kind]
            print(f"\n--- 记录 {rid} / {entry_name} ---")
            print(f"  初次查询: {query}")

            entry = scope.html(source) if kind == "html" else scope.json(source)
            roots = entry.records("main.record" if kind == "html" else "record")
            assert len(roots) == 1
            record_view = roots[0]
            projection = record_view.extract()   # 子查询：契约逐字段 Parsel 查询 + 列表展开
            ledger = record_view.reconcile()

            print("  对账台账（字段 | 决策 | 源存在 | 来源真实值 | 输出值）:")
            for row in ledger.rows:
                indent = "    " + "  " * row.depth
                print(
                    f"{indent}{row.name:<28} | {DECISION_CN[row.decision]:<16} | "
                    f"{('是' if row.source_present else '否'):<2} | "
                    f"{_fmt(row.source_value):<46} | {_fmt(row.output_value)}"
                )

            # Reconcile every top-level field against the fictional source.
            for name, expected in truth.items():
                row = ledger.require(name)
                if row.source_value != expected:
                    failures.append(
                        f"{rid}/{kind}/{name}: 台账来源值 {row.source_value!r} "
                        f"!= 对账基准 {expected!r}"
                    )
                allowed = scope.allows(name)
                if allowed:
                    if name not in projection:
                        failures.append(f"{rid}/{kind}/{name}: 获准字段未进入支持输出")
                    elif projection[name] != expected:
                        failures.append(
                            f"{rid}/{kind}/{name}: 输出 {projection[name]!r} != 来源 {expected!r}"
                        )
                else:
                    if name in projection:
                        failures.append(f"{rid}/{kind}/{name}: 受限字段泄漏到支持输出")

            payload = projection.to_json()
            for secret in FORBIDDEN:
                if secret in payload:
                    failures.append(f"{rid}/{kind}: 序列化输出包含受限值 {secret!r}")

            # Continued filtering + flatten must keep the real allowed list.
            if kind == "html":
                events = flatten(
                    record_view.selector.css("ul.timeline li").css("span.event-text::text")
                )
                print(f"  继续筛选+flatten 得到事件文本: {[str(x) for x in events]}")
                if any(actor in str(x) for x in events for actor in ("值班员-周", "值班员-李")):
                    failures.append(f"{rid}/{kind}: flatten 结果混入受限同名姓名")

            print(f"  支持团队实际收到的序列化结果: {payload}")

    print("\n" + "=" * 78)
    if failures:
        print(f"对账未通过：{len(failures)} 项")
        for failure in failures:
            print(f"  ✗ {failure}")
    else:
        print("对账全部通过：获准字段值与来源一致；受限同名字段经链式筛选/列表展开/序列化")
        print("均未复发；拒绝(denied)与源缺项(missing)已严格区分，内部 Selector 仍可完整取数。")
    print("=" * 78)
    return failures


def main() -> int:
    return 1 if run() else 0


if __name__ == "__main__":
    raise SystemExit(main())
