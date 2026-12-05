"""Cross-format, purpose-scoped field sharing for the Parsel extraction flow.

This module is the executable acceptance scenario for the field-de-identification
task: two fictional support records exist both as an HTML page (outer entry)
and as JSON embedded in that page (inner entry).  Same-named raw fields live at
different levels in the two representations, some fields are missing, and one
of the same-name levels is forbidden for the support purpose.

For every record and every entry the flow performs one initial query (select
the record root) and one contract-driven sub-query (per-field Parsel queries,
including list expansion).  The final values are reconciled against the
fictional source of truth; an output gap is classified as ``denied`` (the
source holds the value but the purpose does not release it) or ``missing``
(the source representation really has no value at the bound path).
"""

from __future__ import annotations

import json
from typing import Any

import pytest

from parsel import (
    AccessDecision,
    FieldBinding,
    FieldContract,
    Selector,
)
from parsel.utils import flatten

SUPPORT = "support"
INTERNAL = "internal"

# ---------------------------------------------------------------------------
# Shared explicit contract: one specification used by BOTH entries.
# Canonical names are shared; each binding declares format-specific paths
# because the same raw field name sits at a different level per representation.
# ---------------------------------------------------------------------------

TIMELINE_CONTRACT = FieldContract(
    [
        FieldBinding(
            name="event_text",
            purposes=frozenset({SUPPORT}),
            css=".event-text::text",
            jmespath="text",
        ),
        FieldBinding(
            # Same raw label "name" as the customer field, but one level deeper
            # inside the event actor; internal staff identity only.
            name="actor_name",
            purposes=frozenset({INTERNAL}),
            css=".actor .name::text",
            jmespath="actor.name",
        ),
    ],
    name="timeline-items",
)

CONTRACT = FieldContract(
    [
        FieldBinding(
            name="ticket_id",
            purposes=frozenset({SUPPORT, INTERNAL}),
            css=".ticket-id::text",
            jmespath="ticket.id",
        ),
        FieldBinding(
            name="status",
            purposes=frozenset({SUPPORT, INTERNAL}),
            css=".status::text",
            jmespath="ticket.status",
        ),
        FieldBinding(
            name="customer_name",
            purposes=frozenset({SUPPORT}),
            css=".customer .name::text",
            jmespath="customer.contact.name",
        ),
        FieldBinding(
            name="tags",
            purposes=frozenset({SUPPORT}),
            css="ul.tags li::text",
            jmespath="tags",
            multiple=True,
        ),
        FieldBinding(
            name="timeline",
            purposes=frozenset({SUPPORT}),
            css="ul.timeline li",
            jmespath="timeline",
            children=TIMELINE_CONTRACT,
        ),
        FieldBinding(
            name="contact_email",
            purposes=frozenset({INTERNAL}),
            css=".customer .email::text",
            jmespath="customer.contact.email",
        ),
        FieldBinding(
            name="contact_phone",
            purposes=frozenset({INTERNAL}),
            css=".customer .phone::text",
            jmespath="customer.contact.phone",
        ),
        FieldBinding(
            name="staff_name",
            purposes=frozenset({INTERNAL}),
            css=".owner .name::text",
            jmespath="audit.owner.name",
        ),
    ],
    name="support-records",
)

# ---------------------------------------------------------------------------
# Two fictional records: source data for the embedded JSON representation.
# ---------------------------------------------------------------------------

RECORD_A_JSON_DATA: dict[str, Any] = {
    "record": {
        "ticket": {"id": "T-1001", "status": "processing"},
        "customer": {
            "contact": {
                "name": "林晓",
                "email": "linxiao@example.com",
                "phone": "138-0000-1111",
            }
        },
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
        "customer": {
            "contact": {
                "name": "陈静",
                "email": "chenjing@example.com",
                # Deliberately no phone key: a genuine source missing item.
            }
        },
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
<html lang="zh-CN">
<head><meta charset="utf-8"><title>工单 T-1001</title></head>
<body>
<main class="record" data-record-id="T-1001">
  <header class="ticket-head">
    <h1 class="ticket-id">T-1001</h1>
    <!-- This HTML representation has NO status node: status exists only in JSON. -->
  </header>
  <section class="customer">
    <h2>客户信息</h2>
    <span class="name">林晓</span>
    <span class="email">linxiao@example.com</span>
    <span class="phone">138-0000-1111</span>
  </section>
  <section class="owner">
    <span class="label">负责客服</span>
    <span class="name">值班员-周</span>
  </section>
  <section class="tags-wrap">
    <ul class="tags">
      <li>账单</li>
      <li>登录</li>
    </ul>
  </section>
  <section class="timeline-wrap">
    <ul class="timeline">
      <li>
        <span class="event-text">客户反馈无法登录</span>
        <span class="actor"><span class="name">值班员-周</span></span>
      </li>
      <li>
        <span class="event-text">已重置密码并引导换绑</span>
        <span class="actor"><span class="name">值班员-周</span></span>
      </li>
    </ul>
  </section>
</main>
<script type="application/json" id="embedded-record">
__EMBEDDED_JSON_A__
</script>
</body>
</html>
""".replace("__EMBEDDED_JSON_A__", RECORD_A_JSON)

RECORD_B_HTML = """<!doctype html>
<html lang="zh-CN">
<head><meta charset="utf-8"><title>工单 T-1002</title></head>
<body>
<main class="record" data-record-id="T-1002">
  <header class="ticket-head">
    <h1 class="ticket-id">T-1002</h1>
    <span class="status">resolved</span>
  </header>
  <section class="customer">
    <h2>客户信息</h2>
    <span class="name">陈静</span>
    <span class="email">chenjing@example.com</span>
    <!-- This page has no phone element either. -->
  </section>
  <section class="owner">
    <span class="label">负责客服</span>
    <span class="name">值班员-李</span>
  </section>
  <section class="tags-wrap">
    <ul class="tags">
      <li>投诉</li>
      <li>退款</li>
    </ul>
  </section>
  <section class="timeline-wrap">
    <ul class="timeline">
      <li>
        <span class="event-text">客户投诉重复扣款</span>
        <span class="actor"><span class="name">值班员-李</span></span>
      </li>
    </ul>
  </section>
</main>
<script type="application/json" id="embedded-record">
__EMBEDDED_JSON_B__
</script>
</body>
</html>
""".replace("__EMBEDDED_JSON_B__", RECORD_B_JSON)

RECORDS = [
    {"id": "T-1001", "html": RECORD_A_HTML, "json": RECORD_A_JSON,
     "json_data": RECORD_A_JSON_DATA},
    {"id": "T-1002", "html": RECORD_B_HTML, "json": RECORD_B_JSON,
     "json_data": RECORD_B_JSON_DATA},
]

# Fictional ground truth used to reconcile the final extracted values with the
# source. ``None`` means the field is genuinely absent from that representation.
GROUND_TRUTH: dict[str, dict[str, dict[str, Any]]] = {
    "T-1001": {
        "html": {
            "ticket_id": "T-1001",
            "status": None,
            "customer_name": "林晓",
            "tags": ["账单", "登录"],
            "contact_email": "linxiao@example.com",
            "contact_phone": "138-0000-1111",
            "staff_name": "值班员-周",
        },
        "json": {
            "ticket_id": "T-1001",
            "status": "processing",
            "customer_name": "林晓",
            "tags": ["账单", "登录", "加急"],
            "contact_email": "linxiao@example.com",
            "contact_phone": "138-0000-1111",
            "staff_name": "值班员-周",
        },
    },
    "T-1002": {
        "html": {
            "ticket_id": "T-1002",
            "status": "resolved",
            "customer_name": "陈静",
            "tags": ["投诉", "退款"],
            "contact_email": "chenjing@example.com",
            "contact_phone": None,
            "staff_name": "值班员-李",
        },
        "json": {
            "ticket_id": "T-1002",
            "status": "resolved",
            "customer_name": "陈静",
            "tags": ["投诉", "退款", "回访"],
            "contact_email": "chenjing@example.com",
            "contact_phone": None,
            "staff_name": "值班员-李",
        },
    },
}

TIMELINE_TRUTH: dict[str, dict[str, list[tuple[str, str]]]] = {
    "T-1001": {
        "html": [("客户反馈无法登录", "值班员-周"),
                 ("已重置密码并引导换绑", "值班员-周")],
        "json": [("客户反馈无法登录", "值班员-周"),
                 ("已重置密码并引导换绑", "值班员-周")],
    },
    "T-1002": {
        "html": [("客户投诉重复扣款", "值班员-李")],
        "json": [("客户投诉重复扣款", "值班员-李")],
    },
}

# Values that must never reach the support-facing channel.
FORBIDDEN_VALUES = [
    "linxiao@example.com",
    "chenjing@example.com",
    "zhou@internal.example",
    "138-0000-1111",
    "值班员-周",
    "值班员-李",
]


@pytest.fixture
def support_scope():
    """One explicit shared scope, used by both entries of every record."""
    return CONTRACT.for_purpose(SUPPORT)


def _run_entry(scope, *, html: str | None = None, json_text: str | None = None):
    """Perform the initial query and contract sub-queries for one entry."""
    if html is not None:
        entry = scope.html(html)  # outer entry: web page
        roots = entry.records("main.record")  # initial query (CSS)
        assert entry.format == "html"
    else:
        assert json_text is not None
        entry = scope.json(json_text)  # inner entry: embedded JSON
        roots = entry.records("record")  # initial query (JMESPath)
        assert entry.format == "json"
    assert len(roots) == 1
    record = roots[0]
    projection = record.extract()  # sub-queries through the shared contract
    ledger = record.reconcile()
    return entry, record, projection, ledger


# ---------------------------------------------------------------------------
# Sharing mechanics
# ---------------------------------------------------------------------------

def test_one_scope_is_shared_by_both_entries_and_propagates_to_selectors(
    support_scope,
):
    html_entry = support_scope.html(RECORD_A_HTML)
    json_entry = support_scope.json(RECORD_A_JSON)

    assert html_entry.scope is support_scope
    assert json_entry.scope is support_scope
    assert html_entry.root.access_scope is support_scope
    assert json_entry.root.access_scope is support_scope

    html_roots = html_entry.records("main.record")
    json_roots = json_entry.records("record")
    assert html_roots[0].selector.access_scope is support_scope
    assert json_roots[0].selector.access_scope is support_scope

    # Continued filtering builds child selectors that inherit the same scope
    # by identity, through CSS -> XPath wrapping and through JMESPath.
    tag_nodes = html_roots[0].selector.css("ul.tags li::text")
    assert tag_nodes[0].access_scope is support_scope
    deep = html_roots[0].selector.css("ul.tags").xpath("./li/text()")
    assert deep[0].access_scope is support_scope
    json_names = json_roots[0].selector.jmespath("customer.contact.name")
    assert json_names[0].access_scope is support_scope
    sliced = tag_nodes[:1]
    assert sliced[0].access_scope is support_scope

    # Ordinary Parsel selectors keep the default (None) scope and full power.
    assert Selector(text="<html><p>x</p></html>").access_scope is None


def test_contract_rejects_invalid_bindings():
    with pytest.raises(ValueError, match="non-empty"):
        FieldBinding(name="", purposes=frozenset({SUPPORT}), css=".x")
    with pytest.raises(ValueError, match="both css and xpath"):
        FieldBinding(name="x", purposes=frozenset({SUPPORT}), css=".a", xpath=".//b")
    with pytest.raises(ValueError, match="needs a css/xpath/jmespath"):
        FieldBinding(name="x", purposes=frozenset({SUPPORT}))
    with pytest.raises(ValueError, match="Duplicate"):
        FieldContract([
            FieldBinding("a", purposes=frozenset({SUPPORT}), css=".a"),
            FieldBinding("a", purposes=frozenset({SUPPORT}), css=".b"),
        ])
    with pytest.raises(ValueError, match="non-empty"):
        CONTRACT.for_purpose("")


def test_scope_can_bind_an_existing_selector(support_scope):
    # The shared scope can be attached to a selector produced by any Parsel flow.
    page = Selector(text=RECORD_A_HTML, type="html")
    record_root = page.css("main.record")[0]
    bound = support_scope.bind(record_root, record_id="T-1001")
    assert bound.selector is record_root
    assert record_root.access_scope is support_scope
    projection = bound.extract(names=["ticket_id", "customer_name", "staff_name"])
    assert projection["ticket_id"] == "T-1001"
    assert projection["customer_name"] == "林晓"
    assert "staff_name" not in projection
    assert projection.view("staff_name").decision is AccessDecision.DENIED

    json_root = Selector(text=RECORD_A_JSON, type="json").jmespath("record")[0]
    json_bound = support_scope.bind(json_root)
    assert json_bound.format == "json"
    assert json_bound.extract(names=["ticket_id"])["ticket_id"] == "T-1001"


# ---------------------------------------------------------------------------
# The two records x two entries matrix: initial query + sub-query + reconcile
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("record", RECORDS, ids=[r["id"] for r in RECORDS])
def test_outer_html_entry_values_reconcile_to_source(support_scope, record):
    entry, scoped, projection, ledger = _run_entry(
        support_scope, html=record["html"]
    )
    truth = GROUND_TRUTH[record["id"]]["html"]

    # The embedded JSON script is exactly the inner-entry payload.
    embedded = Selector(record["html"]).css("script#embedded-record::text").get()
    assert json.loads(embedded) == record["json_data"]

    for name, expected in truth.items():
        row = ledger.get(name)
        assert row is not None, f"{record['id']} html ledger missing {name}"
        assert row.format == "html"
        # Reconciliation reads the real source value through the same Parsel path.
        assert row.source_value == expected, (
            f"{record['id']} html {name}: ledger source {row.source_value!r} "
            f"!= ground truth {expected!r}"
        )
        assert row.source_present is (expected is not None)

        view = projection.view(name) if name in projection.views_names() else None
        if support_scope.allows(name):
            assert name in projection
            assert projection[name] == expected
            if expected is None:
                assert view is not None and view.decision is AccessDecision.MISSING
                assert row.decision is AccessDecision.MISSING
            else:
                assert view is not None and view.decision is AccessDecision.VISIBLE
                assert row.decision is AccessDecision.VISIBLE
                assert row.output_value == expected
        else:
            # Denied fields never enter the support projection or its JSON.
            assert name not in projection
            assert view is None or view.decision is AccessDecision.DENIED
            assert row.decision is AccessDecision.DENIED
            assert row.output_value is None

    # List expansion through getall returns the real HTML list values.
    assert projection["tags"] == truth["tags"]
    assert scoped.selector.css("ul.tags li::text").getall() == truth["tags"]


@pytest.mark.parametrize("record", RECORDS, ids=[r["id"] for r in RECORDS])
def test_inner_json_entry_values_reconcile_to_source(support_scope, record):
    entry, scoped, projection, ledger = _run_entry(
        support_scope, json_text=record["json"]
    )
    truth = GROUND_TRUTH[record["id"]]["json"]

    for name, expected in truth.items():
        row = ledger.get(name)
        assert row is not None, f"{record['id']} json ledger missing {name}"
        assert row.format == "json"
        assert row.source_value == expected, (
            f"{record['id']} json {name}: ledger source {row.source_value!r} "
            f"!= ground truth {expected!r}"
        )
        assert row.source_present is (expected is not None)

        if support_scope.allows(name):
            assert name in projection
            assert projection[name] == expected
            if expected is None:
                assert projection.view(name).decision is AccessDecision.MISSING
                assert row.decision is AccessDecision.MISSING
            else:
                assert projection.view(name).decision is AccessDecision.VISIBLE
                assert row.decision is AccessDecision.VISIBLE
        else:
            assert name not in projection
            assert projection.view(name).decision is AccessDecision.DENIED
            assert row.decision is AccessDecision.DENIED

    assert projection["tags"] == truth["tags"]
    # JMESPath sub-query expansion is the same real list.
    assert scoped.selector.jmespath("tags").getall() == truth["tags"]


@pytest.mark.parametrize("record", RECORDS, ids=[r["id"] for r in RECORDS])
@pytest.mark.parametrize("entry_kind", ["html", "json"])
def test_same_name_two_levels_denied_field_does_not_reappear_after_list_expansion(
    support_scope, record, entry_kind
):
    _, scoped, projection, ledger = _run_entry(
        support_scope,
        html=record["html"] if entry_kind == "html" else None,
        json_text=record["json"] if entry_kind == "json" else None,
    )

    timeline_truth = TIMELINE_TRUTH[record["id"]][entry_kind]

    # The allowed timeline list is expanded item by item through the child
    # contract: each item keeps only event_text; the same-raw-name actor_name
    # at the deeper level is denied and must not be re-exposed.
    timeline = projection["timeline"]
    assert isinstance(timeline, list) and len(timeline) == len(timeline_truth)
    for item_projection, (event_text, actor_name) in zip(timeline, timeline_truth):
        assert set(item_projection) == {"event_text"}
        assert item_projection["event_text"] == event_text
        assert actor_name not in json.dumps(item_projection, ensure_ascii=False)

    # The nested denied rows exist in the internal ledger WITH source evidence.
    for index, (_event_text, actor_name) in enumerate(timeline_truth):
        row = ledger.get(f"timeline[{index}].actor_name")
        assert row is not None
        assert row.decision is AccessDecision.DENIED
        assert row.source_present is True
        assert row.source_value == actor_name
        assert row.output_value is None
        event_row = ledger.get(f"timeline[{index}].event_text")
        assert event_row.decision is AccessDecision.VISIBLE
        assert event_row.source_value == _event_text

    # The sibling same-name field at the record/owner level is denied too,
    # and the ledger proves the source actually held it (not "missing").
    staff_row = ledger.require("staff_name")
    assert staff_row.decision is AccessDecision.DENIED
    assert staff_row.source_present is True
    assert staff_row.source_value == GROUND_TRUTH[record["id"]][entry_kind]["staff_name"]

    # Flattening Parsel lists from continued filtering yields the allowed
    # event texts only when projected through the contract; raw Parsel stays
    # fully usable for the internal channel (see the next test).
    if entry_kind == "html":
        flattened = flatten(
            scoped.selector.css("ul.timeline li").css("span.event-text::text")
        )
        assert [str(x) for x in flattened] == [text for text, _ in timeline_truth]

    # Serialization of the support payload never contains any forbidden value,
    # including the denied same-name staff labels and contact PII.
    payload = projection.to_json()
    for secret in FORBIDDEN_VALUES:
        assert secret not in payload, f"forbidden value {secret!r} leaked in payload"
    assert json.loads(payload)["ticket_id"] == record["id"]


def test_denied_is_not_confused_with_missing_across_representations(support_scope):
    # Record A: status is released but absent from the HTML representation,
    # while the JSON representation carries it.
    _, _, html_projection, html_ledger = _run_entry(
        support_scope, html=RECORD_A_HTML
    )
    _, _, json_projection, json_ledger = _run_entry(
        support_scope, json_text=RECORD_A_JSON
    )
    assert html_ledger.require("status").decision is AccessDecision.MISSING
    assert html_ledger.require("status").source_present is False
    assert html_projection["status"] is None
    assert html_projection.view("status").decision is AccessDecision.MISSING
    assert json_ledger.require("status").decision is AccessDecision.VISIBLE
    assert json_projection["status"] == "processing"

    # Record B phone is internal-only AND genuinely absent in both reps:
    # the decision stays DENIED (policy), while source_present is False.
    _, _, _, b_html_ledger = _run_entry(support_scope, html=RECORD_B_HTML)
    _, _, _, b_json_ledger = _run_entry(support_scope, json_text=RECORD_B_JSON)
    for ledger in (b_html_ledger, b_json_ledger):
        phone = ledger.require("contact_phone")
        assert phone.decision is AccessDecision.DENIED
        assert phone.source_present is False
        assert phone.source_value is None

    # The denied staff name in record B is present in every source: the
    # counterexample -- output lacks it, but the source does not.
    for ledger in (b_html_ledger, b_json_ledger):
        staff = ledger.require("staff_name")
        assert staff.decision is AccessDecision.DENIED
        assert staff.source_present is True
        assert staff.source_value == "值班员-李"


def test_internal_selectors_remain_fully_usable_under_the_shared_scope(
    support_scope,
):
    _, scoped, projection, _ = _run_entry(support_scope, html=RECORD_A_HTML)

    # The support projection withholds the owner-level same-name field...
    assert "staff_name" not in projection
    # ...but the internal Parsel selector behind the record still extracts it
    # with every original method available.
    assert scoped.selector.css(".owner .name::text").get() == "值班员-周"
    assert scoped.raw.xpath(
        ".//section[@class='owner']/span[@class='name']/text()"
    ).get() == "值班员-周"
    assert scoped.selector.css(".customer .email::text").get() == (
        "linxiao@example.com"
    )

    # A brand-new ordinary Selector over the same page has no scope and full
    # access; the protection boundary is the shared flow, not Parsel itself.
    raw_page = Selector(text=RECORD_A_HTML)
    assert raw_page.css(".owner .name::text").getall() == ["值班员-周"]
    assert raw_page.jmespath is not None  # JSON entry point stays part of API


def test_reconciliation_audit_table_is_json_safe(support_scope):
    _, _, _, ledger = _run_entry(support_scope, json_text=RECORD_A_JSON)
    table = ledger.audit_table()
    assert len(table) == len(ledger.rows)
    encoded = json.dumps(table, ensure_ascii=False)
    assert "staff_name" in encoded
    denied = ledger.by_decision(AccessDecision.DENIED)
    denied_names = {row.name for row in denied}
    assert {"contact_email", "contact_phone", "staff_name",
            "timeline[0].actor_name", "timeline[1].actor_name"} <= denied_names
    assert ledger.denied_source_values()["staff_name"] == "值班员-周"
