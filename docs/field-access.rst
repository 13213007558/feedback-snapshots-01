.. _topics-field-access:

==============================
Purpose-scoped field sharing
==============================

When collected records are available both as HTML pages and as JSON embedded in
those pages, the same canonical field name can live at different levels in the
two representations (for example the customer ``name`` is
``.customer .name`` in the page but ``customer.contact.name`` in the embedded
JSON).  A support team may only read the fields released for their *purpose*.

:mod:`parsel.access` provides an explicit, shared way to declare that boundary
once and use it from both extraction entries:

* :class:`~parsel.access.FieldContract` is the single shared declaration of
  canonical fields, the purposes that may read each field, and the
  format-specific query that reaches it (CSS/XPath for HTML, JMESPath for JSON).
* :meth:`FieldContract.for_purpose` returns a
  :class:`~parsel.access.PurposeScope` -- the explicit sharing handle.  One
  scope is handed to both the outer HTML entry and the inner JSON entry.
* The scope is attached to the root :class:`~parsel.Selector` and inherited by
  reference by every child selector Parsel builds while filtering, expanding
  lists and chaining sub-queries (``Selector.access_scope``).
* :class:`~parsel.access.RecordProjection` is the support-facing payload: a
  plain ``dict`` of the **real** extracted values containing only released
  fields, so ``getall()``/``flatten`` expansion and ``json.dumps`` keep
  working on genuine results.
* :class:`~parsel.access.Reconciliation` is the internal source-vs-output
  ledger.  Every declared field is classified as ``visible``, ``denied``
  (present in the source but not released for the purpose) or ``missing``
  (released but absent from that representation), with the source value kept
  as audit evidence.  A withheld field is therefore never reported as a source
  absence.
* The underlying Parsel selector remains fully available as
  :attr:`ScopedRecord.selector` (alias ``raw``); the scope is metadata and never
  changes ordinary selector behavior.

Example
=======

The following block is executable and is checked by the documentation test
suite:

.. code-block:: python

    import json

    from parsel import AccessDecision, FieldBinding, FieldContract

    contract = FieldContract([
        FieldBinding("ticket_id", purposes={"support", "internal"},
                     css=".ticket-id::text", jmespath="ticket.id"),
        FieldBinding("customer_name", purposes={"support"},
                     css=".customer .name::text",
                     jmespath="customer.contact.name"),
        FieldBinding("staff_name", purposes={"internal"},
                     css=".owner .name::text", jmespath="audit.owner.name"),
        FieldBinding("tags", purposes={"support"},
                     css="ul.tags li::text", jmespath="tags", multiple=True),
    ])
    scope = contract.for_purpose("support")

    html_text = """
    <main class="record">
      <h1 class="ticket-id">T-1</h1>
      <div class="customer"><span class="name">林晓</span></div>
      <div class="owner"><span class="name">值班员-周</span></div>
      <ul class="tags"><li>账单</li><li>登录</li></ul>
    </main>
    """
    embedded_json = json.dumps({
        "record": {
            "ticket": {"id": "T-1"},
            "customer": {"contact": {"name": "林晓"}},
            "tags": ["账单", "登录", "加急"],
            "audit": {"owner": {"name": "值班员-周"}},
        }
    }, ensure_ascii=False)

    # Outer entry: the web page. Initial query selects record roots;
    # extract() runs the contract sub-queries and expands the tag list.
    page = scope.html(html_text)
    records = page.records("main.record")
    projection = records[0].extract()
    assert projection["ticket_id"] == "T-1"
    assert projection["customer_name"] == "林晓"
    assert projection["tags"] == ["账单", "登录"]
    assert "staff_name" not in projection
    assert "值班员-周" not in projection.to_json(ensure_ascii=False)

    # Inner entry: the JSON embedded in the same page. The SAME scope is shared.
    embedded = scope.json(embedded_json)
    json_records = embedded.records("record")
    json_projection = json_records[0].extract()
    assert json_projection["tags"] == ["账单", "登录", "加急"]
    ledger = json_records[0].reconcile()
    staff = ledger.require("staff_name")
    assert staff.decision is AccessDecision.DENIED
    assert staff.source_present and staff.source_value == "值班员-周"

Lists of records are projected item by item through a nested contract via the
``children`` argument of :class:`~parsel.access.FieldBinding`; a denied same-name
field nested inside a list item stays out of every expanded projection while
its ``denied`` row keeps the source evidence in the ledger.

The complete two-record scenario (same-name fields at two levels, lists and
genuine missing items, both entries with an initial and a sub-query, full
reconciliation and leak checks) lives in
``tests/test_field_access.py`` and can be run as a report with
``python examples/field_access_reconcile.py``.
