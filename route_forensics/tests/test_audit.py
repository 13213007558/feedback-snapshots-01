"""Forensic reconciliation: routing table vs generated OpenAPI document."""

from route_forensics.audit import (
    DECLARATION_LOST,
    DOCUMENTED,
    INTENTIONAL,
    UNMOUNTED,
    flaskpath2openapi,
    summarize,
)
from route_forensics.demo_app import flaskpath2openapi as app_flaskpath2openapi


def test_flaskpath2openapi_matches_smorest_plugin():
    # The audit must use the exact same rule -> path conversion as smorest.
    assert flaskpath2openapi("/items/<int:item_id>") == "/items/{item_id}"
    assert flaskpath2openapi("/x/<foo:bar>") == "/x/{bar}"
    assert flaskpath2openapi == app_flaskpath2openapi


def test_summary_reports_each_category_once(findings):
    assert summarize(findings) == {
        DECLARATION_LOST: 2,
        DOCUMENTED: 7,
        INTENTIONAL: 1,
        UNMOUNTED: 1,
    }


def test_documented_operation_is_mounted_callable_and_in_spec(app, index):
    finding = index[("/public/items/", "get")]
    assert finding.status == DOCUMENTED
    assert finding.in_url_map is True
    assert finding.in_spec is True
    assert finding.runtime_status == 200
    assert finding.endpoint == "public.list_items"
    assert finding.rule == "/public/items/"
    assert finding.smorest_blueprint is True
    assert "view._apidoc present" in finding.doc_chain

    # Cross-check against the live generated document itself.
    spec = app.extensions["flask-smorest"]["apis"][""]["ext_obj"].spec.to_dict()
    assert "get" in spec["paths"]["/public/items/"]


def test_intentional_omission_hidden_on_one_prefix_only(app, index):
    internal = index[("/internal/items/{item_id}", "delete")]
    public = index[("/public/items/{item_id}", "delete")]

    # Internal occurrence: suppressed in doc but still really callable.
    assert internal.status == INTENTIONAL
    assert internal.in_url_map is True
    assert internal.in_spec is False
    assert internal.runtime_status == 200
    assert internal.approval_ticket == "SEC-187"
    assert internal.endpoint == "internal.item_detail"

    # Same view on the other prefix stays documented: nothing blanket-hidden.
    assert public.status == DOCUMENTED
    assert public.in_spec is True
    assert public.runtime_status == 200

    spec = app.extensions["flask-smorest"]["apis"][""]["ext_obj"].spec.to_dict()
    assert "delete" not in spec["paths"]["/internal/items/{item_id}"]
    assert "delete" in spec["paths"]["/public/items/{item_id}"]


def test_declaration_lost_routes_are_callable_but_undocumented(app, index):
    for key, endpoint in (
        (("/legacy/ping", "get"), "legacy.legacy_ping"),
        (("/legacy/echo", "post"), "legacy.legacy_echo"),
    ):
        finding = index[key]
        assert finding.status == DECLARATION_LOST
        assert finding.in_url_map is True
        assert finding.in_spec is False
        assert finding.runtime_status == 200
        assert finding.smorest_blueprint is False
        assert finding.approval_ticket is None
        assert "plain Flask route" in finding.doc_chain
        assert finding.endpoint == endpoint

    spec = app.extensions["flask-smorest"]["apis"][""]["ext_obj"].spec.to_dict()
    assert "/legacy/ping" not in spec["paths"]
    assert "/legacy/echo" not in spec["paths"]


def test_unmounted_candidate_has_no_rule_and_returns_404(index):
    finding = index[("/draft/items/", "post")]
    assert finding.status == UNMOUNTED
    assert finding.in_url_map is False
    assert finding.in_spec is False
    assert finding.rule is None
    assert finding.endpoint is None
    assert finding.runtime_status == 404
    assert finding.view_func == "route_forensics.demo_views.draft_view"
    assert finding.view_source is not None


def test_same_view_two_prefixes_resolve_to_distinct_real_routes(index):
    # The lookup key (prefix + method) must lead back to the concrete rule.
    public = index[("/public/items/{item_id}", "get")]
    internal = index[("/internal/items/{item_id}", "get")]
    assert public.rule == "/public/items/<int:item_id>"
    assert internal.rule == "/internal/items/<int:item_id>"
    assert public.endpoint != internal.endpoint
    # Both back the same underlying view function.
    assert public.view_func == internal.view_func


def test_parameterized_routes_are_probed_with_valid_arguments(index):
    # A working parameterized route must not be misreported as a 404.
    finding = index[("/public/items/{item_id}", "get")]
    assert finding.runtime_status == 200


def test_every_finding_carries_an_explanation(findings):
    for finding in findings:
        assert finding.to_dict()["explanation"].strip()
