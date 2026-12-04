"""CLI entry point and demo blueprint wiring."""

import json

from flask import Blueprint as FlaskBlueprint

from flask_smorest import Blueprint as SmorestBlueprint

from route_forensics.audit import DECLARATION_LOST, INTENTIONAL, UNMOUNTED
from route_forensics.cli import main
from route_forensics.demo_views import catalog_blp, draft_view, legacy_blp


def test_two_blueprints_are_of_distinct_kinds():
    assert isinstance(catalog_blp, SmorestBlueprint)
    assert isinstance(legacy_blp, FlaskBlueprint)
    assert not isinstance(legacy_blp, SmorestBlueprint)


def test_draft_view_is_never_registered(app):
    # The candidate exists in source but contributes no url map rule.
    endpoints = {rule.endpoint for rule in app.url_map.iter_rules()}
    assert not any(end.endswith("draft_view") for end in endpoints)
    assert callable(draft_view)


def test_cli_json_emits_all_rows(capsys):
    rc = main(["--json"])
    assert rc == 0
    payload = json.loads(capsys.readouterr().out)
    assert len(payload) == 11
    statuses = {row["status"] for row in payload}
    assert {INTENTIONAL, DECLARATION_LOST, UNMOUNTED}.issubset(statuses)


def test_cli_find_returns_nonzero_on_gaps(capsys):
    rc = main(["--find"])
    assert rc == 1
    assert "gap(s)" in capsys.readouterr().err


def test_cli_lookup_resolves_prefix_and_method_to_route(capsys):
    rc = main(["--lookup", "/legacy/ping:get"])
    assert rc == 0
    row = json.loads(capsys.readouterr().out)
    assert row["status"] == DECLARATION_LOST
    assert row["rule"] == "/legacy/ping"
    assert row["runtime_status"] == 200


def test_cli_lookup_unknown_prefix_returns_code_two(capsys):
    rc = main(["--lookup", "/nope:get"])
    assert rc == 2
    assert "No finding" in capsys.readouterr().err


def test_text_report_contains_table_and_verdict_sections(capsys):
    main([])
    out = capsys.readouterr().out
    assert "PREFIX/METHOD" in out
    assert "[intentional_omission]" in out
    assert "[declaration_lost]" in out
    assert "[unmounted]" in out
