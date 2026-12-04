"""Acceptance tests for the redacted OpenAPI Core Flask ticket flow.

These tests drive the real Flask test client and inspect both the client
response bytes and the shared ticket JSONL output.  They verify:

* the three required failures (JSON deserialization, form oneOf branch
  validation, response validation) with fictional values;
* the public envelope and ticket record use exactly the field whitelist
  (stage, media type, field/schema paths, error types);
* fictional values and exception text never reach public bytes;
* internal diagnostics still retain the raw exception chains and values;
* public-first and diagnostic-first emission orders both work and produce
  identical public projections;
* ordinary valid JSON/form follow-up requests are handled per media type.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest
from openapi_spec_validator import validate as validate_openapi_spec

from support_desk import scenarios as S
from support_desk.app import create_app
from support_desk.contract import load_contract_dict
from support_desk.redaction import collect_jsonschema_errors
from support_desk.redaction import iter_exception_chain
from support_desk.redaction import public_bytes_are_clean
from support_desk.redaction import validate_public_envelope
from support_desk.sinks import EmissionOrder

pytestmark = pytest.mark.filterwarnings("ignore")


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _pipeline(app: Any):
    return app.extensions["support_pipeline"]


def _find(envelope: dict[str, Any], **match: str) -> dict[str, Any] | None:
    for finding in envelope["error"]["findings"]:
        if all(finding.get(key) == value for key, value in match.items()):
            return finding
    return None


def _chain_names(diagnostic: Any) -> list[str]:
    names: list[str] = []
    for error in diagnostic.errors:
        names.extend(type(chain_error).__name__
                     for chain_error in iter_exception_chain(error))
    return names


def _assert_public_projection_clean(
    response: Any,
    ticket_line: bytes,
    scenario: S.Scenario,
    pipeline: Any,
    incident_id: str,
    expected_order: list[str],
) -> dict[str, Any]:
    """Shared byte/whitelist/order assertions for one failed scenario."""
    envelope = response.get_json()
    assert isinstance(envelope, dict)

    # Strict field whitelist on the parsed structure.
    assert validate_public_envelope(envelope) == []

    # The client sees the same canonical bytes as the ticket record.
    assert response.data == ticket_line.rstrip(b"\n")

    # No fictional input/internal value and no generic exception text in
    # either public byte stream.
    assert public_bytes_are_clean(response.data, scenario.markers) == []
    assert public_bytes_are_clean(ticket_line, scenario.markers) == []
    for fragment in S.LEAKY_TEXT_FRAGMENTS:
        assert fragment.encode() not in response.data, fragment
        assert fragment.encode() not in ticket_line, fragment

    # Emission ordering recorded by the shared journal.
    assert pipeline.journal.kinds_for_incident(incident_id) == expected_order
    return envelope


# ---------------------------------------------------------------------------
# Contract sanity
# ---------------------------------------------------------------------------


def test_contract_document_is_valid_openapi() -> None:
    spec = load_contract_dict()
    validate_openapi_spec(spec)
    assert "/v1/support-tickets" in spec["paths"]
    assert (
        "application/json"
        in spec["paths"]["/v1/support-tickets"]["post"]["requestBody"][
            "content"
        ]
    )
    assert (
        "application/x-www-form-urlencoded"
        in spec["paths"]["/v1/support-tickets"]["post"]["requestBody"][
            "content"
        ]
    )


# ---------------------------------------------------------------------------
# Scenario 1: ordinary JSON request that never finishes deserialization
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "order,expected_kinds",
    [
        (EmissionOrder.PUBLIC_FIRST, ["public_ticket", "internal_diagnostic"]),
        (EmissionOrder.DIAGNOSTIC_FIRST, ["internal_diagnostic", "public_ticket"]),
    ],
    ids=["public-first", "diagnostic-first"],
)
def test_json_deserialization_failure_is_redacted(
    tmp_path: Path, order: EmissionOrder, expected_kinds: list[str]
) -> None:
    ticket_path = tmp_path / "tickets.jsonl"
    app = create_app(ticket_path=ticket_path, emission_order=order)
    pipeline = _pipeline(app)
    client = app.test_client()

    response = S.send_json_deserialization_failure(client)
    incident_id = response.headers["X-Support-Incident-Id"]

    assert response.status_code == 400
    assert response.headers["Content-Type"].startswith("application/json")
    assert ticket_path.read_bytes() == pipeline.tickets.raw_lines[0]

    envelope = _assert_public_projection_clean(
        response,
        pipeline.tickets.raw_lines[0],
        S.FAILURE_SCENARIOS[0],
        pipeline,
        incident_id,
        expected_kinds,
    )

    error = envelope["error"]
    assert error["stage"] == "request_deserialization"
    assert error["media_type"] == "application/json"
    assert error["error_type"] == "MediaTypeDeserializeError"
    finding = _find(envelope, error_type="MediaTypeDeserializeError")
    assert finding is not None
    assert finding["path"] == ""
    assert finding["schema_path"] == "/components/schemas/JsonTicketInput"
    assert finding["branch"] == ""

    # The ticket JSONL is one line carrying exactly the same envelope.
    lines = ticket_path.read_text(encoding="utf-8").splitlines()
    assert len(lines) == 1
    assert json.loads(lines[0]) == envelope

    # Internal diagnostics still see the raw exception chain and values.
    diagnostic = pipeline.diagnostics.records[0]
    chain_names = _chain_names(diagnostic)
    assert "RequestBodyValidationError" in chain_names
    assert "MediaTypeDeserializeError" in chain_names
    assert "JSONDecodeError" in chain_names
    decode_error = next(
        exc
        for record in diagnostic.errors
        for exc in iter_exception_chain(record)
        if type(exc).__name__ == "MediaTypeDeserializeError"
    )
    assert S.JSON_RAW_MARKER.encode() in decode_error.value
    json_error = next(
        exc
        for record in diagnostic.errors
        for exc in iter_exception_chain(record)
        if type(exc).__name__ == "JSONDecodeError"
    )
    assert S.JSON_NOTE_MARKER in json_error.doc
    assert S.JSON_RAW_MARKER in diagnostic.traceback_text


# ---------------------------------------------------------------------------
# Scenario 2: form request failing inside a composed oneOf branch
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "order,expected_kinds",
    [
        (EmissionOrder.PUBLIC_FIRST, ["public_ticket", "internal_diagnostic"]),
        (EmissionOrder.DIAGNOSTIC_FIRST, ["internal_diagnostic", "public_ticket"]),
    ],
    ids=["public-first", "diagnostic-first"],
)
def test_form_oneof_branch_failure_reports_reviewable_path(
    tmp_path: Path, order: EmissionOrder, expected_kinds: list[str]
) -> None:
    ticket_path = tmp_path / "tickets.jsonl"
    app = create_app(ticket_path=ticket_path, emission_order=order)
    pipeline = _pipeline(app)
    client = app.test_client()

    response = S.send_form_branch_validation_failure(client)
    incident_id = response.headers["X-Support-Incident-Id"]

    assert response.status_code == 400
    assert response.headers["Content-Type"].startswith("application/json")

    envelope = _assert_public_projection_clean(
        response,
        pipeline.tickets.raw_lines[0],
        S.FAILURE_SCENARIOS[1],
        pipeline,
        incident_id,
        expected_kinds,
    )

    error = envelope["error"]
    assert error["stage"] == "request_schema_validation"
    assert error["media_type"] == "application/x-www-form-urlencoded"
    assert error["error_type"] == "InvalidRequestBody"

    branch_finding = _find(
        envelope, path="/contact_email", error_type="pattern"
    )
    assert branch_finding is not None
    assert branch_finding["branch"] == "oneOf/0"
    assert branch_finding["branch_title"] == "EmailIntake"
    assert (
        branch_finding["schema_path"]
        == "/components/schemas/FormTicketInput/oneOf/0/properties/"
        "contact_email/pattern"
    )

    root_composition = _find(envelope, error_type="oneOf")
    assert root_composition is not None
    assert root_composition["schema_path"] == (
        "/components/schemas/FormTicketInput/oneOf"
    )

    phone_branch = _find(envelope, path="/channel", error_type="enum")
    assert phone_branch is not None
    assert phone_branch["branch"] == "oneOf/1"
    assert phone_branch["branch_title"] == "PhoneIntake"

    # Internal diagnostics retain the raw nested jsonschema error whose
    # instance/message carries the fictional branch value.
    diagnostic = pipeline.diagnostics.records[0]
    chain_names = _chain_names(diagnostic)
    assert "InvalidRequestBody" in chain_names
    assert "InvalidSchemaValue" in chain_names
    js_errors = list(collect_jsonschema_errors(diagnostic.errors))
    pattern_errors = [
        error
        for error in js_errors
        if getattr(error, "validator", None) == "pattern"
    ]
    assert pattern_errors
    assert any(S.FORM_BRANCH_MARKER in str(error.instance) for error in pattern_errors)
    assert S.FORM_BRANCH_MARKER in diagnostic.traceback_text
    assert S.FORM_ROOT_REF_MARKER in diagnostic.traceback_text


# ---------------------------------------------------------------------------
# Scenario 3: response validation failure
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "order,expected_kinds",
    [
        (EmissionOrder.PUBLIC_FIRST, ["public_ticket", "internal_diagnostic"]),
        (EmissionOrder.DIAGNOSTIC_FIRST, ["internal_diagnostic", "public_ticket"]),
    ],
    ids=["public-first", "diagnostic-first"],
)
def test_response_validation_failure_is_stage_response(
    tmp_path: Path, order: EmissionOrder, expected_kinds: list[str]
) -> None:
    ticket_path = tmp_path / "tickets.jsonl"
    app = create_app(ticket_path=ticket_path, emission_order=order)
    pipeline = _pipeline(app)
    client = app.test_client()

    response = S.send_response_validation_failure(client)
    incident_id = response.headers["X-Support-Incident-Id"]

    assert response.status_code == 500
    assert response.headers["Content-Type"].startswith("application/json")

    envelope = _assert_public_projection_clean(
        response,
        pipeline.tickets.raw_lines[0],
        S.FAILURE_SCENARIOS[2],
        pipeline,
        incident_id,
        expected_kinds,
    )

    error = envelope["error"]
    assert error["stage"] == "response_validation"
    assert error["media_type"] == "application/json"
    assert error["error_type"] == "InvalidData"

    risk_finding = _find(envelope, path="/risk_score", error_type="type")
    assert risk_finding is not None
    assert risk_finding["schema_path"] == (
        "/components/schemas/InternalPreview/properties/risk_score/type"
    )
    required_finding = _find(envelope, path="/headline", error_type="required")
    assert required_finding is not None
    additional_finding = _find(envelope, error_type="additionalProperties")
    assert additional_finding is not None
    # The undeclared internal field name/value must not be projected.
    assert "unexpected_internal_trace" not in response.data.decode("utf-8")

    diagnostic = pipeline.diagnostics.records[0]
    assert "InvalidData" in _chain_names(diagnostic)
    for marker in S.FAILURE_SCENARIOS[2].markers:
        assert marker in diagnostic.traceback_text


# ---------------------------------------------------------------------------
# Ordering: public before internal, then reverse; follow-up requests
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "order,expected_kinds",
    [
        (EmissionOrder.PUBLIC_FIRST, ["public_ticket", "internal_diagnostic"]),
        (EmissionOrder.DIAGNOSTIC_FIRST, ["internal_diagnostic", "public_ticket"]),
    ],
    ids=["public-first-run", "reverse-order-run"],
)
def test_both_emission_orders_keep_same_public_view_and_serve_next_requests(
    tmp_path: Path, order: EmissionOrder, expected_kinds: list[str]
) -> None:
    ticket_path = tmp_path / f"tickets-{order.value}.jsonl"
    app = create_app(ticket_path=ticket_path, emission_order=order)
    pipeline = _pipeline(app)
    client = app.test_client()

    public_views: dict[str, dict[str, Any]] = {}
    for index, scenario in enumerate(S.FAILURE_SCENARIOS):
        response = scenario.send(client)
        incident_id = response.headers["X-Support-Incident-Id"]
        assert response.status_code in (400, 500)
        assert pipeline.journal.kinds_for_incident(incident_id) == expected_kinds

        ticket_line = pipeline.tickets.raw_lines[index]
        assert response.data == ticket_line.rstrip(b"\n")
        assert validate_public_envelope(response.get_json()) == []
        assert public_bytes_are_clean(response.data, scenario.markers) == []
        public_views[scenario.key] = response.get_json()

    # Exactly three ticket records / three JSONL lines, all whitelist-clean.
    assert len(pipeline.tickets.records) == 3
    lines = ticket_path.read_text(encoding="utf-8").splitlines()
    assert len(lines) == 3
    for line in lines:
        envelope = json.loads(line)
        assert validate_public_envelope(envelope) == []
        assert public_bytes_are_clean(
            line.encode("utf-8"), S.ALL_FICTIONAL_MARKERS
        ) == []

    # The ordinary next requests are processed normally per media type.
    json_followup = S.send_valid_json_followup(client)
    form_followup = S.send_valid_form_followup(client)
    assert json_followup.status_code == 201
    assert json_followup.get_json() == {
        "ticket_id": "TKT-2026-ACCEPTED-0001",
        "status": "accepted",
        "media_type": "application/json",
        "received_ref": S.VALID_JSON_REF,
    }
    assert form_followup.status_code == 201
    assert form_followup.get_json() == {
        "ticket_id": "TKT-2026-ACCEPTED-0001",
        "status": "accepted",
        "media_type": "application/x-www-form-urlencoded",
        "received_ref": S.VALID_FORM_REF,
    }
    # Successful requests create no tickets or diagnostics.
    assert len(pipeline.tickets.records) == 3
    assert len(pipeline.diagnostics.records) == 3


def test_public_projection_is_identical_across_orderings(tmp_path: Path) -> None:
    views_by_order: dict[str, dict[str, dict[str, Any]]] = {}
    for order in (EmissionOrder.PUBLIC_FIRST, EmissionOrder.DIAGNOSTIC_FIRST):
        app = create_app(
            ticket_path=tmp_path / f"tickets-{order.value}.jsonl",
            emission_order=order,
        )
        client = app.test_client()
        views: dict[str, dict[str, Any]] = {}
        for scenario in S.FAILURE_SCENARIOS:
            response = scenario.send(client)
            views[scenario.key] = response.get_json()
        views_by_order[order.value] = views

    assert views_by_order["public_first"] == views_by_order[
        "diagnostic_first"
    ]


# ---------------------------------------------------------------------------
# Whitelist negative test
# ---------------------------------------------------------------------------


def test_whitelist_validator_rejects_extra_keys() -> None:
    good = {
        "error": {
            "stage": "validation_error",
            "media_type": "application/json",
            "error_type": "ValueError",
            "findings": [
                {
                    "path": "/x",
                    "schema_path": "/components/schemas/X",
                    "branch": "",
                    "branch_title": "",
                    "error_type": "type",
                }
            ],
        }
    }
    assert validate_public_envelope(good) == []

    leaky = json.loads(json.dumps(good))
    leaky["error"]["findings"][0]["value"] = "FICTIONAL_SECRET"
    leaky["error"]["message"] = "raw exception text FICTIONAL_SECRET"
    violations = validate_public_envelope(leaky)
    assert any("findings[0] keys" in item for item in violations)
    assert any("error keys" in item for item in violations)


# ---------------------------------------------------------------------------
# Counterexample: the upstream default renderer leaks raw values via str()
# ---------------------------------------------------------------------------


def test_upstream_default_error_rendering_is_a_leak_counterexample() -> None:
    """The stock Flask handler renders str(error) and must not be used.

    With the default ``FlaskOpenAPIErrorsHandler`` the malformed-JSON body
    marker surfaces in the client bytes through the nested exception text.
    This pins the threat our sanitizing handler removes.
    """
    from flask import Flask
    from flask import jsonify
    from jsonschema_path import SchemaPath

    from openapi_core.contrib.flask.decorators import FlaskOpenAPIViewDecorator
    from openapi_core.contrib.flask.handlers import FlaskOpenAPIErrorsHandler

    spec = load_contract_dict()
    counter_app = Flask("counterexample")
    counter_app.config["TESTING"] = True
    decorator = FlaskOpenAPIViewDecorator.from_spec(
        SchemaPath.from_dict(spec),
        errors_handler_cls=FlaskOpenAPIErrorsHandler,
    )

    @counter_app.post("/v1/support-tickets")
    @decorator
    def counter_view() -> Any:
        return jsonify({"ticket_id": "T-OK", "status": "accepted",
                        "media_type": "application/json",
                        "received_ref": None}), 201

    client = counter_app.test_client()
    response = S.send_json_deserialization_failure(client)
    # The generic text representation carries the raw body value.
    assert S.JSON_RAW_MARKER.encode() in response.data


def test_all_public_envelopes_conform_to_declared_error_contract(
    tmp_path: Path,
) -> None:
    """Every public envelope (both orders, all stages) validates against the
    ``PublicErrorEnvelope`` schema declared in the OpenAPI contract itself."""
    from jsonschema_path import SchemaPath

    from openapi_core.validation.schemas import (
        oas30_write_schema_validators_factory,
    )

    spec_dict = load_contract_dict()
    spec_path = SchemaPath.from_dict(spec_dict)
    envelope_schema = (
        spec_path / "components" / "schemas" / "PublicErrorEnvelope"
    )
    validator = oas30_write_schema_validators_factory.create(
        spec_path, envelope_schema
    )

    for order in (EmissionOrder.PUBLIC_FIRST, EmissionOrder.DIAGNOSTIC_FIRST):
        app = create_app(
            ticket_path=tmp_path / f"contract-{order.value}.jsonl",
            emission_order=order,
        )
        client = app.test_client()
        for scenario in S.FAILURE_SCENARIOS:
            response = scenario.send(client)
            # Raises InvalidSchemaValue if the public shape drifts from the
            # whitelist contract.
            validator.validate(response.get_json())
