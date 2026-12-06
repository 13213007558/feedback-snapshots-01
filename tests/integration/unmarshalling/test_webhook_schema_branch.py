"""Webhook schema-branch reporting integration tests.

These use the public webhook entry point against local event documents and
cover the outcomes the application must distinguish:

* ``ambiguous`` -- two legacy branches both validate the event;
* ``no_match`` -- no branch validates the event;
* ``conversion_failed`` -- a single branch validates but its format
  converter fails.

Both the reference form (``$ref``) and the inline form are exercised.
"""

import json

import pytest
from jsonschema_path import SchemaPath
from openapi_spec_validator.readers import read_from_filename

from openapi_core import Config
from openapi_core import OpenAPI
from openapi_core.testing.requests import MockRequest
from openapi_core.unmarshalling.schemas.exceptions import FormatConversionError
from openapi_core.validation.request.exceptions import InvalidRequestBody
from openapi_core.validation.schemas.datatypes import SchemaBranchStatus

SPEC_FILE = "tests/integration/data/v3.1/webhook-events.yaml"


@pytest.fixture(scope="module")
def spec_dict_and_uri():
    return read_from_filename(SPEC_FILE)


@pytest.fixture(scope="module")
def spec_path(spec_dict_and_uri):
    spec_dict, base_uri = spec_dict_and_uri
    return SchemaPath.from_dict(spec_dict, base_uri=base_uri)


@pytest.fixture(scope="module")
def openapi(spec_path):
    return OpenAPI(spec_path)


def _webhook_request(name, payload):
    request = MockRequest(
        "http://localhost",
        "post",
        "/",
        data=json.dumps(payload).encode("utf-8"),
        headers={"content-type": "application/json"},
    )
    request.name = name
    return request


AMBIGUOUS_EVENT = {
    "kind": "b",
    "legacy_id": "legacy-1",
    "legacy_note": "both legacy branches accept this payload",
}
NEW_EVENT = {
    "kind": "new",
    "event_class": "new",
    "base": 1,
    "occurred_at": "2018-01-02T00:00:00Z",
}


class TestReferenceBranches:
    def test_ambiguous_legacy_event(self, openapi):
        result = openapi.unmarshal_webhook_request(
            _webhook_request("legacyOnlyEvent", AMBIGUOUS_EVENT)
        )

        assert result.body is None
        assert result.errors
        assert isinstance(result.errors[0], InvalidRequestBody)
        branch = result.branch
        assert branch is not None
        assert branch.status == SchemaBranchStatus.AMBIGUOUS
        assert branch.selected is None
        assert [candidate.ref for candidate in branch.candidates] == [
            "#/components/schemas/LegacyEventA",
            "#/components/schemas/LegacyEventB",
        ]
        assert all(
            branch_branch.matched for branch_branch in branch.branches[:2]
        )
        assert branch.details()["status"] == "ambiguous"
        assert branch.details()["candidates"][0]["is_reference"] is True
        assert result.branch_details["status"] == "ambiguous"

    def test_selected_new_event_carries_branch_and_object(self, openapi):
        result = openapi.unmarshal_webhook_request(
            _webhook_request("partnerEvent", NEW_EVENT)
        )

        assert result.errors == []
        assert result.body.__class__.__name__ == "NewEvent"
        branch = result.branch
        assert branch is not None
        assert branch.status == SchemaBranchStatus.SELECTED
        assert branch.selected is not None
        assert branch.selected.ref == "#/components/schemas/NewEvent"
        assert branch.selected.x_model == "NewEvent"
        assert branch.object is result.body
        assert result.branch_object is result.body
        assert result.branch_details["selected"]["ref"] == (
            "#/components/schemas/NewEvent"
        )

    def test_no_match_event(self, openapi):
        result = openapi.unmarshal_webhook_request(
            _webhook_request("partnerEvent", {"kind": "unknown"})
        )

        assert result.body is None
        assert result.errors
        branch = result.branch
        assert branch is not None
        assert branch.status == SchemaBranchStatus.NO_MATCH
        assert branch.selected is None
        assert branch.candidates == ()


class TestInlineBranches:
    def test_inline_branch_selected(self, openapi):
        result = openapi.unmarshal_webhook_request(
            _webhook_request("partnerEventInline", NEW_EVENT)
        )

        assert result.errors == []
        branch = result.branch
        assert branch is not None
        assert branch.status == SchemaBranchStatus.SELECTED
        assert branch.selected is not None
        assert branch.selected.is_inline
        assert branch.selected.ref is None
        assert branch.selected.x_model == "NewEvent"
        assert result.body.__class__.__name__ == "NewEvent"
        assert branch.object is result.body

    def test_inline_ambiguous(self, openapi):
        result = openapi.unmarshal_webhook_request(
            _webhook_request("partnerEventInline", AMBIGUOUS_EVENT)
        )

        assert result.body is None
        branch = result.branch
        assert branch is not None
        assert branch.status == SchemaBranchStatus.AMBIGUOUS
        assert all(candidate.is_inline for candidate in branch.candidates)


class TestConversionFailure:
    @pytest.fixture
    def conversion_boom(self):
        calls = []

        def converter(value):
            calls.append(value)
            raise ValueError("converter rejects this value")

        return converter, calls

    @pytest.fixture
    def broken_spec_path(self, spec_dict_and_uri):
        spec_dict, base_uri = spec_dict_and_uri
        spec_dict = json.loads(json.dumps(spec_dict))
        spec_dict["components"]["schemas"]["NewEvent"]["properties"][
            "occurred_at"
        ]["format"] = "partner-broken"
        inline_new = spec_dict["webhooks"]["partnerEventInline"]["post"][
            "requestBody"
        ]["content"]["application/json"]["schema"]["oneOf"][2]
        inline_new["properties"]["occurred_at"]["format"] = "partner-broken"
        return SchemaPath.from_dict(spec_dict, base_uri=base_uri)

    def _openapi_with_converter(self, spec_path, converter):
        return OpenAPI(
            spec_path,
            config=Config(
                extra_format_unmarshallers={"partner-broken": converter},
                extra_format_validators={"partner-broken": lambda value: True},
            ),
        )

    def test_reference_branch_conversion_failed(
        self, broken_spec_path, conversion_boom
    ):
        converter, calls = conversion_boom
        openapi = self._openapi_with_converter(broken_spec_path, converter)
        result = openapi.unmarshal_webhook_request(
            _webhook_request("partnerEvent", NEW_EVENT)
        )

        assert result.body is None
        assert result.errors
        cause = result.errors[0].__cause__
        assert isinstance(cause, FormatConversionError)
        branch = result.branch
        assert branch is not None
        assert branch.status == SchemaBranchStatus.CONVERSION_FAILED
        assert branch.selected is not None
        assert branch.selected.ref == "#/components/schemas/NewEvent"
        assert branch.selected.x_model == "NewEvent"
        assert branch.converter is converter
        assert branch.error is cause.original_exception
        assert branch.error_path == ("occurred_at",)
        assert calls == ["2018-01-02T00:00:00Z"]
        assert cause.branch is branch
        assert result.branch_details["error_type"] == "ValueError"
        assert result.errors[0].details.get("branch") is not None

    def test_inline_branch_conversion_failed(
        self, broken_spec_path, conversion_boom
    ):
        converter, calls = conversion_boom
        openapi = self._openapi_with_converter(broken_spec_path, converter)
        result = openapi.unmarshal_webhook_request(
            _webhook_request("partnerEventInline", NEW_EVENT)
        )

        assert result.body is None
        branch = result.branch
        assert branch is not None
        assert branch.status == SchemaBranchStatus.CONVERSION_FAILED
        assert branch.selected is not None
        assert branch.selected.is_inline
        assert branch.selected.x_model == "NewEvent"
        assert branch.converter is converter
        assert branch.error_path == ("occurred_at",)
        assert calls == ["2018-01-02T00:00:00Z"]


class TestOrdinaryResultContract:
    def test_plain_request_without_composition_has_no_branch(self, openapi):
        # A webhook whose schema is a plain (non-composed) object keeps the
        # original result shape: no branch entry, but ``body`` and
        # ``errors`` still work as before.
        request = MockRequest(
            "http://localhost",
            "post",
            "/",
            data=json.dumps({"kind": "a", "legacy_id": "x"}).encode(),
            headers={"content-type": "application/json"},
        )
        request.name = "plainEvent"

        result = openapi.unmarshal_webhook_request(request)

        assert result.errors == []
        assert isinstance(result.body, dict)
        assert result.body == {"kind": "a", "legacy_id": "x"}
        assert result.branch is None
        assert result.branch_status is None
