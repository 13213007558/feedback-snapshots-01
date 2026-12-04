"""Tests for optional diagnostic location tracing.

The fixture under ``data/v3.0/location-trace`` reproduces the reported
ambiguity: two subdirectories each ship an ``Identity.yaml`` component with
the same field name ``email``. Only the branch reached by ``allOf[1]``
(``branches/broken/Identity.yaml``) contains an invalid schema. The
``allOf[0]`` branch (``branches/control/Identity.yaml``) stays valid as a
control.
"""

import json
from pathlib import Path
from typing import Any

import pytest
from jsonschema_path import SchemaPath

from openapi_spec_validator import DiagnosticLocation
from openapi_spec_validator import OpenAPIV30SpecValidator
from openapi_spec_validator import format_location
from openapi_spec_validator import validate
from openapi_spec_validator.__main__ import main
from openapi_spec_validator.location import SourcePosition
from openapi_spec_validator.readers import read_from_filename
from openapi_spec_validator.validation.exceptions import OpenAPIValidationError

FIXTURE_DIR = (
    Path(__file__).resolve().parents[1] / "data" / "v3.0" / "location-trace"
)
ENTRY_FILE = FIXTURE_DIR / "openapi.yaml"
BROKEN_FILE = FIXTURE_DIR / "branches" / "broken" / "Identity.yaml"
CONTROL_FILE = FIXTURE_DIR / "branches" / "control" / "Identity.yaml"

ERROR_MESSAGE = "'string' is not of type 'object', 'boolean'"


@pytest.fixture(scope="module")
def entry_spec_and_uri() -> tuple[Any, str]:
    spec, base_uri = read_from_filename(str(ENTRY_FILE))
    return spec, base_uri


def test_fixture_layout_has_two_same_named_components() -> None:
    assert CONTROL_FILE.name == BROKEN_FILE.name == "Identity.yaml"
    assert CONTROL_FILE.parent.name == "control"
    assert BROKEN_FILE.parent.name == "broken"
    control_text = CONTROL_FILE.read_text(encoding="utf-8")
    broken_text = BROKEN_FILE.read_text(encoding="utf-8")
    assert "email:" in control_text
    assert "email:" in broken_text
    assert "    string\n" in broken_text


def test_validate_with_location_reports_definition_reference_and_branch(
    entry_spec_and_uri: tuple[Any, str],
) -> None:
    spec, base_uri = entry_spec_and_uri

    with pytest.raises(OpenAPIValidationError) as exc_info:
        validate(spec, base_uri=base_uri, include_location=True)

    error = exc_info.value
    assert error.message == ERROR_MESSAGE
    location = error.location
    assert isinstance(location, DiagnosticLocation)

    # Entry document coordinates.
    assert location.entry_uri == base_uri

    # Definition location: the bare `email: string` node in the broken file.
    assert location.definition_uri.endswith(
        "branches/broken/Identity.yaml",
    )
    assert location.definition_pointer == ("properties", "email")
    assert location.definition_position == SourcePosition(line=10, column=5)

    # Actual reference chain from the entry document (two $ref hops).
    assert len(location.reference_chain) == 2

    local_hop = location.reference_chain[0]
    assert local_hop.ref == "#/components/schemas/IdentityChoice"
    assert local_hop.source_uri == base_uri
    assert local_hop.source_pointer[-1] == "schema"
    assert "/identities" in local_hop.source_pointer
    assert local_hop.target_uri == base_uri
    assert local_hop.target_pointer == (
        "components",
        "schemas",
        "IdentityChoice",
    )
    assert local_hop.source_position is not None
    assert local_hop.source_position.line == 20

    branch_hop = location.reference_chain[1]
    assert branch_hop.ref == "./branches/broken/Identity.yaml"
    assert branch_hop.source_uri == base_uri
    assert branch_hop.source_pointer == (
        "components",
        "schemas",
        "IdentityChoice",
        "allOf",
        1,
    )
    assert branch_hop.target_uri.endswith(
        "branches/broken/Identity.yaml",
    )
    assert branch_hop.target_pointer == ()
    assert branch_hop.source_position == SourcePosition(line=30, column=11)

    # Composition branches: control sibling vs. failed branch.
    assert len(location.composition_branches) == 2
    control_branch = next(
        branch for branch in location.composition_branches if branch.index == 0
    )
    broken_branch = next(
        branch for branch in location.composition_branches if branch.index == 1
    )

    assert control_branch.keyword == "allOf"
    assert control_branch.conclusion == "control"
    assert control_branch.uri.endswith(
        "branches/control/Identity.yaml",
    )
    assert control_branch.site_pointer == (
        "components",
        "schemas",
        "IdentityChoice",
        "allOf",
        0,
    )
    assert control_branch.position == SourcePosition(line=29, column=11)

    assert broken_branch.keyword == "allOf"
    assert broken_branch.conclusion == "failed"
    assert broken_branch.uri.endswith(
        "branches/broken/Identity.yaml",
    )
    assert broken_branch.site_pointer == (
        "components",
        "schemas",
        "IdentityChoice",
        "allOf",
        1,
    )
    assert broken_branch.position == SourcePosition(line=30, column=11)

    assert location.failing_composition == broken_branch
    assert location.failing_composition is not None
    assert location.failing_composition.conclusion == "failed"

    # The rendered report is grep-friendly and names the file to fix.
    report = format_location(location)
    assert "branches/broken/Identity.yaml#/properties/email" in report
    assert "line 10, column 5" in report
    assert "allOf[1] FAILED" in report
    assert "allOf[0] CONTROL" in report
    assert (
        "openapi.yaml#/components/schemas/IdentityChoice/allOf/1 (line 30)"
        in report
    )
    assert '$ref: "./branches/broken/Identity.yaml"' in report
    assert "branches/control/Identity.yaml" in report

    # Structured output is JSON-serializable for tooling.
    serialized = json.dumps(location.to_dict(), ensure_ascii=False)
    assert "branches/broken/Identity.yaml" in serialized


def test_validate_without_location_keeps_original_error_result(
    entry_spec_and_uri: tuple[Any, str],
) -> None:
    spec, base_uri = entry_spec_and_uri

    with pytest.raises(OpenAPIValidationError) as exc_info:
        validate(spec, base_uri=base_uri)

    error = exc_info.value
    assert error.__class__ is OpenAPIValidationError
    assert error.message == ERROR_MESSAGE
    assert error.location is None

    with pytest.raises(OpenAPIValidationError) as exc_info:
        validate(spec, base_uri=base_uri, include_location=False)
    assert exc_info.value.location is None
    assert exc_info.value.message == ERROR_MESSAGE


def test_iter_errors_attaches_location_only_when_enabled(
    entry_spec_and_uri: tuple[Any, str],
) -> None:
    spec, base_uri = entry_spec_and_uri
    schema_path = SchemaPath.from_dict(spec, base_uri=base_uri)

    traced_validator = OpenAPIV30SpecValidator(
        schema_path,
        include_location=True,
    )
    traced_errors = list(traced_validator.iter_errors())
    assert len(traced_errors) == 1
    traced_error = traced_errors[0]
    assert traced_error.message == ERROR_MESSAGE
    assert isinstance(traced_error.location, DiagnosticLocation)
    assert traced_error.location.definition_uri.endswith(
        "branches/broken/Identity.yaml",
    )

    plain_validator = OpenAPIV30SpecValidator(
        SchemaPath.from_dict(spec, base_uri=base_uri),
    )
    plain_errors = list(plain_validator.iter_errors())
    assert len(plain_errors) == 1
    assert plain_errors[0].location is None


def test_control_branch_alone_is_valid(
    entry_spec_and_uri: tuple[Any, str],
) -> None:
    _, base_uri = entry_spec_and_uri
    control_entry = {
        "openapi": "3.0.3",
        "info": {"title": "control-only", "version": "1.0.0"},
        "paths": {
            "/identities": {
                "post": {
                    "responses": {
                        "201": {
                            "description": "Created",
                            "content": {
                                "application/json": {
                                    "schema": {
                                        "$ref": (
                                            "./branches/control/"
                                            "Identity.yaml"
                                        ),
                                    },
                                },
                            },
                        },
                    },
                },
            },
        },
    }
    schema_path = SchemaPath.from_dict(
        control_entry,
        base_uri=base_uri,
    )
    validator = OpenAPIV30SpecValidator(schema_path)
    assert validator.is_valid() is True


def test_composition_branch_location_from_error_schema_path() -> None:
    spec = {
        "openapi": "3.0.3",
        "info": {"title": "composition", "version": "1.0.0"},
        "paths": {},
        "components": {
            "schemas": {
                "Choice": {
                    "allOf": [
                        {
                            "type": "object",
                            "properties": {
                                "email": {
                                    "type": "string",
                                    "minLength": 3,
                                },
                            },
                        },
                        {
                            "type": "object",
                            "properties": {
                                "email": {
                                    "type": "string",
                                    "minLength": 10,
                                },
                            },
                        },
                    ],
                    "default": {"email": "a@b.c"},
                },
            },
        },
    }
    validator = OpenAPIV30SpecValidator(spec, include_location=True)
    errors = list(validator.iter_errors())

    assert len(errors) == 1
    error = errors[0]
    assert error.message == "'a@b.c' is too short"
    location = error.location
    assert isinstance(location, DiagnosticLocation)
    assert location.failing_composition is not None
    assert location.failing_composition.keyword == "allOf"
    assert location.failing_composition.index == 1
    conclusions = {
        branch.index: branch.conclusion
        for branch in location.composition_branches
    }
    assert conclusions == {0: "control", 1: "failed"}
    assert location.definition_pointer == (
        "components",
        "schemas",
        "Choice",
        "allOf",
        1,
        "properties",
        "email",
        "minLength",
    )


def test_cli_show_location_prints_trace(
    capsys: pytest.CaptureFixture[str],
) -> None:
    with pytest.raises(SystemExit) as exc_info:
        main([str(ENTRY_FILE), "--show-location"])
    assert exc_info.value.code == 1

    output, _ = capsys.readouterr()
    assert "# Location" in output
    assert "branches/broken/Identity.yaml" in output
    assert "branches/control/Identity.yaml" in output
    assert "allOf[1] FAILED" in output
    assert "line 30" in output


def test_cli_without_show_location_has_no_location_block(
    capsys: pytest.CaptureFixture[str],
) -> None:
    with pytest.raises(SystemExit) as exc_info:
        main([str(ENTRY_FILE)])
    assert exc_info.value.code == 1

    output, _ = capsys.readouterr()
    assert "Validation Error" in output
    assert "# Location" not in output
    assert "Reference chain" not in output
