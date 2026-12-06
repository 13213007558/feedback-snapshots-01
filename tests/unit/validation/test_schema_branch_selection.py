"""Unit tests for branch selection reporting on composed schemas."""

import pytest
from jsonschema_path import SchemaPath

from openapi_core.validation.schemas import oas31_schema_validators_factory
from openapi_core.validation.schemas.datatypes import SchemaBranchStatus

SPEC_DICT = {
    "openapi": "3.1.0",
    "info": {"title": "branches", "version": "0"},
    "components": {
        "schemas": {
            "Legacy": {
                "type": "object",
                "x-model": "Legacy",
                "required": ["kind"],
                "properties": {"kind": {"type": "string"}},
            },
            "New": {
                "type": "object",
                "x-model": "New",
                "required": ["kind", "version"],
                "properties": {
                    "kind": {"type": "string"},
                    "version": {"type": "string"},
                },
            },
        }
    },
}


@pytest.fixture
def spec():
    return SchemaPath.from_dict(SPEC_DICT)


@pytest.fixture
def referenced_schema(spec):
    raw = spec.read_value()
    schema_dict = {
        "oneOf": [
            {"$ref": "#/components/schemas/Legacy"},
            {"$ref": "#/components/schemas/New"},
        ]
    }
    return (
        SchemaPath.from_dict(
            {**raw, "events": schema_dict},
            base_uri=spec.base_uri,
        )
        / "events"
    )


@pytest.fixture
def inline_schema(spec):
    raw = spec.read_value()
    schema_dict = {
        "oneOf": [
            {
                "type": "object",
                "x-model": "InlineLegacy",
                "required": ["kind"],
                "properties": {"kind": {"type": "string"}},
            },
            {
                "type": "object",
                "x-model": "InlineNew",
                "required": ["kind", "version"],
                "properties": {
                    "kind": {"type": "string"},
                    "version": {"type": "string"},
                },
            },
        ]
    }
    return (
        SchemaPath.from_dict(
            {**raw, "events": schema_dict},
            base_uri=spec.base_uri,
        )
        / "events"
    )


def _validator(spec, schema):
    return oas31_schema_validators_factory.create(spec, schema)


class TestReferencedBranches:
    def test_selected(self, referenced_schema):
        validator = _validator(
            referenced_schema.parent.parent, referenced_schema
        )
        selection = validator.get_branch_selection({"kind": "legacy-only"})

        assert selection is not None
        assert selection.status == SchemaBranchStatus.SELECTED
        assert selection.selected is not None
        assert selection.selected.ref == "#/components/schemas/Legacy"
        assert selection.selected.x_model == "Legacy"
        assert selection.selected.is_reference
        assert selection.selected.matched is True
        assert selection.candidates == (selection.selected,)

    def test_ambiguous(self, referenced_schema):
        validator = _validator(
            referenced_schema.parent.parent, referenced_schema
        )
        selection = validator.get_branch_selection(
            {"kind": "shared", "version": "1"}
        )

        assert selection is not None
        assert selection.status == SchemaBranchStatus.AMBIGUOUS
        assert selection.selected is None
        assert {candidate.ref for candidate in selection.candidates} == {
            "#/components/schemas/Legacy",
            "#/components/schemas/New",
        }
        assert selection.details()["status"] == "ambiguous"

    def test_no_match(self, referenced_schema):
        validator = _validator(
            referenced_schema.parent.parent, referenced_schema
        )
        selection = validator.get_branch_selection({"version": "2"})

        assert selection is not None
        assert selection.status == SchemaBranchStatus.NO_MATCH
        assert selection.selected is None
        assert selection.candidates == ()
        assert selection.branches


class TestInlineBranches:
    def test_selected_inline(self, inline_schema):
        validator = _validator(inline_schema.parent.parent, inline_schema)
        selection = validator.get_branch_selection({"kind": "shared"})

        assert selection is not None
        assert selection.status == SchemaBranchStatus.SELECTED
        assert selection.selected is not None
        assert selection.selected.ref is None
        assert selection.selected.is_inline
        assert selection.selected.x_model == "InlineLegacy"

    def test_validate_state_still_composes_selection(self, inline_schema):
        validator = _validator(inline_schema.parent.parent, inline_schema)
        state = validator.validate_state({"kind": "shared"})

        assert state.one_of_state is not None
        selection = validator.get_branch_selection({"kind": "shared"})
        assert selection is not None
        assert selection.status == SchemaBranchStatus.SELECTED
        assert selection.selected is not None
        assert selection.selected.x_model == "InlineLegacy"


class TestUncheckedProbe:
    def test_non_composed_returns_none(self, spec):
        schema = spec / "components" / "schemas" / "Legacy"
        validator = _validator(spec, schema)

        assert validator.get_branch_selection_unchecked("anything") is None
