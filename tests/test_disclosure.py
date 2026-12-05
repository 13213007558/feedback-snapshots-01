"""Tests for provenance-aware descriptions and disclosure policies."""

import copy
import json

import pytest
import yaml
from marshmallow import Schema, fields

from apispec import APISpec, BasePlugin
from apispec.disclosure import (
    INTERNAL_DISCLOSURE,
    MODEL_SOURCE,
    PLUGIN_SOURCE,
    PUBLIC_DISCLOSURE,
    Description,
    DisclosurePolicy,
)
from apispec.ext.marshmallow import MarshmallowPlugin


class AddInternalDescriptionPlugin(BasePlugin):
    """Adds internal troubleshooting text to a field that has no description."""

    def __init__(self, field_name, description):
        super().__init__()
        self.field_name = field_name
        self.description = description

    def schema_helper(self, name, definition, **kwargs):
        if self.field_name in definition.get("properties", {}):
            definition["properties"][self.field_name]["description"] = self.description
        return definition


class ReturnNewDescriptionPlugin(BasePlugin):
    """Returns a new component dict containing a plugin description."""

    description_source = "audit"

    def schema_helper(self, name, definition, **kwargs):
        ret = copy.deepcopy(definition)
        ret["properties"]["audited"]["description"] = "audit note"
        return ret


def make_spec(*plugins):
    return APISpec(
        title="Disclosure",
        version="1.0",
        openapi_version="3.0.3",
        plugins=(MarshmallowPlugin(), *plugins),
    )


class SameTextSchema(Schema):
    from_field = fields.Str(metadata={"description": "identical text"})
    added_later = fields.Str()


def build_same_text_spec():
    spec = make_spec(AddInternalDescriptionPlugin("added_later", "identical text"))
    spec.components.schema("SameText", schema=SameTextSchema)
    return spec


def reopened(spec, disclosure):
    return yaml.safe_load(spec.to_yaml(disclosure=disclosure))


def schema_properties(document, name="SameText"):
    return document["components"]["schemas"][name]["properties"]


class TestSameTextDifferentSources:
    def test_public_keeps_model_text_and_drops_plugin_text(self):
        spec = build_same_text_spec()
        properties = schema_properties(reopened(spec, "public"))
        assert properties["from_field"]["description"] == "identical text"
        # The text is identical, but its provenance is not.
        assert "description" not in properties["added_later"]

    def test_internal_keeps_both(self):
        spec = build_same_text_spec()
        properties = schema_properties(reopened(spec, "internal"))
        assert properties["from_field"]["description"] == "identical text"
        assert properties["added_later"]["description"] == "identical text"

    def test_rendering_order_does_not_change_results(self):
        spec = build_same_text_spec()
        public_first = (reopened(spec, "public"), reopened(spec, "internal"))
        reopened(spec, "internal")
        reopened(spec, "public")
        internal_first = (reopened(spec, "public"), reopened(spec, "internal"))
        assert public_first == internal_first

    def test_original_schema_and_stored_components_are_untouched(self):
        spec = build_same_text_spec()
        reopened(spec, "public")
        reopened(spec, "internal")
        assert SameTextSchema().fields["from_field"].metadata == {
            "description": "identical text"
        }
        assert SameTextSchema().fields["added_later"].metadata == {}
        stored = spec.components.schemas["SameText"]["properties"]
        assert isinstance(stored["from_field"]["description"], Description)
        assert stored["from_field"]["description"].source == MODEL_SOURCE
        assert isinstance(stored["added_later"]["description"], Description)
        assert stored["added_later"]["description"].source == PLUGIN_SOURCE
        # A later public rendering still sees the original decision.
        assert "description" not in schema_properties(reopened(spec, "public"))[
            "added_later"
        ]


class InnerSchema(Schema):
    public_field = fields.Str(metadata={"description": "public model text"})
    internal_field = fields.Str()


class OuterSchema(Schema):
    inner = fields.Nested(InnerSchema)


class TestNestedReferences:
    def build_spec(self):
        spec = make_spec(
            AddInternalDescriptionPlugin("internal_field", "internal plugin text")
        )
        spec.components.schema("Outer", schema=OuterSchema)
        return spec

    def test_referenced_component_uses_its_own_disclosure_decision(self):
        spec = self.build_spec()
        public = reopened(spec, "public")["components"]["schemas"]
        # The nested model is still referenced, and its own texts are filtered
        # by the provenance registered on that component, not by the outer one.
        assert public["Outer"]["properties"]["inner"] == {
            "$ref": "#/components/schemas/Inner"
        }
        inner_props = public["Inner"]["properties"]
        assert inner_props["public_field"]["description"] == "public model text"
        assert "description" not in inner_props["internal_field"]

    def test_internal_keeps_nested_internal_text(self):
        spec = self.build_spec()
        internal = reopened(spec, "internal")["components"]["schemas"]
        inner_props = internal["Inner"]["properties"]
        assert inner_props["internal_field"]["description"] == "internal plugin text"

    def test_reference_target_survives_reopening_both_orders(self):
        spec = self.build_spec()
        first = reopened(spec, "public")
        second = reopened(spec, "internal")
        third = reopened(spec, "public")
        refs = [
            doc["components"]["schemas"]["Outer"]["properties"]["inner"] for doc in
            (first, second, third)
        ]
        assert refs == [{"$ref": "#/components/schemas/Inner"}] * 3
        # The input schema class is unchanged.
        assert InnerSchema().fields["internal_field"].metadata == {}


class ReplaceDescriptionPlugin(BasePlugin):
    """Returns a modified copy of the component with both changed and new text."""

    def schema_helper(self, name, definition, **kwargs):
        ret = copy.deepcopy(definition)
        ret["properties"]["changed"]["description"] = "plugin replacement"
        ret["properties"]["added"] = {
            "type": "string",
            "description": "plugin added",
        }
        return ret


class ReplaceSchema(Schema):
    kept = fields.Str(metadata={"description": "model kept"})
    changed = fields.Str(metadata={"description": "model changed"})


class TestPluginReplacement:
    def build_spec(self):
        spec = make_spec(ReplaceDescriptionPlugin())
        spec.components.schema("Replace", schema=ReplaceSchema)
        return spec

    def test_untouched_text_keeps_model_provenance(self):
        spec = self.build_spec()
        stored = spec.components.schemas["Replace"]["properties"]
        assert stored["kept"]["description"].source == MODEL_SOURCE
        # Only text the plugin actually changed or added is plugin-sourced.
        assert stored["changed"]["description"].source == PLUGIN_SOURCE
        assert stored["added"]["description"].source == PLUGIN_SOURCE

    def test_public_keeps_only_the_untouched_model_text(self):
        spec = self.build_spec()
        props = schema_properties(reopened(spec, "public"), name="Replace")
        assert props["kept"]["description"] == "model kept"
        assert "description" not in props["changed"]
        assert "description" not in props["added"]


class TestOperationAndParameterText:
    class OperationPlugin(BasePlugin):
        def operation_helper(self, path, operations, **kwargs):
            operations["get"]["description"] = "internal operation"
            operations["get"].setdefault("responses", {}).setdefault("404", {})[
                "description"
            ] = "internal 404"

        def path_helper(self, path, operations, parameters, **kwargs):
            if parameters:
                parameters[0]["description"] = "internal parameter"

    def test_operation_and_path_parameter_provenance(self):
        spec = make_spec(self.OperationPlugin())
        spec.path(
            "/p",
            operations={
                "get": {
                    "description": "model operation",
                    "responses": {"200": {"description": "model response"}},
                }
            },
            parameters=[
                {"name": "q", "in": "query", "description": "model parameter"}
            ],
        )
        public = spec.to_dict(disclosure="public")["paths"]["/p"]
        assert "description" not in public["get"]
        assert public["get"]["responses"]["200"]["description"] == "model response"
        assert "description" not in public["get"]["responses"]["404"]
        assert "description" not in public["parameters"][0]
        internal = spec.to_dict(disclosure="internal")["paths"]["/p"]
        assert internal["get"]["description"] == "internal operation"
        assert internal["get"]["responses"]["404"]["description"] == "internal 404"
        assert internal["parameters"][0]["description"] == "internal parameter"


class TestRenderedOutputIsolation:
    def test_mutating_output_does_not_change_stored_spec(self):
        spec = build_same_text_spec()
        output = spec.to_dict(disclosure="public")
        output["components"]["schemas"]["SameText"]["properties"]["from_field"][
            "description"
        ] = "tampered"
        output["components"]["schemas"]["SameText"]["properties"]["added_later"][
            "type"
        ] = "integer"
        stored = spec.components.schemas["SameText"]["properties"]
        assert stored["from_field"]["description"] == "identical text"
        assert stored["added_later"]["type"] == "string"
        # A later internal render still has the plugin text.
        assert schema_properties(reopened(spec, "internal"))["added_later"] == {
            "type": "string",
            "description": "identical text",
        }

class TestDisclosureOptions:
    def test_default_renders_every_source(self):
        spec = build_same_text_spec()
        props = schema_properties(spec.to_dict())
        assert props["added_later"]["description"] == "identical text"

    def test_source_name_and_collection(self):
        spec = build_same_text_spec()
        props = schema_properties(
            json.loads(json.dumps(spec.to_dict(disclosure=[PLUGIN_SOURCE])))
        )
        # Only the plugin source was allowed, so the model text is omitted.
        assert "description" not in props["from_field"]
        assert props["added_later"]["description"] == "identical text"

    def test_custom_source_label(self):
        spec = make_spec(ReturnNewDescriptionPlugin())
        spec.components.schema(
            "Audited",
            component={
                "type": "object",
                "properties": {"audited": {"type": "string"}},
            },
        )
        public = schema_properties(
            reopened(spec, "public"), name="Audited"
        )
        assert "description" not in public["audited"]
        custom = schema_properties(
            reopened(spec, "audit"), name="Audited"
        )
        assert custom["audited"]["description"] == "audit note"

    def test_untagged_can_be_excluded(self):
        spec = APISpec(
            "Title",
            "1.0",
            "3.0.3",
            info={"description": "untagged metadata"},
        )
        policy = DisclosurePolicy({MODEL_SOURCE}, allow_untagged=False)
        assert "description" not in spec.to_dict(disclosure=policy)["info"]
        assert spec.to_dict(disclosure=PUBLIC_DISCLOSURE)["info"]["description"] == (
            "untagged metadata"
        )
        assert spec.to_dict(disclosure=INTERNAL_DISCLOSURE)["info"]["description"] == (
            "untagged metadata"
        )

    def test_callable_policy(self):
        spec = build_same_text_spec()
        props = schema_properties(
            reopened(spec, lambda source: source == MODEL_SOURCE)
        )
        assert "description" not in props["added_later"]

    def test_default_rendering_matches_previous_behavior(self):
        spec = build_same_text_spec()
        without_policy = spec.to_dict()
        props = without_policy["components"]["schemas"]["SameText"]["properties"]
        # Descriptions still compare equal to plain strings for callers that
        # read the live component dictionaries.
        assert props["from_field"]["description"] == "identical text"
        assert props["added_later"]["description"] == "identical text"

    def test_invalid_disclosure_rejected(self):
        spec = build_same_text_spec()
        with pytest.raises(TypeError):
            spec.to_dict(disclosure=42)
