"""Acceptance scenario for optional direction-specific schema components.

The same recursive marshmallow model is used both for a request contract and
for the public response contract. Enabling
``MarshmallowPlugin(direction_aware=True)`` makes apispec publish separate
components per direction:

* ``"<Model>Load"`` describes the request/write side (``dump_only`` fields
  are omitted);
* ``"<Model>Dump"`` describes the response/public side (``load_only`` fields
  are omitted).

Nested and recursive references are generated with the *same* direction, each
direction keeps a stable identity for repeated reuse, and the two directions
are never merged. A schema registered explicitly with
``spec.components.schema(name, schema=...)`` keeps its manual name and
definition and is shared by every direction.

The scenario below builds an OpenAPI 2.0 document with the two interfaces
registered in ``create -> get`` order and an OpenAPI 3.x document with the
opposite ``get -> create`` order. Every ``$ref`` in the resulting documents is
re-read and traced to its target, and the request fields, response fields and
explicit manual references are checked against the traced definitions.

The module is also a standalone verification script::

    .venv/bin/python tests/test_ext_marshmallow_direction.py
"""

from __future__ import annotations

import json
from typing import Any

import pytest
from marshmallow import Schema, fields

from apispec import APISpec
from apispec.ext.marshmallow import MarshmallowPlugin
from apispec.ext.marshmallow.common import normalize_direction
from apispec.utils import build_reference

LOAD_COMPONENT = "RecursiveNodeLoad"
DUMP_COMPONENT = "RecursiveNodeDump"
MANUAL_COMPONENT = "SharedTag"

#: Fields that must be writable on the request/load side. ``id`` is
#: ``dump_only`` and therefore must not appear; ``write_secret`` is
#: ``load_only`` and therefore is part of the write contract.
EXPECTED_LOAD_FIELDS = {"name", "write_secret", "children", "tags"}
#: Fields that must be public on the response/dump side. ``write_secret`` is
#: ``load_only`` and therefore must not appear; ``id`` is ``dump_only`` and
#: is part of the public contract.
EXPECTED_DUMP_FIELDS = {"id", "name", "children", "tags"}
EXPECTED_MANUAL_FIELDS = {"code", "label"}


class SharedTagSchema(Schema):
    """A manually registered shared value object (a tag)."""

    code = fields.Str(required=True, metadata={"description": "Stable tag code"})
    label = fields.Str(metadata={"description": "Human readable tag label"})


class RecursiveNodeSchema(Schema):
    """A recursively nested tree node shared by request and response."""

    id = fields.Int(dump_only=True, metadata={"description": "Server-assigned id"})
    name = fields.Str(required=True, metadata={"description": "Node name"})
    write_secret = fields.Str(
        load_only=True, metadata={"description": "Write-only secret"}
    )
    children = fields.List(fields.Nested(lambda: RecursiveNodeSchema()))
    tags = fields.List(fields.Nested(SharedTagSchema))


class RefTracer:
    """Re-read a generated document and follow its real ``$ref`` pointers."""

    def __init__(self, doc: dict[str, Any]) -> None:
        self.doc = doc
        self.is_v2 = "swagger" in doc
        self.schema_section = (
            doc.get("definitions", {})
            if self.is_v2
            else doc.get("components", {}).get("schemas", {})
        )

    @staticmethod
    def _unescape_token(token: str) -> str:
        return token.replace("~1", "/").replace("~0", "~")

    def resolve(self, ref: str) -> Any:
        """Resolve a local JSON Reference (``#/...``) to its target object."""
        if not isinstance(ref, str) or not ref.startswith("#/"):
            raise AssertionError(f"Unsupported reference: {ref!r}")
        current: Any = self.doc
        for raw_token in ref[2:].split("/"):
            token = self._unescape_token(raw_token)
            if not isinstance(current, dict) or token not in current:
                raise AssertionError(
                    f"Broken reference {ref!r}: segment {token!r} missing"
                )
            current = current[token]
        return current

    def iter_refs(self, obj: Any = None, path: str = "$"):
        """Yield ``(ref_string, target, path)`` for every ``$ref`` in doc."""
        if obj is None:
            obj = self.doc
        if isinstance(obj, dict):
            ref = obj.get("$ref")
            if isinstance(ref, str):
                yield ref, self.resolve(ref), path
            for key, value in obj.items():
                yield from self.iter_refs(value, f"{path}.{key}")
        elif isinstance(obj, list):
            for index, value in enumerate(obj):
                yield from self.iter_refs(value, f"{path}[{index}]")

    def assert_all_refs_resolve(self) -> list[str]:
        refs = [ref for ref, _target, _path in self.iter_refs()]
        assert refs, "document should contain references"
        # Resolving every ref above already raised on a broken pointer.
        return refs

    def component_name(self, ref: str) -> str:
        return self._unescape_token(ref.rstrip("/").split("/")[-1])

    def reachable_schema_names(self, root_ref: str) -> set[str]:
        """Names of schema components reachable from ``root_ref`` via refs."""
        seen: set[str] = set()
        stack = [root_ref]
        while stack:
            ref = stack.pop()
            target = self.resolve(ref)
            if ref in seen:
                continue
            seen.add(ref)
            for nested_ref, _target, _path in self.iter_refs(target):
                if "/schemas/" in nested_ref or nested_ref.startswith(
                    "#/definitions/"
                ):
                    name = self.component_name(nested_ref)
                    if name not in self.schema_section:
                        raise AssertionError(
                            f"Reference {nested_ref!r} does not point to a "
                            "registered schema component"
                        )
                    stack.append(nested_ref)
        return {self.component_name(ref) for ref in seen}


def _request_ref(doc: dict[str, Any]) -> str:
    operation = doc["paths"]["/nodes"]["post"]
    if "swagger" in doc:
        body = next(
            parameter
            for parameter in operation["parameters"]
            if parameter.get("in") == "body"
        )
        return body["schema"]["$ref"]
    return operation["requestBody"]["content"]["application/json"]["schema"][
        "$ref"
    ]


def _response_ref(
    doc: dict[str, Any], path: str, method: str, status: str
) -> str:
    response = doc["paths"][path][method]["responses"][status]
    if "swagger" in doc:
        return response["schema"]["$ref"]
    return response["content"]["application/json"]["schema"]["$ref"]


def _optional_real_validator(doc: dict[str, Any]) -> None:
    """Validate with openapi-spec-validator when the test environment has it.

    The acceptance assertions below only depend on apispec/marshmallow and the
    built-in ``RefTracer``; the external validator is a bonus used by the
    repository's full test environment.
    """
    try:
        import openapi_spec_validator
    except ImportError:
        return
    openapi_spec_validator.validate(doc)


def _create_operations(openapi_version: str) -> dict[str, Any]:
    if openapi_version.startswith("2"):
        return {
            "post": {
                "parameters": [
                    {
                        "in": "body",
                        "name": "node",
                        "required": True,
                        "schema": RecursiveNodeSchema,
                    }
                ],
                "responses": {
                    "201": {
                        "description": "Node created",
                        "schema": RecursiveNodeSchema,
                    }
                },
            }
        }
    return {
        "post": {
            "requestBody": {
                "required": True,
                "content": {
                    "application/json": {"schema": RecursiveNodeSchema}
                },
            },
            "responses": {
                "201": {
                    "description": "Node created",
                    "content": {
                        "application/json": {"schema": RecursiveNodeSchema}
                    },
                }
            },
        }
    }


def _get_operations(openapi_version: str) -> dict[str, Any]:
    path_parameter = (
        {"in": "path", "name": "node_id", "required": True, "type": "integer"}
        if openapi_version.startswith("2")
        else {
            "in": "path",
            "name": "node_id",
            "required": True,
            "schema": {"type": "integer", "format": "int64"},
        }
    )
    if openapi_version.startswith("2"):
        response: dict[str, Any] = {
            "description": "Node found",
            "schema": RecursiveNodeSchema,
        }
    else:
        response = {
            "description": "Node found",
            "content": {"application/json": {"schema": RecursiveNodeSchema}},
        }
    return {"get": {"parameters": [path_parameter], "responses": {"200": response}}}


def build_direction_spec(
    openapi_version: str,
    registration_order: list[str],
    *,
    direction_aware: bool = True,
    **plugin_kwargs: Any,
) -> tuple[APISpec, MarshmallowPlugin]:
    """Build the two-interface tree API.

    ``registration_order`` is a permutation of ``["create", "get"]`` and
    controls the order in which the two interfaces are registered.
    """
    plugin = MarshmallowPlugin(
        direction_aware=direction_aware, **plugin_kwargs
    )
    spec = APISpec(
        title="Tree Service",
        version="2.4.1",
        openapi_version=openapi_version,
        plugins=[plugin],
    )
    # The manually registered shared component is registered before the paths,
    # exactly as an application would declare a shared value object.
    spec.components.schema(MANUAL_COMPONENT, schema=SharedTagSchema)

    operations_by_name = {
        "create": ("/nodes", _create_operations(openapi_version)),
        "get": ("/nodes/{node_id}", _get_operations(openapi_version)),
    }
    for name in registration_order:
        path, operations = operations_by_name[name]
        spec.path(path, operations=operations)
    return spec, plugin


def assert_direction_contract(doc: dict[str, Any], major: int) -> RefTracer:
    """Trace the document and verify the request/response/manual contract."""
    _optional_real_validator(doc)
    tracer = RefTracer(doc)
    refs = tracer.assert_all_refs_resolve()

    schemas = tracer.schema_section
    expected_prefix = "#/definitions/" if major == 2 else "#/components/schemas/"
    assert set(refs), "expected references in generated document"
    for component_name in (LOAD_COMPONENT, DUMP_COMPONENT, MANUAL_COMPONENT):
        assert component_name in schemas, (
            f"missing component {component_name!r}; have {sorted(schemas)}"
        )

    request_ref = _request_ref(doc)
    create_response_ref = _response_ref(doc, "/nodes", "post", "201")
    get_response_ref = _response_ref(
        doc, "/nodes/{node_id}", "get", "200"
    )

    # Every entry point points at the direction-correct component with the
    # version-specific reference prefix.
    assert request_ref == f"{expected_prefix}{LOAD_COMPONENT}"
    assert create_response_ref == f"{expected_prefix}{DUMP_COMPONENT}"
    assert get_response_ref == f"{expected_prefix}{DUMP_COMPONENT}"

    load_def = schemas[LOAD_COMPONENT]
    dump_def = schemas[DUMP_COMPONENT]
    manual_def = schemas[MANUAL_COMPONENT]

    # Re-reading through the real pointer returns the exact registered objects.
    assert tracer.resolve(request_ref) is load_def
    assert tracer.resolve(get_response_ref) is dump_def

    # --- Request/write fields -------------------------------------------------
    load_properties = load_def["properties"]
    assert set(load_properties) == EXPECTED_LOAD_FIELDS
    assert "id" not in load_properties
    assert load_def.get("required") == ["name"]
    if major >= 3:
        # Field-level load_only semantics are preserved as writeOnly markers
        # inside the dedicated request component.
        assert load_properties["write_secret"].get("writeOnly") is True
    else:
        # OpenAPI 2 has no writeOnly keyword; the field is simply writable.
        assert "writeOnly" not in load_properties["write_secret"]

    # --- Response/public fields ----------------------------------------------
    dump_properties = dump_def["properties"]
    assert set(dump_properties) == EXPECTED_DUMP_FIELDS
    assert "write_secret" not in dump_properties
    assert dump_def.get("required") == ["name"]
    assert dump_properties["id"].get("readOnly") is True

    # --- Recursive nesting stays in the same direction -----------------------
    load_children_items = load_properties["children"]["items"]
    dump_children_items = dump_properties["children"]["items"]
    assert load_children_items == {"$ref": request_ref}
    assert dump_children_items == {"$ref": get_response_ref}
    # The recursive reference resolves back to the same direction component.
    assert tracer.resolve(load_children_items["$ref"]) is load_def
    assert tracer.resolve(dump_children_items["$ref"]) is dump_def

    # --- The manual shared component is shared, not direction-split ----------
    assert load_properties["tags"]["items"] == {
        "$ref": f"{expected_prefix}{MANUAL_COMPONENT}"
    }
    assert dump_properties["tags"]["items"] == {
        "$ref": f"{expected_prefix}{MANUAL_COMPONENT}"
    }
    assert set(manual_def["properties"]) == EXPECTED_MANUAL_FIELDS
    assert "Load" not in MANUAL_COMPONENT and "Dump" not in MANUAL_COMPONENT
    assert f"{MANUAL_COMPONENT}Load" not in schemas
    assert f"{MANUAL_COMPONENT}Dump" not in schemas

    # --- Stable identity for repeated same-direction reuse --------------------
    # The create response and the get response reuse the very same dump component.
    assert create_response_ref == get_response_ref
    assert tracer.resolve(create_response_ref) is dump_def
    load_ref_occurrences = [r for r in refs if r == request_ref]
    dump_ref_occurrences = [r for r in refs if r == get_response_ref]
    assert len(load_ref_occurrences) >= 2  # request body + recursive children
    assert len(dump_ref_occurrences) >= 3  # two responses + recursive children

    # --- The two directions must not be merged --------------------------------
    assert load_def is not dump_def
    load_closure = tracer.reachable_schema_names(request_ref)
    dump_closure = tracer.reachable_schema_names(get_response_ref)
    assert load_closure == {LOAD_COMPONENT, MANUAL_COMPONENT}
    assert dump_closure == {DUMP_COMPONENT, MANUAL_COMPONENT}
    assert DUMP_COMPONENT not in load_closure
    assert LOAD_COMPONENT not in dump_closure
    # A textual scan of each definition must never mention the other direction.
    assert DUMP_COMPONENT not in json.dumps(load_def)
    assert LOAD_COMPONENT not in json.dumps(dump_def)

    # The whole document must be JSON-serializable (no marshmallow objects left).
    json.dumps(doc)
    return tracer


def test_prompt_scenario_openapi2_and_3_opposite_order():
    """The exact acceptance scenario from the task prompt."""
    # OpenAPI 2.x: the request interface is registered first, response second.
    spec_v2, _plugin_v2 = build_direction_spec("2.0", ["create", "get"])
    doc_v2 = spec_v2.to_dict()
    assert doc_v2["swagger"] == "2.0"
    assert_direction_contract(doc_v2, major=2)

    # OpenAPI 3.x: the two interfaces are registered in the opposite order.
    spec_v3, _plugin_v3 = build_direction_spec("3.0.3", ["get", "create"])
    doc_v3 = spec_v3.to_dict()
    assert doc_v3["openapi"].startswith("3.0.")
    assert_direction_contract(doc_v3, major=3)


@pytest.mark.parametrize("openapi_version", ["2.0", "3.0.3"])
@pytest.mark.parametrize("order", [["create", "get"], ["get", "create"]])
def test_registration_order_is_irrelevant(openapi_version, order):
    """Swapping interface registration order must not change the contract."""
    other_order = ["get", "create"] if order == ["create", "get"] else [
        "create",
        "get",
    ]
    doc_a = build_direction_spec(openapi_version, order)[0].to_dict()
    doc_b = build_direction_spec(openapi_version, other_order)[0].to_dict()

    # Component definitions are identical regardless of registration order.
    section_a = RefTracer(doc_a).schema_section
    section_b = RefTracer(doc_b).schema_section
    assert section_a[LOAD_COMPONENT] == section_b[LOAD_COMPONENT]
    assert section_a[DUMP_COMPONENT] == section_b[DUMP_COMPONENT]
    assert section_a[MANUAL_COMPONENT] == section_b[MANUAL_COMPONENT]

    # The complete documents are equivalent once key ordering is normalized.
    assert json.dumps(doc_a, sort_keys=True) == json.dumps(
        doc_b, sort_keys=True
    )

    # And every ordering still satisfies the traced contract.
    assert_direction_contract(doc_a, major=int(openapi_version.split(".")[0]))
    assert_direction_contract(doc_b, major=int(openapi_version.split(".")[0]))


def test_direction_aware_is_opt_in_and_default_keeps_single_component():
    """Without the flag the legacy merged single-component behavior holds."""
    spec, plugin = build_direction_spec(
        "3.0.3", ["get", "create"], direction_aware=False
    )
    doc = spec.to_dict()
    schemas = doc["components"]["schemas"]

    # Only the manual component and one merged model component exist.
    assert set(schemas) == {"SharedTag", "RecursiveNode"}
    assert plugin.converter.direction_refs["load"] == {}
    assert plugin.converter.direction_refs["dump"] == {}

    merged = schemas["RecursiveNode"]
    assert set(merged["properties"]) == {
        "id",
        "name",
        "write_secret",
        "children",
        "tags",
    }
    assert merged["properties"]["id"]["readOnly"] is True
    assert merged["properties"]["write_secret"]["writeOnly"] is True

    # Request and both response usages share the same neutral reference.
    request_ref = _request_ref(doc)
    assert request_ref == "#/components/schemas/RecursiveNode"
    assert _response_ref(doc, "/nodes", "post", "201") == request_ref
    assert _response_ref(doc, "/nodes/{node_id}", "get", "200") == request_ref
    # The manually registered shared component is referenced from the merged
    # model's nested tags field through the neutral cache.
    merged_tags_items = merged["properties"]["tags"]["items"]
    assert merged_tags_items == {"$ref": "#/components/schemas/SharedTag"}

    RefTracer(doc).assert_all_refs_resolve()


def test_custom_direction_name_resolver_and_aliases():
    """A custom naming callable drives both the component names and refs."""

    def direction_name(schema: Any, direction: str) -> str:
        return f"NodeContract_{direction}"

    spec, _plugin = build_direction_spec(
        "3.0.3",
        ["create", "get"],
        direction_name_resolver=direction_name,
    )
    doc = spec.to_dict()
    schemas = doc["components"]["schemas"]
    assert "NodeContract_load" in schemas
    assert "NodeContract_dump" in schemas
    assert "RecursiveNodeLoad" not in schemas
    assert _request_ref(doc) == "#/components/schemas/NodeContract_load"
    assert _response_ref(doc, "/nodes/{node_id}", "get", "200") == (
        "#/components/schemas/NodeContract_dump"
    )
    # Recursive children follow the custom direction names.
    load_def = schemas["NodeContract_load"]
    assert load_def["properties"]["children"]["items"] == {
        "$ref": "#/components/schemas/NodeContract_load"
    }

    # Direction vocabulary aliases and validation.
    assert normalize_direction("request") == "load"
    assert normalize_direction("Response") == "dump"
    assert normalize_direction(None) is None
    with pytest.raises(ValueError):
        normalize_direction("sideways")


def test_explicit_direction_resolution_on_converter():
    """The converter API accepts a direction directly and stays cache-stable."""
    plugin = MarshmallowPlugin(direction_aware=True)
    spec = APISpec(
        title="Direct", version="1", openapi_version="3.0.3", plugins=[plugin]
    )
    # The manually registered shared component must be honored even when the
    # direction-specific entry points are used directly.
    spec.components.schema(MANUAL_COMPONENT, schema=SharedTagSchema)
    converter = plugin.converter
    first = converter.resolve_nested_schema(RecursiveNodeSchema, direction="load")
    second = converter.resolve_nested_schema(RecursiveNodeSchema, direction="load")
    assert first == second == {"$ref": "#/components/schemas/RecursiveNodeLoad"}
    dump_ref = converter.resolve_nested_schema(
        RecursiveNodeSchema, direction="response"
    )
    assert dump_ref == {"$ref": "#/components/schemas/RecursiveNodeDump"}
    assert set(spec.to_dict()["components"]["schemas"]) == {
        "RecursiveNodeLoad",
        "RecursiveNodeDump",
        MANUAL_COMPONENT,
    }
    # The manual component is shared by both directions' tag lists.
    load_def = spec.to_dict()["components"]["schemas"]["RecursiveNodeLoad"]
    assert load_def["properties"]["tags"]["items"] == {
        "$ref": "#/components/schemas/SharedTag"
    }


@pytest.mark.parametrize("openapi_version", ["2.0", "3.0.3"])
def test_explicit_manual_component_references_are_traced(openapi_version):
    """A manual component is reachable via name strings and raw ``$ref``."""
    major = int(openapi_version.split(".")[0])
    plugin = MarshmallowPlugin(direction_aware=True)
    spec = APISpec(
        title="Manual refs",
        version="1",
        openapi_version=openapi_version,
        plugins=[plugin],
    )
    spec.components.schema(MANUAL_COMPONENT, schema=SharedTagSchema)
    manual_ref = build_reference("schema", major, MANUAL_COMPONENT)["$ref"]

    if major == 2:
        by_name = {
            "get": {
                "responses": {
                    "200": {"description": "ok", "schema": MANUAL_COMPONENT}
                }
            }
        }
        by_ref = {
            "get": {
                "responses": {
                    "200": {
                        "description": "ok",
                        "schema": {"$ref": manual_ref},
                    }
                }
            }
        }
    else:
        by_name = {
            "get": {
                "responses": {
                    "200": {
                        "description": "ok",
                        "content": {
                            "application/json": {"schema": MANUAL_COMPONENT}
                        },
                    }
                }
            }
        }
        by_ref = {
            "get": {
                "responses": {
                    "200": {
                        "description": "ok",
                        "content": {
                            "application/json": {"schema": {"$ref": manual_ref}}
                        },
                    }
                }
            }
        }

    spec.path("/tags/by-name", operations=by_name)
    spec.path("/tags/by-ref", operations=by_ref)
    doc = spec.to_dict()
    tracer = RefTracer(doc)
    tracer.assert_all_refs_resolve()

    name_response = doc["paths"]["/tags/by-name"]["get"]["responses"]["200"]
    ref_response = doc["paths"]["/tags/by-ref"]["get"]["responses"]["200"]
    if major == 2:
        name_target_ref = name_response["schema"]["$ref"]
        ref_target_ref = ref_response["schema"]["$ref"]
    else:
        name_target_ref = name_response["content"]["application/json"]["schema"]["$ref"]
        ref_target_ref = ref_response["content"]["application/json"]["schema"]["$ref"]

    assert name_target_ref == manual_ref
    assert ref_target_ref == manual_ref
    assert tracer.resolve(manual_ref) is tracer.schema_section[MANUAL_COMPONENT]
    _optional_real_validator(doc)


def run_acceptance() -> None:
    """Run the headline scenario and print the traced contract summary."""
    print("Building OpenAPI 2.0 document (registration order: create, get)...")
    doc_v2 = build_direction_spec("2.0", ["create", "get"])[0].to_dict()
    tracer_v2 = assert_direction_contract(doc_v2, major=2)
    print(f"  refs traced: {len(tracer_v2.assert_all_refs_resolve())}")
    print("  schemas:", sorted(tracer_v2.schema_section))

    print("Building OpenAPI 3.0.3 document (registration order: get, create)...")
    doc_v3 = build_direction_spec("3.0.3", ["get", "create"])[0].to_dict()
    tracer_v3 = assert_direction_contract(doc_v3, major=3)
    print(f"  refs traced: {len(tracer_v3.assert_all_refs_resolve())}")
    print("  schemas:", sorted(tracer_v3.schema_section))

    print("\nRequest (load) fields:", sorted(EXPECTED_LOAD_FIELDS))
    print("Response (dump) fields:", sorted(EXPECTED_DUMP_FIELDS))
    print("Manual shared fields:", sorted(EXPECTED_MANUAL_FIELDS))
    print("\nALL DIRECTION CONTRACT CHECKS PASSED")


if __name__ == "__main__":
    run_acceptance()
