"""Release freeze regression for the document hand-off boundary.

The integrator generates both OpenAPI 2 and OpenAPI 3 documents with
``APISpec``.  The sign-off consumer keeps the object returned by the
generation entry point, while the compatibility consumer receives its own
document and adds/edits extension fields on it.  Later the project registers
another method on the same path and exports again.

Each generated document must be an independently processable deep copy:

* the signed object keeps the content it was frozen with, even after the
  compatibility tool edits its own copy and after later generations;
* the compatibility document keeps the edits made by that consumer;
* every later export still uses the registered paths, components and
  extension dictionaries, and additionally contains the late-registered
  method.

A generation entry point that only copies the outermost mapping (a shallow
"double") shares nested operations, component properties and extension
dictionaries between consumers, so the identity and deep-mutation assertions
below fail against it.
"""

from __future__ import annotations

import copy

import pytest
import yaml

from apispec import APISpec
from apispec.utils import build_reference

PATH = "/pets/{pet_id}"
PET_COMPONENT = "Pet"

TITLE = "Release Freeze API"
VERSION = "1.4.2"

GET_DESCRIPTION = "Fetch one registered pet, including its nested tag."
PATCH_DESCRIPTION = "Apply a registered partial update to a pet."
DELETE_DESCRIPTION = "Remove a registered pet."

PET_DESCRIPTION = "Registered shared pet component with nested values."
TAG_LABEL_DEFAULT = "registered-tag-label"
PAGE_NEXT_DESCRIPTION = "Registered nested pagination cursor."
CONFIRMATION_CODE_DEFAULT = "registered-confirmation-code"

REGISTERED_RELEASE_EXTENSION = {
    "channel": "stable",
    "nested": {"freeze": True, "owners": ["sign-off", "release-bot"]},
}
REGISTERED_CONSUMER_EXTENSION = {"audiences": ["sign-off", "compatibility"]}

COMPAT_GET_DESCRIPTION = "Compatibility tool rewrote the get operation."
COMPAT_PET_DESCRIPTION = "Compatibility tool edited the shared component."
COMPAT_TAG_LABEL = "compat-tag-label"
COMPAT_PAGE_NEXT = "Compatibility tool touched a nested response value."
COMPAT_EXTENSION_KEY = "x-compat-patch"


def pet_component_schema() -> dict:
    """A short shared component with a nested object property."""
    return {
        "type": "object",
        "description": PET_DESCRIPTION,
        "properties": {
            "id": {"type": "integer", "format": "int64"},
            "name": {"type": "string"},
            "tag": {
                "type": "object",
                "description": "Nested tag object inside the shared component.",
                "properties": {
                    "label": {"type": "string", "default": TAG_LABEL_DEFAULT},
                    "score": {"type": "number"},
                },
            },
        },
    }


def nested_response_schema(*, with_confirmation: bool = False) -> dict:
    """Response schema with a nested inline envelope and a shared ref."""
    properties = {
        "pet": PET_COMPONENT,
        "page": {
            "type": "object",
            "description": "Nested pagination envelope in the response.",
            "properties": {
                "next": {"type": "string", "description": PAGE_NEXT_DESCRIPTION},
                "total": {"type": "integer"},
            },
        },
    }
    if with_confirmation:
        properties["confirmation"] = {
            "type": "object",
            "description": "Nested confirmation envelope for the new method.",
            "properties": {
                "code": {
                    "type": "string",
                    "default": CONFIRMATION_CODE_DEFAULT,
                }
            },
        }
    return {"type": "object", "properties": properties}


def make_operation(
    openapi_major: int, description: str, operation_id: str, **schema_kwargs
) -> dict:
    response_schema = nested_response_schema(**schema_kwargs)
    if openapi_major < 3:
        response = {"description": f"{description} response", "schema": response_schema}
    else:
        response = {
            "description": f"{description} response",
            "content": {"application/json": {"schema": response_schema}},
        }
    return {
        "operationId": operation_id,
        "description": description,
        "responses": {"200": response},
    }


def build_release_spec(openapi_version: str) -> APISpec:
    spec = APISpec(
        title=TITLE,
        version=VERSION,
        openapi_version=openapi_version,
        **{
            "x-release": copy.deepcopy(REGISTERED_RELEASE_EXTENSION),
            "x-consumers": copy.deepcopy(REGISTERED_CONSUMER_EXTENSION),
        },
    )
    spec.components.schema(PET_COMPONENT, pet_component_schema())
    spec.path(
        PATH,
        operations={
            "get": make_operation(
                spec.openapi_version.major, GET_DESCRIPTION, "getPet"
            ),
            "patch": make_operation(
                spec.openapi_version.major, PATCH_DESCRIPTION, "patchPet"
            ),
        },
    )
    return spec


def schema_root(document: dict, openapi_major: int) -> dict:
    """Return the mapping that holds named schemas for the OAS version."""
    if openapi_major < 3:
        return document["definitions"]
    return document["components"]["schemas"]


def response_schema_of(operation: dict, openapi_major: int) -> dict:
    response = operation["responses"]["200"]
    if openapi_major < 3:
        return response["schema"]
    return response["content"]["application/json"]["schema"]


def assert_registered_nested_values(document: dict, openapi_major: int) -> None:
    """Every regenerated nested value must still be the registered content."""
    path_item = document["paths"][PATH]
    assert path_item["get"]["description"] == GET_DESCRIPTION
    assert path_item["patch"]["description"] == PATCH_DESCRIPTION

    get_schema = response_schema_of(path_item["get"], openapi_major)
    assert (
        get_schema["properties"]["page"]["properties"]["next"]["description"]
        == PAGE_NEXT_DESCRIPTION
    )
    patch_schema = response_schema_of(path_item["patch"], openapi_major)
    assert (
        patch_schema["properties"]["page"]["properties"]["next"]["description"]
        == PAGE_NEXT_DESCRIPTION
    )

    pet = schema_root(document, openapi_major)[PET_COMPONENT]
    assert pet["description"] == PET_DESCRIPTION
    assert pet["properties"]["tag"]["properties"]["label"]["default"] == (
        TAG_LABEL_DEFAULT
    )

    expected_ref = build_reference("schema", openapi_major, PET_COMPONENT)
    assert get_schema["properties"]["pet"] == expected_ref
    assert (
        response_schema_of(path_item["patch"], openapi_major)["properties"]["pet"]
        == expected_ref
    )

    assert document["x-release"]["nested"]["freeze"] is True
    assert document["x-release"]["nested"]["owners"] == [
        "sign-off",
        "release-bot",
    ]
    assert document["x-consumers"] == REGISTERED_CONSUMER_EXTENSION
    assert COMPAT_EXTENSION_KEY not in document
    assert "x-compat-tool" not in path_item["get"]


@pytest.mark.parametrize("openapi_version", ["2.0", "3.0.3"])
def test_release_freeze_three_parties_keep_independent_content(openapi_version):
    spec = build_release_spec(openapi_version)
    major = spec.openapi_version.major

    # --- Party 1: sign-off tool keeps the object returned by the entry point.
    signed = spec.to_dict()
    signed_snapshot = copy.deepcopy(signed)
    signed_file_bytes = yaml.safe_dump(signed, sort_keys=False)

    signed_path_item = signed["paths"][PATH]
    assert set(signed_path_item) == {"get", "patch"}
    assert signed_path_item["get"]["description"] == GET_DESCRIPTION
    assert (
        schema_root(signed, major)[PET_COMPONENT]["properties"]["tag"]["properties"][
            "label"
        ]["default"]
        == TAG_LABEL_DEFAULT
    )

    # --- Party 2: compatibility tool gets another returned document and edits it.
    compat = spec.to_dict()

    # Distinct objects at every depth: an outer-only shallow copy shares these.
    assert compat is not signed
    assert compat["paths"] is not signed["paths"]
    compat_path_item = compat["paths"][PATH]
    assert compat_path_item is not signed_path_item
    assert compat_path_item["get"] is not signed_path_item["get"]
    assert response_schema_of(compat_path_item["get"], major) is not response_schema_of(
        signed_path_item["get"], major
    )
    compat_pet = schema_root(compat, major)[PET_COMPONENT]
    signed_pet = schema_root(signed, major)[PET_COMPONENT]
    assert compat_pet is not signed_pet
    assert (
        compat_pet["properties"]["tag"]["properties"]["label"]
        is not signed_pet["properties"]["tag"]["properties"]["label"]
    )
    assert compat["x-release"] is not signed["x-release"]
    assert compat["x-release"]["nested"] is not signed["x-release"]["nested"]

    compat_get = compat_path_item["get"]
    compat_get["description"] = COMPAT_GET_DESCRIPTION
    compat_get["x-compat-tool"] = {
        "applied": True,
        "touched": ["operation-description", "extensions"],
    }
    compat_get_schema = response_schema_of(compat_get, major)
    compat_get_schema["properties"]["page"]["properties"]["next"]["description"] = (
        COMPAT_PAGE_NEXT
    )

    compat_pet["description"] = COMPAT_PET_DESCRIPTION
    compat_pet["properties"]["tag"]["properties"]["label"]["default"] = COMPAT_TAG_LABEL

    compat["x-release"]["nested"]["freeze"] = False
    compat["x-release"]["nested"]["owners"].append("compatibility-tool")
    compat[COMPAT_EXTENSION_KEY] = {
        "by": "compatibility-tool",
        "nested": {"added": True},
    }

    # The compatibility document stays a valid, independently processable tree.
    yaml.safe_dump(compat)
    copy.deepcopy(compat)

    # --- Party 1 must be untouched: object content and serialized file bytes.
    assert signed == signed_snapshot
    assert yaml.safe_dump(signed, sort_keys=False) == signed_file_bytes
    assert set(signed["paths"][PATH]) == {"get", "patch"}
    assert signed["paths"][PATH]["get"]["description"] == GET_DESCRIPTION
    assert "x-compat-tool" not in signed["paths"][PATH]["get"]
    assert (
        response_schema_of(signed["paths"][PATH]["get"], major)["properties"]["page"][
            "properties"
        ]["next"]["description"]
        == PAGE_NEXT_DESCRIPTION
    )
    assert schema_root(signed, major)[PET_COMPONENT]["description"] == PET_DESCRIPTION
    assert (
        schema_root(signed, major)[PET_COMPONENT]["properties"]["tag"]["properties"][
            "label"
        ]["default"]
        == TAG_LABEL_DEFAULT
    )
    assert signed["x-release"]["nested"]["freeze"] is True
    assert signed["x-release"]["nested"]["owners"] == [
        "sign-off",
        "release-bot",
    ]
    assert COMPAT_EXTENSION_KEY not in signed

    # --- Party 2 keeps exactly the edits the compatibility tool made.
    assert compat["paths"][PATH]["get"]["description"] == COMPAT_GET_DESCRIPTION
    assert compat["paths"][PATH]["get"]["x-compat-tool"]["applied"] is True
    assert (
        response_schema_of(compat["paths"][PATH]["get"], major)["properties"]["page"][
            "properties"
        ]["next"]["description"]
        == COMPAT_PAGE_NEXT
    )
    assert schema_root(compat, major)[PET_COMPONENT]["description"] == (
        COMPAT_PET_DESCRIPTION
    )
    assert (
        schema_root(compat, major)[PET_COMPONENT]["properties"]["tag"]["properties"][
            "label"
        ]["default"]
        == COMPAT_TAG_LABEL
    )
    assert compat["x-release"]["nested"]["freeze"] is False
    assert "compatibility-tool" in compat["x-release"]["nested"]["owners"]
    assert compat[COMPAT_EXTENSION_KEY]["nested"]["added"] is True
    assert set(compat["paths"][PATH]) == {"get", "patch"}

    # --- The registered project state never absorbed the consumer edits.
    assert spec.components.schemas[PET_COMPONENT]["description"] == PET_DESCRIPTION
    assert (
        spec.components.schemas[PET_COMPONENT]["properties"]["tag"]["properties"][
            "label"
        ]["default"]
        == TAG_LABEL_DEFAULT
    )
    assert spec.options["x-release"]["nested"]["freeze"] is True
    assert spec.options["x-release"]["nested"]["owners"] == [
        "sign-off",
        "release-bot",
    ]
    assert COMPAT_EXTENSION_KEY not in spec.options
    assert set(spec._paths[PATH]) == {"get", "patch"}
    assert spec._paths[PATH]["get"]["description"] == GET_DESCRIPTION

    # --- Party 3: project entry registers one more method on the same path.
    spec.path(
        PATH,
        operations={
            "delete": make_operation(
                major, DELETE_DESCRIPTION, "deletePet", with_confirmation=True
            )
        },
    )

    fresh_first = spec.to_dict()
    fresh_second = spec.to_dict()

    # Both later exports are equal and independent of each other.
    assert fresh_first == fresh_second
    assert fresh_first is not fresh_second
    assert fresh_first["paths"] is not fresh_second["paths"]
    assert (
        schema_root(fresh_first, major)[PET_COMPONENT]
        is not schema_root(fresh_second, major)[PET_COMPONENT]
    )

    for fresh in (fresh_first, fresh_second):
        path_item = fresh["paths"][PATH]
        assert list(path_item) == ["get", "patch", "delete"]
        assert path_item["delete"]["description"] == DELETE_DESCRIPTION
        delete_schema = response_schema_of(path_item["delete"], major)
        assert (
            delete_schema["properties"]["confirmation"]["properties"]["code"]["default"]
            == CONFIRMATION_CODE_DEFAULT
        )
        # Regenerated content uses registered values, not compat edits.
        assert_registered_nested_values(fresh, major)
        # The late method references the same registered component, and the
        # reference resolves to the untouched nested component definition.
        assert delete_schema["properties"]["pet"] == build_reference(
            "schema", major, PET_COMPONENT
        )

    # The later generations are neither the frozen sign-off nor the edited copy.
    assert fresh_first != signed
    assert fresh_first != compat
    assert "delete" not in signed["paths"][PATH]
    assert "delete" not in compat["paths"][PATH]

    # The original signed file bytes remain frozen after the whole sequence.
    assert yaml.safe_dump(signed, sort_keys=False) == signed_file_bytes


@pytest.mark.parametrize("openapi_version", ["2.0", "3.0.3"])
def test_each_generation_is_an_independent_deep_copy(openapi_version):
    spec = build_release_spec(openapi_version)
    major = spec.openapi_version.major

    first = spec.to_dict()
    second = spec.to_dict()
    assert first == second

    # Mutating a deep leaf of one returned document must not reach the other
    # document or the registered spec state.
    first_get = first["paths"][PATH]["get"]
    first_get["description"] = "mutated first copy"
    response_schema_of(first_get, major)["properties"]["page"]["properties"]["next"][
        "description"
    ] = "mutated nested response"
    schema_root(first, major)[PET_COMPONENT]["properties"]["tag"]["properties"][
        "label"
    ]["default"] = "mutated component leaf"
    first["x-release"]["nested"]["owners"].append("mutated-consumer")

    assert second["paths"][PATH]["get"]["description"] == GET_DESCRIPTION
    assert (
        response_schema_of(second["paths"][PATH]["get"], major)["properties"]["page"][
            "properties"
        ]["next"]["description"]
        == PAGE_NEXT_DESCRIPTION
    )
    assert (
        schema_root(second, major)[PET_COMPONENT]["properties"]["tag"]["properties"][
            "label"
        ]["default"]
        == TAG_LABEL_DEFAULT
    )
    assert second["x-release"]["nested"]["owners"] == [
        "sign-off",
        "release-bot",
    ]

    assert spec._paths[PATH]["get"]["description"] == GET_DESCRIPTION
    assert (
        spec.components.schemas[PET_COMPONENT]["properties"]["tag"]["properties"][
            "label"
        ]["default"]
        == TAG_LABEL_DEFAULT
    )
    assert spec.options["x-release"]["nested"]["owners"] == [
        "sign-off",
        "release-bot",
    ]

    # The second copy is still independently editable without touching first.
    second["paths"][PATH]["patch"]["description"] = "mutated second copy"
    assert first["paths"][PATH]["patch"]["description"] == PATCH_DESCRIPTION
