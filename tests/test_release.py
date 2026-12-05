"""Tests for opt-in release checks of exported OpenAPI documents."""

from copy import deepcopy

import pytest

from apispec import APISpec, BasePlugin
from apispec.release import (
    APPROVED,
    CHANGED,
    MISSING,
    RESOLVED_AT_OUTPUT,
    build_release_plan,
    check_release,
    check_releases,
    pending_components,
)

OPENAPI_VERSIONS = ("2.0", "3.0.3")


def get_schemas(spec):
    exported = spec.to_dict()
    if spec.openapi_version.major < 3:
        return exported.get("definitions", {})
    return exported.get("components", {}).get("schemas", {})


class LateRegistrationPlugin(BasePlugin):
    """Register a schema from a path keyword instead of at schema() time."""

    def __init__(self):
        self.spec = None
        self.registrations = []

    def init_spec(self, spec):
        self.spec = spec

    def path_helper(self, path, operations, parameters, **kwargs):
        if "register_schema" in kwargs:
            name, definition = kwargs["register_schema"]
            self.registrations.append(name)
            self.spec.components.schema(name, deepcopy(definition))
        return path


def build_document(
    definition,
    *,
    openapi_version="3.0.3",
    unresolved=False,
    register=True,
):
    plugin = LateRegistrationPlugin()
    spec = APISpec(
        title="Release",
        version="1.0",
        openapi_version=openapi_version,
        plugins=[plugin],
    )
    schema = {"type": "object", "properties": definition}
    if openapi_version == "2.0":
        response = {"description": "ok", "schema": "Shared"}
    else:
        response = {
            "description": "ok",
            "content": {"application/json": {"schema": "Shared"}},
        }
    kwargs = {"register_schema": ("Shared", schema)} if register else {}
    spec.path(
        "/subject",
        operations={"get": {"responses": {"200": response}}},
        **kwargs,
    )
    if unresolved:
        if openapi_version == "2.0":
            response = {"description": "missing", "schema": "Undefined"}
        else:
            response = {
                "description": "missing",
                "content": {"application/json": {"schema": "Undefined"}},
            }
        spec.path("/missing", operations={"get": {"responses": {"200": response}}})
    return spec


@pytest.mark.parametrize("openapi_version", OPENAPI_VERSIONS)
def test_default_export_is_unchanged_without_release_check(openapi_version):
    spec = build_document({"name": {"type": "string"}}, openapi_version=openapi_version)
    exported = spec.to_dict()
    assert get_schemas(spec)["Shared"] == {
        "type": "object",
        "properties": {"name": {"type": "string"}},
    }
    # The opt-in check is read-only and does not alter the exported document.
    plan = spec.release_plan(build="approved")
    report = spec.release_check(plan, build="approved")
    assert report.passed is True
    assert spec.to_dict() == exported


@pytest.mark.parametrize("openapi_version", OPENAPI_VERSIONS)
def test_release_plan_records_scope_and_concrete_definition(openapi_version):
    spec = build_document({"name": {"type": "string"}}, openapi_version=openapi_version)
    plan = spec.release_plan(build="approved")
    assert plan.build == "approved"
    assert len(plan.components) == 1
    planned = plan.components[0]
    expected_scope = (
        "components/schemas" if openapi_version == "3.0.3" else "definitions"
    )
    assert planned.scope == expected_scope
    assert planned.name == "Shared"
    assert planned.component_type == "schema"
    assert planned.definition == {
        "type": "object",
        "properties": {"name": {"type": "string"}},
    }
    expected_ref = (
        "#/components/schemas/Shared"
        if openapi_version == "3.0.3"
        else "#/definitions/Shared"
    )
    assert planned.ref == expected_ref


@pytest.mark.parametrize("openapi_version", OPENAPI_VERSIONS)
def test_check_binds_the_definition_the_reference_targets(openapi_version):
    spec = build_document({"name": {"type": "string"}}, openapi_version=openapi_version)
    plan = spec.release_plan(build="approved")
    report = spec.release_check(plan, build="approved")

    binding = report.bindings[0]
    assert binding.status == APPROVED
    assert binding.matches_approved is True
    assert binding.scope == (
        "components/schemas" if openapi_version == "3.0.3" else "definitions"
    )
    assert binding.name == "Shared"
    assert binding.exported is True
    assert binding.defined_at == "document"
    # The bound definition comes from the exported document, not a plugin.
    assert binding.component_definition == get_schemas(spec)["Shared"]
    assert binding.approved_definition == binding.component_definition
    assert report.approved == (binding,)


@pytest.mark.parametrize("openapi_version", OPENAPI_VERSIONS)
def test_same_ref_in_two_builds_binds_to_their_own_definitions(openapi_version):
    approved_spec = build_document(
        {"name": {"type": "string"}}, openapi_version=openapi_version
    )
    changed_spec = build_document(
        {"name": {"type": "string"}, "active": {"type": "boolean"}},
        openapi_version=openapi_version,
    )
    plan = approved_spec.release_plan(build="approved")
    approval = approved_spec.release_check(plan, build="approved")
    review = changed_spec.release_check(plan, build="changed")

    approved_binding = approval.bindings[0]
    changed_binding = review.bindings[0]
    assert approved_binding.ref == changed_binding.ref
    assert approved_binding.scope == changed_binding.scope
    assert approved_binding.name == changed_binding.name

    assert approved_binding.status == APPROVED
    assert changed_binding.status == CHANGED
    assert changed_binding.matches_approved is False
    assert changed_binding.component_definition == get_schemas(changed_spec)["Shared"]
    assert changed_binding.component_definition != (
        approved_binding.component_definition
    )
    assert review.passed is False
    assert review.changed == (changed_binding,)


@pytest.mark.parametrize("openapi_version", OPENAPI_VERSIONS)
def test_unresolved_reference_is_reported_as_missing(openapi_version):
    spec = build_document(
        {"name": {"type": "string"}}, openapi_version=openapi_version, unresolved=True
    )
    plan = spec.release_plan(build="approved")
    report = spec.release_check(plan, build="approved")

    statuses = {binding.status for binding in report.bindings}
    assert statuses == {APPROVED, MISSING}
    missing = report.missing[0]
    assert missing.name == "Undefined"
    assert missing.exported is False
    assert missing.definition is None
    assert missing.component_definition is None
    assert report.passed is False
    assert report.to_dict()["summary"]["missing"] == 1


@pytest.mark.parametrize("openapi_version", OPENAPI_VERSIONS)
def test_unapproved_component_is_distinct_from_missing(openapi_version):
    approved_spec = build_document(
        {"name": {"type": "string"}}, openapi_version=openapi_version
    )
    other_spec = build_document(
        {"name": {"type": "string"}}, openapi_version=openapi_version
    )
    other_spec.components.schema(
        "Extra",
        {"type": "object", "properties": {"code": {"type": "string"}}},
    )
    other_spec.path(
        "/extra",
        operations={
            "get": {
                "responses": {
                    "200": (
                        {"description": "extra", "schema": "Extra"}
                        if openapi_version == "2.0"
                        else {
                            "description": "extra",
                            "content": {"application/json": {"schema": "Extra"}},
                        }
                    )
                }
            }
        },
    )
    plan = approved_spec.release_plan(build="approved")
    report = other_spec.release_check(plan, build="other")

    assert len(report.unapproved) == 1
    assert report.unapproved[0].name == "Extra"
    assert report.unapproved[0].definition == {
        "type": "object",
        "properties": {"code": {"type": "string"}},
    }
    assert report.missing == ()


@pytest.mark.parametrize("openapi_version", OPENAPI_VERSIONS)
def test_deferred_definition_is_resolved_at_output_not_missing(openapi_version):
    spec = APISpec(
        title="Deferred",
        version="1.0",
        openapi_version=openapi_version,
    )
    spec.components.schema(
        "Deferred",
        {"type": "object", "properties": {"name": {"type": "string"}}},
        lazy=True,
    )
    ref = (
        {"$ref": "#/components/schemas/Deferred"}
        if openapi_version == "3.0.3"
        else {"$ref": "#/definitions/Deferred"}
    )
    response = (
        {"description": "ok", "content": {"application/json": {"schema": ref}}}
        if openapi_version == "3.0.3"
        else {"description": "ok", "schema": ref}
    )
    spec.path("/deferred", operations={"get": {"responses": {"200": response}}})

    exported_before = deepcopy(spec.to_dict())
    assert "Deferred" not in get_schemas(spec)
    plan = spec.release_plan(build="deferred")
    report = spec.release_check(plan, build="deferred")

    binding = report.bindings[0]
    assert binding.status == RESOLVED_AT_OUTPUT
    assert binding.exported is False
    assert binding.defined_at == "pending"
    assert binding.component_definition == {
        "type": "object",
        "properties": {"name": {"type": "string"}},
    }
    assert binding.definition == binding.component_definition
    assert report.missing == ()
    assert report.to_dict()["summary"]["resolved_at_output"] == 1
    # The check neither publishes the deferred component nor mutates output.
    assert spec.to_dict() == exported_before
    assert "Deferred" not in get_schemas(spec)


def test_plan_round_trips_through_dict():
    spec = build_document({"name": {"type": "string"}})
    plan = spec.release_plan(build="approved")
    restored_from_plan = check_release(plan.to_dict(), spec.to_dict(), build="restored")
    assert restored_from_plan.passed is True
    assert restored_from_plan.approved[0].component_definition == (
        plan.components[0].definition
    )
    # Rebuilding a plan from the same exported dict yields the same bindings.
    assert build_release_plan(deepcopy(spec.to_dict())).components == plan.components


@pytest.mark.parametrize("openapi_version", OPENAPI_VERSIONS)
def test_check_releases_keeps_two_independent_builds_apart(openapi_version):
    approved_spec = build_document(
        {"name": {"type": "string"}}, openapi_version=openapi_version
    )
    changed_spec = build_document(
        {"name": {"type": "string"}, "extra": {"type": "integer"}},
        openapi_version=openapi_version,
    )
    plan = approved_spec.release_plan(build="approved")
    audit = check_releases(
        plan,
        {
            "approved": approved_spec.to_dict(),
            "changed": changed_spec.to_dict(),
        },
    )
    assert audit.passed is False
    assert audit.reports["approved"].passed is True
    assert audit.reports["approved"].approved
    assert audit.reports["changed"].changed
    assert (
        audit.reports["changed"].bindings[0].component_definition
        == (get_schemas(changed_spec)["Shared"])
    )


def test_pending_components_are_read_from_lazy_buffers_only():
    spec = APISpec(title="Pending", version="1.0", openapi_version="3.0.3")
    spec.components.schema("Published", {"type": "string"})
    spec.components.schema("Lazy", {"type": "integer"}, lazy=True)
    pending = pending_components(spec.components)
    assert set(pending) == {("components/schemas", "Lazy")}
    assert pending[("components/schemas", "Lazy")] == {"type": "integer"}


@pytest.mark.parametrize("openapi_version", OPENAPI_VERSIONS)
def test_deferred_definition_published_at_output_is_bound(openapi_version):
    spec = build_document({"name": {"type": "string"}}, openapi_version=openapi_version)
    plan = spec.release_plan(build="approved")
    report = spec.release_check(plan, build="approved")
    binding = report.bindings[0]
    assert binding.status == APPROVED
    assert binding.defined_at == "document"
    assert binding.exported is True
    assert binding.component_definition == get_schemas(spec)["Shared"]


@pytest.mark.parametrize("openapi_version", OPENAPI_VERSIONS)
def test_late_registration_and_lazy_placeholder_are_distinguished(openapi_version):
    approved_spec = build_document(
        {"name": {"type": "string"}}, openapi_version=openapi_version
    )
    plan = approved_spec.release_plan(build="approved")

    # A lazy placeholder is registered first. The plugin then registers a real
    # definition with the same name, but referencing the component during
    # export resolves the placeholder over it. The check must bind to what the
    # document actually published.
    plugin = LateRegistrationPlugin()
    spec = APISpec(
        title="Release",
        version="1.0",
        openapi_version=openapi_version,
        plugins=[plugin],
    )
    spec.components.schema("Shared", {"type": "object"}, lazy=True)
    spec.path(
        "/register",
        operations={"get": {"responses": {"200": {"description": "ok"}}}},
        register_schema=(
            "Shared",
            {"type": "object", "properties": {"name": {"type": "string"}}},
        ),
    )
    response = (
        {"description": "ok", "schema": "Shared"}
        if openapi_version == "2.0"
        else {
            "description": "ok",
            "content": {"application/json": {"schema": "Shared"}},
        }
    )
    spec.path("/subject", operations={"get": {"responses": {"200": response}}})

    report = spec.release_check(plan, build="candidate")
    binding = report.bindings[0]
    assert binding.status == CHANGED
    assert binding.defined_at == "document"
    assert binding.component_definition == {"type": "object"}
    assert binding.approved_definition == {
        "type": "object",
        "properties": {"name": {"type": "string"}},
    }
