"""Opt-in release checks for generated OpenAPI documents.

The helpers in this module are read-only. They inspect the exported document
and bind every reference to the concrete definition and component scope found
in that document. Normal document generation does not use this module, so
plugins and ``APISpec.to_dict()`` keep their existing behavior unless a release
check is explicitly requested.

Component definitions are identified by their actual scope (for instance
``components/schemas`` or ``definitions``) and their name, never by the
reference string alone. Two independently built documents may therefore use
the same ``$ref`` while pointing at different definitions.
"""

from __future__ import annotations

import hashlib
import json
import typing
from collections.abc import Iterable, Iterator, Mapping
from copy import deepcopy
from dataclasses import dataclass
from urllib.parse import unquote

from .utils import COMPONENT_SUBSECTIONS

__all__ = [
    "ComponentBinding",
    "PlanReference",
    "PlannedComponent",
    "ReleaseAudit",
    "ReleasePlan",
    "ReleaseReport",
    "build_release_plan",
    "check_release",
    "check_releases",
    "pending_components",
]

#: Key identifying a component by its actual scope and name.
ComponentKey = tuple[str, str]

APPROVED = "approved"
CHANGED = "changed"
UNAPPROVED = "unapproved"
RESOLVED_AT_OUTPUT = "resolved_at_output"
MISSING = "missing"
EXTERNAL = "external"
NON_COMPONENT = "non_component"

_LEGACY_COMPONENT_SECTIONS = (
    "definitions",
    "parameters",
    "responses",
    "securityDefinitions",
)

_SECTION_COMPONENT_TYPES = {
    **{
        f"components/{section}": component_type
        for component_type, section in COMPONENT_SUBSECTIONS[3].items()
    },
    **{
        section: component_type
        for component_type, section in COMPONENT_SUBSECTIONS[2].items()
    },
}


def _escape_pointer(segment: str) -> str:
    return segment.replace("~", "~0").replace("/", "~1")


def _unescape_pointer(segment: str) -> str:
    return segment.replace("~1", "/").replace("~0", "~")


def _pointer(segments: Iterable[str]) -> str:
    escaped = "/".join(_escape_pointer(segment) for segment in segments)
    return f"#/{escaped}" if escaped else "#"


def _fingerprint(definition: typing.Any) -> str:
    payload = json.dumps(
        definition,
        sort_keys=True,
        ensure_ascii=False,
        separators=(",", ":"),
        default=repr,
    )
    return "sha256:" + hashlib.sha256(payload.encode("utf-8")).hexdigest()


def _walk_refs(
    node: typing.Any, pointer: tuple[str, ...] = ()
) -> Iterator[tuple[str, str]]:
    """Yield ``($ref string, JSON pointer of its occurrence)`` pairs."""
    if isinstance(node, Mapping):
        ref = node.get("$ref")
        if isinstance(ref, str):
            yield ref, _pointer(pointer)
        for key, value in node.items():
            if key != "$ref":
                yield from _walk_refs(value, (*pointer, str(key)))
    elif isinstance(node, list | tuple):
        for index, value in enumerate(node):
            yield from _walk_refs(value, (*pointer, str(index)))


def _split_ref(ref: str) -> tuple[tuple[str, ...] | None, bool]:
    """Return ``(segments, is_local)`` for a reference string.

    ``segments`` is ``None`` when the reference cannot be interpreted as a
    local JSON pointer. ``is_local`` is false for external references.
    """
    if not ref.startswith("#"):
        return None, False
    fragment = unquote(ref[1:])
    if not fragment:
        return (), True
    if not fragment.startswith("/"):
        return None, True
    return tuple(_unescape_pointer(part) for part in fragment[1:].split("/")), True


def _resolve(
    node: typing.Any, segments: Iterable[str] | None
) -> tuple[bool, typing.Any]:
    if segments is None:
        return False, None
    current = node
    for segment in segments:
        if isinstance(current, Mapping):
            if segment not in current:
                return False, None
            current = current[segment]
        elif isinstance(current, list | tuple):
            try:
                index = int(segment)
            except ValueError:
                return False, None
            if index < 0 or index >= len(current):
                return False, None
            current = current[index]
        else:
            return False, None
    return True, current


def _component_scopes(
    document: Mapping[str, typing.Any],
) -> tuple[dict[str, Mapping[str, typing.Any]], dict[str, str]]:
    """Return component scopes and scope -> component type."""
    scopes: dict[str, Mapping[str, typing.Any]] = {}
    component_types: dict[str, str] = {}

    components = document.get("components")
    if isinstance(components, Mapping):
        for section, value in components.items():
            if not isinstance(value, Mapping):
                continue
            scope = f"components/{section}"
            scopes[scope] = value
            component_types[scope] = _SECTION_COMPONENT_TYPES.get(scope, section)

    for section in _LEGACY_COMPONENT_SECTIONS:
        value = document.get(section)
        if isinstance(value, Mapping):
            scopes[section] = value
            component_types[section] = _SECTION_COMPONENT_TYPES.get(section, "schema")

    return scopes, component_types


def _component_target(
    segments: tuple[str, ...],
) -> tuple[str, str, str, int] | None:
    """Return ``(scope, name, component_type, prefix_length)`` for a ref."""
    if len(segments) >= 3 and segments[0] == "components":
        scope = f"components/{segments[1]}"
        component_type = _SECTION_COMPONENT_TYPES.get(scope, segments[1])
        return scope, segments[2], component_type, 3
    if len(segments) >= 2 and segments[0] in _LEGACY_COMPONENT_SECTIONS:
        scope = segments[0]
        component_type = _SECTION_COMPONENT_TYPES.get(scope, "schema")
        return scope, segments[1], component_type, 2
    return None


def _component_ref(scope: str, name: str) -> str:
    return _pointer([*scope.split("/"), name])


def _scope_for_type(components: typing.Any, obj_type: str) -> str | None:
    section = COMPONENT_SUBSECTIONS[components.openapi_version.major].get(obj_type)
    if section is None:
        return None
    if components.openapi_version.major >= 3:
        return f"components/{section}"
    return section


def pending_components(components: typing.Any) -> dict[ComponentKey, typing.Any]:
    """Return definitions deferred by ``Components`` but absent from output.

    These are the lazy component buffers. A reference to one of them has a
    concrete definition at output time even though the exported document does
    not publish that component. They are reported as
    :attr:`ReleaseReport.resolved_at_output`, separately from references that
    have no definition anywhere.
    """
    pending: dict[ComponentKey, typing.Any] = {}
    for obj_type, definitions in components._subsections_lazy.items():
        if not definitions:
            continue
        scope = _scope_for_type(components, obj_type)
        if scope is None:
            continue
        for name, definition in definitions.items():
            pending[(scope, name)] = deepcopy(definition)
    return pending


@dataclass(frozen=True)
class _ReferenceGroup:
    kind: str
    target: str
    pointers: tuple[str, ...]
    scope: str | None = None
    name: str | None = None
    component_type: str | None = None
    segments: tuple[str, ...] | None = None


def _reference_groups(
    document: Mapping[str, typing.Any],
) -> dict[tuple[str, str | None, str | None, str], _ReferenceGroup]:
    """Group reference occurrences by the target they resolve to."""
    _, component_types = _component_scopes(document)
    groups: dict[tuple[str, str | None, str | None, str], _ReferenceGroup] = {}
    for raw_ref, pointer in _walk_refs(document):
        segments, is_local = _split_ref(raw_ref)
        if not is_local:
            kind = EXTERNAL
            target = raw_ref
            scope = name = component_type = None
        elif segments is None:
            kind = NON_COMPONENT
            target = raw_ref
            scope = name = component_type = None
        else:
            target = _pointer(segments)
            component_target = _component_target(segments)
            if component_target is None:
                kind = NON_COMPONENT
                scope = name = component_type = None
            else:
                kind = "component"
                scope, name, component_type, _ = component_target
                component_type = component_types.get(scope, component_type)
        key = (kind, scope, name, target)
        existing = groups.get(key)
        if existing is None:
            groups[key] = _ReferenceGroup(
                kind=kind,
                target=target,
                pointers=(pointer,),
                scope=scope,
                name=name,
                component_type=component_type,
                segments=segments,
            )
        else:
            groups[key] = _ReferenceGroup(
                kind=existing.kind,
                target=existing.target,
                pointers=(*existing.pointers, pointer),
                scope=existing.scope,
                name=existing.name,
                component_type=existing.component_type,
                segments=existing.segments,
            )
    return groups


@dataclass(frozen=True)
class PlannedComponent:
    """A definition captured by an approval plan."""

    scope: str
    name: str
    component_type: str
    ref: str
    definition: typing.Any
    fingerprint: str

    def to_dict(self) -> dict[str, typing.Any]:
        return {
            "scope": self.scope,
            "name": self.name,
            "component_type": self.component_type,
            "ref": self.ref,
            "definition": deepcopy(self.definition),
            "fingerprint": self.fingerprint,
        }


@dataclass(frozen=True)
class PlanReference:
    """A reference occurrence captured by an approval plan."""

    ref: str
    target: str
    scope: str | None
    name: str | None
    component_type: str | None
    pointers: tuple[str, ...]
    definition: typing.Any
    fingerprint: str | None
    component_definition: typing.Any
    component_fingerprint: str | None

    def to_dict(self) -> dict[str, typing.Any]:
        return {
            "ref": self.ref,
            "target": self.target,
            "scope": self.scope,
            "name": self.name,
            "component_type": self.component_type,
            "pointers": list(self.pointers),
            "definition": deepcopy(self.definition),
            "fingerprint": self.fingerprint,
            "component_definition": deepcopy(self.component_definition),
            "component_fingerprint": self.component_fingerprint,
        }


@dataclass(frozen=True)
class ReleasePlan:
    """Immutable snapshot of the definitions published by a document.

    A plan can be persisted with :meth:`to_dict` and passed back to
    :func:`check_release` to review a separately built document.
    """

    build: str | None
    openapi_version: str | None
    components: tuple[PlannedComponent, ...]
    references: tuple[PlanReference, ...]

    @property
    def _component_map(self) -> dict[ComponentKey, PlannedComponent]:
        return {
            (component.scope, component.name): component
            for component in self.components
        }

    def component(self, scope: str, name: str) -> PlannedComponent | None:
        """Return the planned component for a scope and name, if approved."""
        return self._component_map.get((scope, name))

    def to_dict(self) -> dict[str, typing.Any]:
        return {
            "build": self.build,
            "openapi_version": self.openapi_version,
            "components": [component.to_dict() for component in self.components],
            "references": [reference.to_dict() for reference in self.references],
        }


def build_release_plan(
    document: Mapping[str, typing.Any], *, build: str | None = None
) -> ReleasePlan:
    """Capture the definitions, scopes and references of an exported document.

    :param document: the actual OpenAPI dictionary, typically
        ``spec.to_dict()``.
    :param build: optional label identifying this document assembly.
    """
    document = deepcopy(document)
    scopes, component_types = _component_scopes(document)
    components = tuple(
        PlannedComponent(
            scope=scope,
            name=name,
            component_type=component_types[scope],
            ref=_component_ref(scope, name),
            definition=deepcopy(definition),
            fingerprint=_fingerprint(definition),
        )
        for scope, definitions in scopes.items()
        for name, definition in definitions.items()
    )

    references = []
    for group in _reference_groups(document).values():
        component_definition = None
        component_fingerprint = None
        if group.kind == "component" and group.scope and group.name and group.segments:
            scope_name = 3 if group.scope.startswith("components/") else 2
            component_found, component_definition = _resolve(
                document, group.segments[:scope_name]
            )
            if not component_found:
                component_definition = None
            else:
                component_fingerprint = _fingerprint(component_definition)
            found, definition = _resolve(document, group.segments)
        else:
            found, definition = (
                _resolve(document, group.segments)
                if group.kind == NON_COMPONENT
                else (False, None)
            )
        references.append(
            PlanReference(
                ref=group.target,
                target=group.target,
                scope=group.scope,
                name=group.name,
                component_type=group.component_type,
                pointers=group.pointers,
                definition=deepcopy(definition) if found else None,
                fingerprint=_fingerprint(definition) if found else None,
                component_definition=(
                    deepcopy(component_definition)
                    if component_definition is not None
                    else None
                ),
                component_fingerprint=component_fingerprint,
            )
        )

    openapi_version = document.get("openapi") or document.get("swagger")
    return ReleasePlan(
        build=build,
        openapi_version=(str(openapi_version) if openapi_version is not None else None),
        components=components,
        references=tuple(references),
    )


def _coerce_plan(
    plan: ReleasePlan | Mapping[str, typing.Any] | None,
) -> ReleasePlan | None:
    if plan is None or isinstance(plan, ReleasePlan):
        return plan
    components = tuple(
        PlannedComponent(
            scope=component["scope"],
            name=component["name"],
            component_type=component.get("component_type", "schema"),
            ref=component.get(
                "ref", _component_ref(component["scope"], component["name"])
            ),
            definition=deepcopy(component["definition"]),
            fingerprint=component.get(
                "fingerprint", _fingerprint(component["definition"])
            ),
        )
        for component in plan.get("components", ())
    )
    references = tuple(
        PlanReference(
            ref=reference["ref"],
            target=reference.get("target", reference["ref"]),
            scope=reference.get("scope"),
            name=reference.get("name"),
            component_type=reference.get("component_type"),
            pointers=tuple(reference.get("pointers", ())),
            definition=deepcopy(reference.get("definition")),
            fingerprint=reference.get("fingerprint"),
            component_definition=deepcopy(reference.get("component_definition")),
            component_fingerprint=reference.get("component_fingerprint"),
        )
        for reference in plan.get("references", ())
    )
    return ReleasePlan(
        build=plan.get("build"),
        openapi_version=plan.get("openapi_version"),
        components=components,
        references=references,
    )


@dataclass(frozen=True)
class ComponentBinding:
    """How an exported reference binds to a concrete component definition."""

    ref: str
    target: str
    scope: str | None
    name: str | None
    component_type: str | None
    pointers: tuple[str, ...]
    status: str
    exported: bool
    definition: typing.Any
    fingerprint: str | None
    component_definition: typing.Any
    component_fingerprint: str | None
    approved_definition: typing.Any
    approved_fingerprint: str | None
    matches_approved: bool | None

    @property
    def defined_at(self) -> str | None:
        """Where the bound definition was found.

        ``"document"`` for published definitions, ``"pending"`` for
        definitions known only at output time, and ``None`` when the
        reference has no component definition.
        """
        if self.status in (APPROVED, CHANGED, UNAPPROVED, NON_COMPONENT):
            return "document"
        if self.status == RESOLVED_AT_OUTPUT:
            return "pending"
        return None

    def to_dict(self) -> dict[str, typing.Any]:
        return {
            "ref": self.ref,
            "target": self.target,
            "scope": self.scope,
            "name": self.name,
            "component_type": self.component_type,
            "pointers": list(self.pointers),
            "status": self.status,
            "defined_at": self.defined_at,
            "exported": self.exported,
            "definition": deepcopy(self.definition),
            "fingerprint": self.fingerprint,
            "component_definition": deepcopy(self.component_definition),
            "component_fingerprint": self.component_fingerprint,
            "approved_definition": deepcopy(self.approved_definition),
            "approved_fingerprint": self.approved_fingerprint,
            "matches_approved": self.matches_approved,
        }


def _binding(
    group: _ReferenceGroup,
    *,
    status: str,
    exported: bool,
    definition: typing.Any = None,
    fingerprint: str | None = None,
    component_definition: typing.Any = None,
    component_fingerprint: str | None = None,
    approved: PlannedComponent | None = None,
) -> ComponentBinding:
    if approved is not None and component_fingerprint is not None:
        matches_approved = component_fingerprint == approved.fingerprint
    elif approved is not None:
        matches_approved = False
    else:
        matches_approved = None
    return ComponentBinding(
        ref=group.target,
        target=group.target,
        scope=group.scope,
        name=group.name,
        component_type=group.component_type,
        pointers=group.pointers,
        status=status,
        exported=exported,
        definition=deepcopy(definition),
        fingerprint=fingerprint,
        component_definition=deepcopy(component_definition),
        component_fingerprint=component_fingerprint,
        approved_definition=deepcopy(approved.definition) if approved else None,
        approved_fingerprint=approved.fingerprint if approved else None,
        matches_approved=matches_approved,
    )


@dataclass(frozen=True)
class ReleaseReport:
    """The result of checking a document against an approval plan."""

    plan_build: str | None
    build: str | None
    openapi_version: str | None
    bindings: tuple[ComponentBinding, ...]

    def _with_status(self, status: str) -> tuple[ComponentBinding, ...]:
        return tuple(binding for binding in self.bindings if binding.status == status)

    @property
    def approved(self) -> tuple[ComponentBinding, ...]:
        """References bound to definitions matching the approved plan."""
        return self._with_status(APPROVED)

    @property
    def changed(self) -> tuple[ComponentBinding, ...]:
        """References whose component exists but no longer matches approval."""
        return self._with_status(CHANGED)

    @property
    def unapproved(self) -> tuple[ComponentBinding, ...]:
        """References to components absent from the approval plan."""
        return self._with_status(UNAPPROVED)

    @property
    def resolved_at_output(self) -> tuple[ComponentBinding, ...]:
        """References with a deferred definition but no published component.

        These definitions are known at output time (for example from a lazy
        component buffer) but are absent from the exported document. This is
        distinct from :attr:`missing`.
        """
        return self._with_status(RESOLVED_AT_OUTPUT)

    @property
    def missing(self) -> tuple[ComponentBinding, ...]:
        """References whose component has no definition in output or pending."""
        return self._with_status(MISSING)

    @property
    def external(self) -> tuple[ComponentBinding, ...]:
        """References outside the document."""
        return self._with_status(EXTERNAL)

    @property
    def non_component(self) -> tuple[ComponentBinding, ...]:
        """Local references that do not target a top-level component."""
        return self._with_status(NON_COMPONENT)

    @property
    def passed(self) -> bool:
        """True when every exported reference binds to an approved definition."""
        return all(binding.status == APPROVED for binding in self.bindings)

    def to_dict(self) -> dict[str, typing.Any]:
        return {
            "plan_build": self.plan_build,
            "build": self.build,
            "openapi_version": self.openapi_version,
            "passed": self.passed,
            "summary": {
                status: len(self._with_status(status))
                for status in (
                    APPROVED,
                    CHANGED,
                    UNAPPROVED,
                    RESOLVED_AT_OUTPUT,
                    MISSING,
                    EXTERNAL,
                    NON_COMPONENT,
                )
            },
            "bindings": [binding.to_dict() for binding in self.bindings],
            "approved": [binding.to_dict() for binding in self.approved],
            "changed": [binding.to_dict() for binding in self.changed],
            "unapproved": [binding.to_dict() for binding in self.unapproved],
            "resolved_at_output": [
                binding.to_dict() for binding in self.resolved_at_output
            ],
            "missing": [binding.to_dict() for binding in self.missing],
            "external": [binding.to_dict() for binding in self.external],
            "non_component": [binding.to_dict() for binding in self.non_component],
        }


def _resolve_pending_component(
    pending: Mapping[ComponentKey, typing.Any],
    scope: str,
    name: str,
    segments: tuple[str, ...],
    prefix_length: int,
) -> tuple[bool, typing.Any]:
    key = (scope, name)
    if key not in pending:
        return False, None
    relative = segments[prefix_length:]
    if not relative:
        return True, pending[key]
    return _resolve(pending[key], relative)


def check_release(
    plan: ReleasePlan | Mapping[str, typing.Any] | None,
    document: Mapping[str, typing.Any],
    *,
    build: str | None = None,
    pending: Mapping[ComponentKey, typing.Any] | None = None,
) -> ReleaseReport:
    """Bind the references of an exported document to their definitions.

    :param plan: an approval plan produced by :func:`build_release_plan`.
        Passing ``None`` checks the document against itself.
    :param document: the actual exported OpenAPI dictionary.
    :param build: optional label identifying this document assembly.
    :param pending: definitions known but not published in ``document``,
        keyed by ``(scope, name)``. These are reported separately as
        resolved-at-output references.
    """
    approved_plan = _coerce_plan(plan)
    if approved_plan is None:
        approved_plan = build_release_plan(document)
    document = deepcopy(document)
    pending = {key: deepcopy(value) for key, value in (pending or {}).items()}
    approved_map = approved_plan._component_map

    bindings = []
    for group in _reference_groups(document).values():
        if group.kind == EXTERNAL:
            bindings.append(_binding(group, status=EXTERNAL, exported=False))
            continue

        if group.kind == NON_COMPONENT:
            found, definition = _resolve(document, group.segments)
            if found:
                bindings.append(
                    _binding(
                        group,
                        status=NON_COMPONENT,
                        exported=True,
                        definition=definition,
                        fingerprint=_fingerprint(definition),
                    )
                )
            else:
                bindings.append(_binding(group, status=MISSING, exported=False))
            continue

        assert group.scope is not None and group.name is not None
        assert group.segments is not None
        component_target = _component_target(group.segments)
        assert component_target is not None
        prefix_length = component_target[3]
        approved = approved_map.get((group.scope, group.name))

        component_found, component_definition = _resolve(
            document, group.segments[:prefix_length]
        )
        found, definition = _resolve(document, group.segments)
        if found:
            # Compare only the referenced component's own definition. A
            # document-wide entry that shares the component's name is not the
            # definition the reference targets.
            component_fingerprint = _fingerprint(component_definition)
            if approved is None:
                status = UNAPPROVED
            elif component_fingerprint == approved.fingerprint:
                status = APPROVED
            else:
                status = CHANGED
            bindings.append(
                _binding(
                    group,
                    status=status,
                    exported=True,
                    definition=definition,
                    fingerprint=_fingerprint(definition),
                    component_definition=component_definition,
                    component_fingerprint=component_fingerprint,
                    approved=approved,
                )
            )
            continue

        pending_found, pending_definition = _resolve_pending_component(
            pending, group.scope, group.name, group.segments, prefix_length
        )
        if pending_found:
            pending_component = pending[(group.scope, group.name)]
            bindings.append(
                _binding(
                    group,
                    status=RESOLVED_AT_OUTPUT,
                    exported=False,
                    definition=pending_definition,
                    fingerprint=_fingerprint(pending_definition),
                    component_definition=pending_component,
                    component_fingerprint=_fingerprint(pending_component),
                    approved=approved,
                )
            )
            continue

        # The reference's named component is absent. Report the concrete value
        # at the target pointer if something else lives there, but do not
        # treat it as the component definition.
        bindings.append(
            _binding(
                group,
                status=MISSING,
                exported=component_found,
                definition=definition if component_found else None,
                fingerprint=(
                    _fingerprint(definition)
                    if component_found and definition is not None
                    else None
                ),
                approved=approved,
            )
        )

    openapi_version = document.get("openapi") or document.get("swagger")
    return ReleaseReport(
        plan_build=approved_plan.build,
        build=build,
        openapi_version=(str(openapi_version) if openapi_version is not None else None),
        bindings=tuple(bindings),
    )


@dataclass(frozen=True)
class ReleaseAudit:
    """Reports for several independently built documents."""

    plan_build: str | None
    reports: Mapping[str, ReleaseReport]

    @property
    def passed(self) -> bool:
        return all(report.passed for report in self.reports.values())

    def to_dict(self) -> dict[str, typing.Any]:
        return {
            "plan_build": self.plan_build,
            "passed": self.passed,
            "builds": {
                build: report.to_dict() for build, report in self.reports.items()
            },
        }


def check_releases(
    plan: ReleasePlan | Mapping[str, typing.Any] | None,
    documents: Mapping[str, Mapping[str, typing.Any]],
    *,
    pending: Mapping[str, Mapping[ComponentKey, typing.Any]] | None = None,
) -> ReleaseAudit:
    """Check several independently built documents against one plan."""
    approved_plan = _coerce_plan(plan)
    pending = pending or {}
    reports = {
        build: check_release(
            approved_plan,
            document,
            build=build,
            pending=pending.get(build),
        )
        for build, document in documents.items()
    }
    return ReleaseAudit(
        plan_build=approved_plan.build if approved_plan else None,
        reports=reports,
    )
