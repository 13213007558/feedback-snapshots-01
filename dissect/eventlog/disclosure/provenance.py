"""Source-aware event model that keeps field provenance.

The model deliberately does *not* flatten values into a single name keyed dict.
Every value is wrapped in a :class:`FieldProvenance` carrying its
:class:`~dissect.eventlog.disclosure.policy.FieldOrigin`, which is what lets a
same-named field coming from a template and from the provider coexist without
one silently overwriting the other.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any

from dissect.eventlog.bxml.bxml import BxmlSub, BxmlTag, Template

from dissect.eventlog.disclosure.policy import FieldOrigin

if TYPE_CHECKING:
    from collections.abc import Iterable, Iterator


def _value_of(node: Any) -> Any:
    """Resolve a BXML substitution node down to its concrete value."""
    seen = 0
    while isinstance(node, BxmlSub):
        node = node.get()
        seen += 1
        if seen > 100:
            raise ValueError("Cyclic BxmlSub substitution while resolving field value")
    return node


@dataclass(frozen=True)
class FieldProvenance:
    """A single field value together with the origin it really came from."""

    name: str
    value: Any
    origin: FieldOrigin
    container: str
    sub_id: int | None = None

    @property
    def key(self) -> tuple[FieldOrigin, str]:
        """Identity of a field: origin plus name, never name alone."""
        return (self.origin, self.name)


@dataclass
class SourcedEvent:
    """An event whose fields are retained with their provenance."""

    event_id: str
    provider: str
    fields: list[FieldProvenance] = field(default_factory=list)

    def add(self, provenance: FieldProvenance) -> None:
        self.fields.append(provenance)

    def names(self) -> set[str]:
        """All field names present, including names shared across origins."""
        return {item.name for item in self.fields}

    def by_origin(self, origin: FieldOrigin) -> list[FieldProvenance]:
        return [item for item in self.fields if item.origin == origin]

    def find(self, name: str) -> list[FieldProvenance]:
        """Return every field carrying ``name`` across all origins."""
        return [item for item in self.fields if item.name == name]

    def internal_value(self, name: str) -> Any:
        """Return a held value by name regardless of its disclosure decision.

        Raises ``KeyError`` if no field carries that name.
        """
        matches = self.find(name)
        if not matches:
            raise KeyError(name)
        return matches[0].value

    def __iter__(self) -> Iterator[FieldProvenance]:
        return iter(self.fields)


def _data_name(tag: BxmlTag) -> str | None:
    name_attr = tag.attributes.get("Name")
    if isinstance(name_attr, BxmlSub):
        return _value_of(name_attr)
    return name_attr


def _walk_tag(tag: BxmlTag, origin: FieldOrigin, container: str) -> Iterator[FieldProvenance]:
    """Yield provenance for the substitution values held under ``tag``."""
    for child in tag.children:
        if isinstance(child, BxmlTag):
            yield from _walk_tag(child, origin, container)
        elif isinstance(child, BxmlSub):
            name = _data_name(tag) or tag.name
            yield FieldProvenance(
                name=name,
                value=_value_of(child),
                origin=origin,
                container=container,
                sub_id=child.sub_id,
            )


def provenance_from_template(
    event_id: str,
    provider: str,
    root: Template,
    *,
    record_fields: Iterable[FieldProvenance] = (),
) -> SourcedEvent:
    """Build a :class:`SourcedEvent` from a native parser :class:`Template`.

    The root template's own substitutions are attributed to the provider
    (manifest) origin. Every nested child template is attributed to the template
    origin and walked separately, so a name repeated in a child template never
    overwrites the provider value. Explicit record-only fields (user name, raw
    description) are passed in through ``record_fields``.
    """
    event = SourcedEvent(event_id=event_id, provider=provider)

    if root.element is not None:
        for item in _walk_tag(root.element, FieldOrigin.PROVIDER, container="provider"):
            event.add(item)

    for child in root.child_templates:
        if child.element is not None:
            for item in _walk_tag(child.element, FieldOrigin.TEMPLATE, container="nested-template"):
                event.add(item)

    for item in record_fields:
        event.add(item)

    return event
