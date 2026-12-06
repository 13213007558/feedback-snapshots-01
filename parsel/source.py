"""Optional source records for selectors.

A :class:`SourceRecord` connects a value returned by a selector query to the
document node or computed expression that produced it.  Records are only
created when a selector has source tracking enabled, so ordinary selectors
keep their current behaviour and their values stay plain Python objects.

The record stores a canonical, namespace-independent XPath expression in
``node_path``.  It can be evaluated on the document root again, even if the
selector that produced the value used a different prefix-to-namespace mapping
than the selector that is re-reading the document.
"""

from __future__ import annotations

import dataclasses
from types import MappingProxyType
from typing import TYPE_CHECKING, Any, Literal

from lxml import etree

if TYPE_CHECKING:
    from collections.abc import Mapping, Sequence

SourceKind = Literal[
    "element",
    "node",
    "text",
    "tail",
    "attribute",
    "computed",
    "json",
]

ELEMENT: SourceKind = "element"
NODE: SourceKind = "node"
TEXT: SourceKind = "text"
TAIL: SourceKind = "tail"
ATTRIBUTE: SourceKind = "attribute"
COMPUTED: SourceKind = "computed"
JSON: SourceKind = "json"


def xpath_literal(value: str) -> str:
    """Return *value* as an XPath string literal."""
    if "'" not in value:
        return f"'{value}'"
    if '"' not in value:
        return f'"{value}"'
    parts = ", \"'\", ".join(f"'{part}'" for part in value.split("'"))
    return f"concat({parts})"


def _split_clark_name(name: str) -> tuple[str, str]:
    if name.startswith("{"):
        namespace, local = name[1:].split("}", 1)
        return namespace, local
    return "", name


def _element_step(element: etree._Element) -> str:
    namespace, local = _split_clark_name(element.tag)
    index = 1
    previous = element.getprevious()
    while previous is not None:
        tag = getattr(previous, "tag", None)
        if isinstance(tag, str) and tag == element.tag:
            index += 1
        previous = previous.getprevious()
    return (
        f"/*[local-name()={xpath_literal(local)}"
        f" and namespace-uri()={xpath_literal(namespace)}][{index}]"
    )


def element_path(element: etree._Element) -> str | None:
    """Return a canonical absolute XPath for *element*."""
    if not isinstance(getattr(element, "tag", None), str):
        return None
    parts: list[str] = []
    node: etree._Element | None = element
    while node is not None and isinstance(getattr(node, "tag", None), str):
        parts.append(_element_step(node))
        node = node.getparent()
    if not parts:
        return None
    return "".join(reversed(parts))


def node_path(node: etree._Element) -> str | None:
    """Return a canonical absolute XPath for an element, comment, or PI."""
    if isinstance(getattr(node, "tag", None), str):
        return element_path(node)
    parent = node.getparent()
    if parent is None:
        return None
    if isinstance(node, etree._Comment):
        index = 1
        previous = node.getprevious()
        while previous is not None:
            if isinstance(previous, etree._Comment):
                index += 1
            previous = previous.getprevious()
        return f"{node_path(parent)}/comment()[{index}]"
    if isinstance(node, etree._ProcessingInstruction):
        index = 1
        previous = node.getprevious()
        while previous is not None:
            if isinstance(previous, etree._ProcessingInstruction):
                index += 1
            previous = previous.getprevious()
        return f"{node_path(parent)}/processing-instruction()[{index}]"
    return None


def resolve_attribute_name(element: etree._Element, reported: str) -> str:
    """Resolve the full attribute name for a result reported by lxml.

    lxml reports the local name for ``@name`` steps on namespaced attributes
    but the Clark name for ``@*`` steps.  When only a local name is available
    and the element has exactly one matching Clark-named attribute, return
    that full name so equal local names in different namespaces stay apart.
    """
    if reported.startswith("{"):
        return reported
    matches = [
        name
        for name in element.attrib
        if _split_clark_name(name)[1] == reported
    ]
    if len(matches) == 1:
        return matches[0]
    return reported


def attribute_path(
    element: etree._Element, attribute: str
) -> str:
    namespace, local = _split_clark_name(attribute)
    prefix = element_path(element)
    if prefix is None:
        raise ValueError("Attribute owner has no element path")
    return (
        f"{prefix}/@*[local-name()={xpath_literal(local)}"
        f" and namespace-uri()={xpath_literal(namespace)}]"
    )


def text_path(element: etree._Element) -> str | None:
    prefix = element_path(element)
    if prefix is None:
        return None
    return f"{prefix}/text()[1]"


def tail_path(owner: etree._Element) -> str | None:
    prefix = node_path(owner)
    if prefix is None:
        return None
    return f"{prefix}/following-sibling::text()[1]"


@dataclasses.dataclass(frozen=True)
class SourceRecord:
    """A single recorded query step and the source it resolved to.

    ``query`` is the effective expression that was run (the translated XPath
    for CSS queries).  ``css`` keeps the original CSS query when there is one.
    ``node`` is the element (or element-like node) that owns the returned
    value; for computed values it is ``None`` and ``kind`` is ``"computed"``.
    ``node_path`` is a canonical XPath that can be evaluated on the same
    document again.  ``attribute`` is set for attribute results.

    ``parent`` links this step to the source record of the selector it was
    run on, forming a query path across nested selections.  The chain never
    reuses a namespace map from a previous step: ``namespaces`` always holds
    the mapping used for this step only.
    """

    query: str
    css: str | None = None
    kind: SourceKind = COMPUTED
    node: Any = dataclasses.field(default=None, repr=False, compare=False)
    node_path: str | None = None
    attribute: str | None = None
    attribute_namespace: str | None = None
    namespaces: Mapping[str, str] = dataclasses.field(
        default_factory=lambda: MappingProxyType({})
    )
    parent: SourceRecord | None = dataclasses.field(
        default=None, repr=False, compare=False
    )
    value_type: str | None = None
    _value: Any = dataclasses.field(default=None, repr=False, compare=False)

    @property
    def has_node(self) -> bool:
        """Whether the record points at a document node."""
        return self.node is not None

    @property
    def steps(self) -> tuple[SourceRecord, ...]:
        """Return the recorded selection steps, outermost first."""
        steps: list[SourceRecord] = []
        record: SourceRecord | None = self
        while record is not None:
            steps.append(record)
            record = record.parent
        return tuple(reversed(steps))

    @property
    def query_path(self) -> tuple[str, ...]:
        """Return the effective query expressions of every step."""
        return tuple(step.query for step in self.steps)

    @property
    def origin_key(self) -> tuple[str | None, SourceKind, str | None]:
        """Stable identity for grouping repeated hits from the same source.

        Two items that show the same text from the same element/attribute get
        the same key; equal text from different nodes or attributes gets
        different keys.  Computed values have no node path and are grouped by
        their kind and absence of a source node.
        """
        return (self.node_path, self.kind, self.attribute)

    @property
    def attribute_local_name(self) -> str | None:
        """The local part of ``attribute``, if any."""
        if self.attribute is None:
            return None
        return _split_clark_name(self.attribute)[1]

    @property
    def value(self) -> Any:
        """The value returned by the query at this step."""
        return self._value

    def as_dict(self) -> dict[str, Any]:
        """Return JSON-friendly metadata (no returned text values)."""
        data: dict[str, Any] = {
            "query": self.query,
            "css": self.css,
            "kind": self.kind,
            "node_path": self.node_path,
            "attribute": self.attribute,
            "attribute_namespace": self.attribute_namespace,
            "namespaces": dict(self.namespaces),
            "value_type": self.value_type,
        }
        if self.parent is not None:
            data["parent"] = self.parent.as_dict()
        return data

    def replay(self, selector: Any) -> list[Any]:
        """Evaluate ``node_path`` again on the document that backs *selector*.

        *selector* may be a :class:`~parsel.selector.Selector` or any lxml
        element.  The canonical path uses ``local-name()`` and
        ``namespace-uri()``, so no namespace prefixes need to be registered.
        Computed values have no single originating node and return an empty
        list.
        """
        if self.node_path is None:
            return []
        element = getattr(selector, "root", selector)
        if not isinstance(element, etree._Element):
            raise TypeError("replay() requires an element-backed selector")
        document_root = element.getroottree().getroot()
        evaluator = etree.XPath(self.node_path, smart_strings=True)
        return list(evaluator(document_root))


def make_record(
    result: Any,
    *,
    query: str,
    css: str | None,
    namespaces: Mapping[str, str],
    parent: SourceRecord | None,
    value_type: str | None = None,
) -> SourceRecord:
    """Build a source record for one query result."""
    node: Any = None
    path: str | None = None
    kind: SourceKind = COMPUTED
    attribute: str | None = None
    attribute_namespace: str | None = None
    if isinstance(result, etree._Element):
        node = result
        path = node_path(result)
        kind = ELEMENT if isinstance(getattr(result, "tag", None), str) else NODE
    elif isinstance(result, str):
        if getattr(result, "is_attribute", False):
            node = result.getparent()
            reported = getattr(result, "attrname", None)
            if reported is not None and node is not None:
                attribute = resolve_attribute_name(node, reported)
                attribute_namespace = _split_clark_name(attribute)[0]
                path = attribute_path(node, attribute)
            kind = ATTRIBUTE
        elif getattr(result, "is_text", False):
            node = result.getparent()
            path = text_path(node) if node is not None else None
            kind = TEXT
        elif getattr(result, "is_tail", False):
            node = result.getparent()
            path = tail_path(node) if node is not None else None
            kind = TAIL
        elif (
            getattr(result, "getparent", None) is not None
            and result.getparent() is not None
        ):
            node = result.getparent()
            path = node_path(node)
            kind = NODE
        else:
            kind = COMPUTED
    return SourceRecord(
        query=query,
        css=css,
        kind=kind,
        node=node,
        node_path=path,
        attribute=attribute,
        attribute_namespace=attribute_namespace,
        namespaces=MappingProxyType(dict(namespaces)),
        parent=parent,
        value_type=value_type or type(result).__name__,
        _value=str(result) if isinstance(result, str) else result,
    )


def make_computed_record(
    *,
    query: str,
    css: str | None,
    namespaces: Mapping[str, str],
    parent: SourceRecord | None,
    value_type: str | None,
    value: Any = None,
) -> SourceRecord:
    """Build a record for a value without a single originating node."""
    return SourceRecord(
        query=query,
        css=css,
        kind=COMPUTED,
        node=None,
        node_path=None,
        namespaces=MappingProxyType(dict(namespaces)),
        parent=parent,
        value_type=value_type,
        _value=str(value) if isinstance(value, str) else value,
    )


def group_records(
    selectors: Sequence[Any],
) -> list[tuple[Any, list[Any]]]:
    """Group selectors by the final source item they resolved to.

    Each group is ``(origin_key, selectors)``.  Repeated hits of the same
    element, text node, tail, or attribute stay together even when they went
    through different container cards; equal text from different nodes or
    attributes does not.  Computed values have no source node and are grouped
    separately from node-backed values.
    """
    groups: dict[Any, tuple[Any, list[Any]]] = {}
    for selector in selectors:
        record = getattr(selector, "source", None)
        if record is None:
            key: Any = (None, "untracked", None)
        else:
            key = record.origin_key
        groups.setdefault(key, (key, []))[1].append(selector)
    return list(groups.values())
