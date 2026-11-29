"""Safe loader that gives custom tags an explicit, typed representation.

Legacy services parsed these configurations with the old unsafe
``yaml.Loader``, which would happily resolve Python-specific tags such as
``!!python/...`` into arbitrary objects. The :class:`AdmissionLoader` starts
from :class:`yaml.SafeLoader` and:

* refuses every Python-specific tag instead of constructing an object;
* represents application custom tags (``!something``) with a :class:`CustomTag`
  value so they can be type-checked and admitted like any other value;
* keeps normal anchor/alias sharing semantics untouched - an alias resolves to
  the *same* Python object as its anchor, which the export stage re-verifies
  after a reload round-trip.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Optional

import yaml

PYTHON_TAG_PREFIX = "tag:yaml.org,2002:python/"


@dataclass(frozen=True)
class CustomTag:
    """A typed, inert representation of an application-specific YAML tag.

    The tag is never executed; its scalar/collection payload is parsed with the
    ordinary safe machinery and stored for later admission checks.
    """

    tag: str
    value: Any
    line: Optional[int] = None
    column: Optional[int] = None

    @property
    def local_tag(self) -> str:
        """The tag as written in the document (e.g. ``!secret``)."""
        if self.tag.startswith("!"):
            return self.tag
        return "!" + self.tag.rsplit(":", 1)[-1]


class AdmissionLoader(yaml.SafeLoader):
    """SafeLoader that captures custom tags and rejects Python tags."""

    def __init__(self, stream):
        super().__init__(stream)
        # Maps the id() of each anchored node to its anchor name. The composer
        # clears its own anchors map after every document, but this index keys
        # on the node object itself and therefore survives that reset and lets
        # the export stage label per-anchor identity checks.
        self.anchor_names_by_node_id = {}

    def compose_node(self, parent, index):
        if self.check_event(yaml.AliasEvent):
            return super().compose_node(parent, index)
        anchor = self.peek_event().anchor
        node = super().compose_node(parent, index)
        if anchor is not None:
            self.anchor_names_by_node_id[id(node)] = anchor
        return node


class AdmissionDumper(yaml.SafeDumper):
    """SafeDumper that re-emits :class:`CustomTag` values with their tag.

    Only standard safe types plus the inert :class:`CustomTag` wrapper are
    representable, so dumping can never materialize an arbitrary Python object.
    """


def _represent_custom_tag(dumper: AdmissionDumper, wrapped: CustomTag):
    node = dumper.represent_data(wrapped.value)
    node.tag = wrapped.tag
    return node


AdmissionDumper.add_representer(CustomTag, _represent_custom_tag)


def _reject_python_tag(loader: AdmissionLoader, suffix: str, node: yaml.Node):
    raise yaml.constructor.ConstructorError(
        None, None,
        f"python-specific tag {node.tag!r} is not allowed in safe export; "
        f"re-export the value using an admitted YAML tag",
        node.start_mark,
    )


def _construct_custom_tag(loader: AdmissionLoader, tag_suffix: str,
                          node: yaml.Node) -> CustomTag:
    full_tag = node.tag
    line = node.start_mark.line + 1 if node.start_mark else None
    column = node.start_mark.column + 1 if node.start_mark else None

    if isinstance(node, yaml.ScalarNode):
        payload = loader.construct_scalar(node)
    elif isinstance(node, yaml.SequenceNode):
        payload = loader.construct_sequence(node, deep=True)
    elif isinstance(node, yaml.MappingNode):
        payload = loader.construct_mapping(node, deep=True)
    else:  # pragma: no cover - PyYAML only emits the three node kinds
        payload = None
    return CustomTag(tag=full_tag, value=payload, line=line, column=column)


# Any tag under the python/ namespace is a hard error.
AdmissionLoader.add_multi_constructor(PYTHON_TAG_PREFIX, _reject_python_tag)
# Every other non-resolved tag is captured inertly rather than constructed.
AdmissionLoader.add_multi_constructor(None, _construct_custom_tag)


def load_configuration(text: str) -> Any:
    """Parse a configuration document with the safe admission loader."""
    return yaml.load(text, Loader=AdmissionLoader)
