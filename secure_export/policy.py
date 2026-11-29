"""Consumer admission manifests.

An admission manifest is the allow-list published by a consuming service. It
declares two independent gates:

* ``allowed_tags`` - the explicit YAML tag URIs (or local ``!tag`` names) that
  the consumer understands. Standard YAML 1.1 core tags are always allowed.
* ``allowed_types`` - the Python value types that may appear in the final,
  loaded object. This is the "actual type check": even if a tag is admitted,
  the concrete value it produced must be of a permitted type.

Manifests are themselves plain YAML so they can be reviewed in the same editor
and loaded with the safe loader.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Dict, FrozenSet, List, Mapping, Sequence, Set, Tuple

import yaml

# Standard YAML 1.1 core tags understood by every compliant consumer.
STANDARD_TAGS: FrozenSet[str] = frozenset({
    "tag:yaml.org,2002:str",
    "tag:yaml.org,2002:int",
    "tag:yaml.org,2002:float",
    "tag:yaml.org,2002:bool",
    "tag:yaml.org,2002:null",
    "tag:yaml.org,2002:seq",
    "tag:yaml.org,2002:map",
    "tag:yaml.org,2002:timestamp",
    "tag:yaml.org,2002:value",
    "tag:yaml.org,2002:merge",
})

# Mapping between the type names used inside a manifest and real Python types.
_TYPE_REGISTRY: Dict[str, type] = {
    "str": str,
    "int": int,
    "float": float,
    "bool": bool,
    "none": type(None),
    "null": type(None),
    "list": list,
    "dict": dict,
    "mapping": dict,
    "sequence": list,
}


@dataclass(frozen=True)
class TypeSpec:
    """A resolved entry of the ``allowed_types`` allow-list."""

    name: str
    python_type: type

    @classmethod
    def parse(cls, name: str) -> "TypeSpec":
        key = name.strip().lower()
        if key not in _TYPE_REGISTRY:
            raise ValueError(
                f"unknown allowed type {name!r}; expected one of "
                f"{sorted(set(_TYPE_REGISTRY))}"
            )
        return cls(name=key, python_type=_TYPE_REGISTRY[key])


@dataclass
class AdmissionPolicy:
    """An allow-list against which an export candidate is admitted."""

    name: str
    allowed_tags: FrozenSet[str] = field(default_factory=frozenset)
    allowed_types: Tuple[TypeSpec, ...] = ()
    allow_custom_tags: bool = False

    @property
    def permitted_python_types(self) -> Tuple[type, ...]:
        return tuple(spec.python_type for spec in self.allowed_types)

    def tag_allowed(self, tag: str) -> bool:
        if tag in STANDARD_TAGS:
            return True
        if self.allow_custom_tags:
            return True
        return tag in self.allowed_tags

    def type_allowed(self, value: Any) -> bool:
        # ``bool`` is a subclass of ``int``; check exact membership so that a
        # manifest allowing ``int`` does not silently admit booleans.
        return any(type(value) is permitted or isinstance(value, permitted)
                   and not _bool_int_collision(permitted, value)
                   for permitted in self.permitted_python_types)


def _bool_int_collision(permitted: type, value: Any) -> bool:
    return permitted is int and isinstance(value, bool)


def load_policy(manifest: str) -> AdmissionPolicy:
    """Load and validate an admission manifest from a YAML string.

    The manifest is parsed with :class:`yaml.SafeLoader`, so a manifest itself
    can never trigger arbitrary object construction.
    """
    data = yaml.safe_load(manifest)
    if data is None:
        raise ValueError("empty admission manifest")
    if not isinstance(data, Mapping):
        raise ValueError("admission manifest must be a mapping at the top level")

    name = data.get("name", "unnamed-policy")
    raw_tags = data.get("allowed_tags", []) or []
    raw_types = data.get("allowed_types", []) or []
    allow_custom = bool(data.get("allow_custom_tags", False))

    if not isinstance(raw_tags, Sequence) or isinstance(raw_tags, (str, bytes)):
        raise ValueError("allowed_tags must be a list of tag strings")
    if not isinstance(raw_types, Sequence) or isinstance(raw_types, (str, bytes)):
        raise ValueError("allowed_types must be a list of type names")

    tags: Set[str] = set()
    for tag in raw_tags:
        if not isinstance(tag, str):
            raise ValueError("each allowed_tags entry must be a string")
        tags.add(tag)

    specs: List[TypeSpec] = []
    for type_name in raw_types:
        if not isinstance(type_name, str):
            raise ValueError("each allowed_types entry must be a string")
        specs.append(TypeSpec.parse(type_name))

    return AdmissionPolicy(
        name=str(name),
        allowed_tags=frozenset(tags),
        allowed_types=tuple(specs),
        allow_custom_tags=allow_custom,
    )
