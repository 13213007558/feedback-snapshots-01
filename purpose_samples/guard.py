"""
Publication-purpose gate.

``release_for_purpose`` is a pure projection: it deep-copies the generated
document and removes every sample that is not approved for the requested
purpose from EVERY location a partner generator could read it:

* inline ``examples`` maps on main operations (request + response),
* inline ``examples`` maps nested inside ``callbacks`` operations,
* parameter examples,
* the shared ``components/examples`` store, and
* ``$ref`` entries that point at a removed shared example component.

The source document and the source ``OpenApiExample`` declarations are never
mutated, so generating the public release first cannot rewrite the internal
generation and vice versa.
"""
from __future__ import annotations

import copy
import json
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Tuple

from .catalog import (
    BY_COMPONENT_NAME,
    BY_EXAMPLE_NAME,
    INTERNAL,
    PURPOSES,
    PUBLIC,
    internal_sentinels,
)
from .graph import iter_component_example_store, iter_example_sites
from .refs import parse_pointer


@dataclass
class Removal:
    location: str
    example_key: str
    provenance: str
    catalog_key: Optional[str]
    audience: Optional[str]
    reason: str

    def to_dict(self) -> Dict[str, Any]:
        return {
            "location": self.location,
            "example_key": self.example_key,
            "provenance": self.provenance,
            "catalog_key": self.catalog_key,
            "audience": self.audience,
            "reason": self.reason,
        }


@dataclass
class GateResult:
    purpose: str
    removals: List[Removal] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return {"purpose": self.purpose, "removals": [r.to_dict() for r in self.removals]}


def _internal_canary(node: Any) -> bool:
    blob = json.dumps(node, ensure_ascii=False, sort_keys=True, default=str)
    return any(token in blob for token in internal_sentinels())


def classify_entry(example_key: str, entry: Any) -> Tuple[Optional[Any], str, Optional[str]]:
    """
    Classify one examples-map entry.

    Returns ``(sample_or_None, provenance, component_name_or_None)`` where
    provenance is ``component-reference`` / ``direct-declaration`` /
    ``other-ref`` / ``unknown``.
    """
    if isinstance(entry, dict) and isinstance(entry.get("$ref"), str):
        try:
            parts = parse_pointer(entry["$ref"])
        except ValueError:
            return None, "other-ref", None
        if len(parts) == 3 and parts[0] == "components" and parts[1] == "examples":
            component_name = parts[2]
            return BY_COMPONENT_NAME.get(component_name), "component-reference", component_name
        return None, "other-ref", None

    sample = BY_EXAMPLE_NAME.get(example_key)
    return sample, "direct-declaration" if sample else "unknown", None


def _decision(example_key: str, entry: Any, purpose: str) -> Tuple[bool, Optional[Any], Optional[str], str]:
    """Return ``(remove, sample, provenance, reason)`` for one map entry."""
    sample, provenance, _component = classify_entry(example_key, entry)

    if purpose == INTERNAL:
        return False, sample, provenance, "internal release keeps every approved sample"

    if sample is not None and sample.audience == INTERNAL:
        return True, sample, provenance, f"sample approval={sample.audience} not allowed for {PUBLIC} release"

    # Defense in depth: an unregistered entry carrying an internal canary is
    # treated as an internal sample regardless of naming/wiring drift.
    if sample is None and _internal_canary(entry):
        return True, None, provenance, "entry contains an internal-only fictional canary"

    reason = (
        f"sample approval={sample.audience} allowed for {PUBLIC} release"
        if sample is not None
        else "non-catalog example left untouched"
    )
    return False, sample, provenance, reason


def _filter_example_maps(doc: Dict[str, Any], purpose: str, result: GateResult) -> None:
    for site in iter_example_sites(doc):
        for example_key, entry in list(site.examples.items()):
            remove, sample, provenance, reason = _decision(example_key, entry, purpose)
            if remove:
                del site.examples[example_key]
                result.removals.append(
                    Removal(
                        location=site.pointer + "/" + example_key,
                        example_key=example_key,
                        provenance=provenance,
                        catalog_key=sample.key if sample else None,
                        audience=sample.audience if sample else INTERNAL,
                        reason=reason,
                    )
                )


def _filter_component_store(doc: Dict[str, Any], purpose: str, result: GateResult) -> set:
    """Remove disallowed shared example components; return removed names."""
    removed_components = set()
    store = iter_component_example_store(doc)
    for component_name, component in list(store.items()):
        sample = BY_COMPONENT_NAME.get(component_name)
        remove = False
        reason = ""
        if purpose == INTERNAL:
            continue
        if sample is not None and sample.audience == INTERNAL:
            remove = True
            reason = f"shared component approval={sample.audience} not allowed for {PUBLIC} release"
        elif sample is None and _internal_canary(component):
            remove = True
            reason = "shared component contains an internal-only fictional canary"
        if remove:
            del store[component_name]
            removed_components.add(component_name)
            result.removals.append(
                Removal(
                    location=f"#/components/examples/{component_name}",
                    example_key=component_name,
                    provenance="component",
                    catalog_key=sample.key if sample else None,
                    audience=sample.audience if sample else INTERNAL,
                    reason=reason,
                )
            )
    return removed_components


def _prune_dangling_refs(doc: Dict[str, Any], removed_components: set, result: GateResult) -> None:
    """Drop $ref example entries whose shared component was removed."""
    if not removed_components:
        return
    for site in iter_example_sites(doc):
        for example_key, entry in list(site.examples.items()):
            if not (isinstance(entry, dict) and isinstance(entry.get("$ref"), str)):
                continue
            try:
                parts = parse_pointer(entry["$ref"])
            except ValueError:
                continue
            if (
                len(parts) == 3
                and parts[0] == "components"
                and parts[1] == "examples"
                and parts[2] in removed_components
            ):
                del site.examples[example_key]
                result.removals.append(
                    Removal(
                        location=site.pointer + "/" + example_key,
                        example_key=example_key,
                        provenance="component-reference",
                        catalog_key=BY_COMPONENT_NAME.get(parts[2]).key
                        if BY_COMPONENT_NAME.get(parts[2]) else None,
                        audience=INTERNAL,
                        reason="reference pointed at a pruned internal component",
                    )
                )


def release_for_purpose(
    doc: Dict[str, Any], purpose: str
) -> Tuple[Dict[str, Any], GateResult]:
    """
    Return a gated deep copy of ``doc`` plus a record of every removal.

    ``purpose`` is ``"public"`` (partner-facing) or ``"internal"`` (full).
    """
    if purpose not in PURPOSES:
        raise ValueError(f"unknown publication purpose: {purpose!r}")

    gated = copy.deepcopy(doc)
    result = GateResult(purpose=purpose)

    _filter_example_maps(gated, purpose, result)
    removed_components = _filter_component_store(gated, purpose, result)
    _prune_dangling_refs(gated, removed_components, result)

    return gated, result


def gate_document(doc: Dict[str, Any], purpose: str) -> Dict[str, Any]:
    """Convenience wrapper returning only the gated document."""
    gated, _result = release_for_purpose(doc, purpose)
    return gated
