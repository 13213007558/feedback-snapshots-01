"""
Audit of the *persisted* documents.

The audit loads a YAML/JSON file from disk (never the in-memory generator
object), resolves every internal ``$ref`` with :mod:`purpose_samples.refs`,
walks the full operation graph including callbacks, and produces:

* an occurrence list classifying each fictional sample as either
  ``direct-declaration`` (full example object inline at an operation) or
  ``component-reference`` (content lives only in ``components/examples`` and is
  reached through a ``$ref``);
* a component inventory;
* independent DLP canary scans over the whole persisted document and over the
  resolved content reachable from each operation;
* pass/fail checks parameterised by publication purpose and the approved
  reference routes.
"""
from __future__ import annotations

import json
import os
from typing import Any, Dict, List, Optional

import yaml

from .catalog import (
    APPROVED_REF_ROUTES,
    BY_COMPONENT_NAME,
    BY_KEY,
    INTERNAL,
    INTERNAL_FIELD_KEYS,
    PUBLIC,
    SAMPLES,
    internal_sentinels,
    public_sentinels,
)
from .graph import iter_component_example_store, iter_example_sites
from .guard import classify_entry
from .refs import build_pointer, iter_key_hits, iter_refs, iter_string_hits, resolve_ref


def load_document(path: str) -> Dict[str, Any]:
    with open(path, "r", encoding="utf-8") as handle:
        if path.endswith(".json"):
            return json.load(handle)
        return yaml.safe_load(handle)


def _scan_sentinels(node: Any) -> List[Dict[str, str]]:
    hits = []
    for sentinel in [sample.sentinel for sample in SAMPLES]:
        for value, path in iter_string_hits(node, sentinel):
            hits.append({"sentinel": sentinel, "pointer": build_pointer(list(path)), "value": value})
    return hits


def _route_signature(surface: str, operation_label: str, pointer: str) -> Optional[str]:
    """Map a site to the approved-route surface vocabulary."""
    if surface in ("main-response", "main-request", "callback-request", "callback-response"):
        return surface
    return None


def audit_document(path: str, purpose: str) -> Dict[str, Any]:
    doc = load_document(path)

    # --- 1. every $ref in the persisted document must resolve ---------------
    ref_records = []
    broken_refs = []
    for ref, ref_pointer, _path in iter_refs(doc):
        record = {"ref": ref, "ref_pointer": ref_pointer}
        try:
            target = resolve_ref(doc, ref)
            record["resolves_to_type"] = type(target).__name__
        except (KeyError, ValueError, IndexError) as exc:
            broken_refs.append({"ref": ref, "ref_pointer": ref_pointer, "error": str(exc)})
        ref_records.append(record)

    # --- 2. every example occurrence reachable from operations --------------
    occurrences: List[Dict[str, Any]] = []
    for site in iter_example_sites(doc):
        for example_key, entry in site.examples.items():
            sample, provenance, component_name = classify_entry(example_key, entry)

            effective = entry
            resolved_pointer = None
            ref = None
            if provenance == "component-reference" and isinstance(entry, dict):
                ref = entry.get("$ref")
                resolved_pointer = ref
                try:
                    effective = resolve_ref(doc, ref)
                except (KeyError, ValueError, IndexError):
                    effective = entry

            sentinels = sorted({
                hit["sentinel"]
                for hit in _scan_sentinels(effective)
            })
            internal_keys = sorted({
                key for key, _path in iter_key_hits(effective, INTERNAL_FIELD_KEYS)
            })
            occurrences.append({
                "surface": site.surface,
                "operation": site.operation_label,
                "examples_map_pointer": site.pointer,
                "example_key": example_key,
                "provenance": provenance,
                "ref": ref,
                "resolved_pointer": resolved_pointer,
                "component_name": component_name,
                "catalog_key": sample.key if sample else None,
                "sample_name": sample.example_name if sample else None,
                "audience": sample.audience if sample else None,
                "sentinels_in_resolved_content": sentinels,
                "internal_keys_in_resolved_content": internal_keys,
            })

    # --- 3. shared component inventory --------------------------------------
    component_examples = []
    for component_name, component in iter_component_example_store(doc).items():
        sample = BY_COMPONENT_NAME.get(component_name)
        component_examples.append({
            "component": component_name,
            "catalog_key": sample.key if sample else None,
            "sample_name": sample.example_name if sample else None,
            "audience": sample.audience if sample else None,
            "sentinels": sorted({h["sentinel"] for h in _scan_sentinels(component)}),
        })

    # --- 4. independent canary scan of the whole persisted document ---------
    all_canary_hits = _scan_sentinels(doc)
    internal_canary_hits = [
        hit for hit in all_canary_hits if hit["sentinel"] in internal_sentinels()
    ]
    public_canary_hits = [
        hit for hit in all_canary_hits if hit["sentinel"] in public_sentinels()
    ]

    # --- 5. provenance classification per catalog sample --------------------
    provenance_by_key: Dict[str, Dict[str, Any]] = {}
    for sample in SAMPLES:
        sample_occurrences = [occ for occ in occurrences if occ["catalog_key"] == sample.key]
        has_direct = any(occ["provenance"] == "direct-declaration" for occ in sample_occurrences)
        has_ref = any(occ["provenance"] == "component-reference" for occ in sample_occurrences)
        provenance_by_key[sample.key] = {
            "key": sample.key,
            "name": sample.example_name,
            "audience": sample.audience,
            "origin": sample.origin,
            "direct_occurrences": [
                {
                    "surface": o["surface"],
                    "operation": o["operation"],
                    "pointer": o["examples_map_pointer"] + "/" + o["example_key"],
                }
                for o in sample_occurrences
                if o["provenance"] == "direct-declaration"
            ],
            "reference_occurrences": [
                {
                    "surface": o["surface"],
                    "operation": o["operation"],
                    "pointer": o["examples_map_pointer"] + "/" + o["example_key"],
                    "ref": o["ref"],
                }
                for o in sample_occurrences
                if o["provenance"] == "component-reference"
            ],
            "classification": (
                "direct-declaration" if has_direct and not has_ref
                else "reference-only" if has_ref and not has_direct
                else "direct+reference" if has_direct and has_ref
                else "absent"
            ),
        }

    # --- 6. checks -----------------------------------------------------------
    checks: List[Dict[str, Any]] = []

    def add_check(name: str, passed: bool, detail: str) -> None:
        checks.append({"name": name, "passed": bool(passed), "detail": detail})

    add_check(
        "persisted_document_loaded_from_disk",
        os.path.exists(path),
        f"loaded {path} ({os.path.getsize(path)} bytes)",
    )
    add_check(
        "all_refs_resolve",
        not broken_refs,
        f"{len(ref_records)} $ref(s) inspected; {len(broken_refs)} broken",
    )

    internal_occurrences = [o for o in occurrences if o["audience"] == INTERNAL]
    resolved_internal_key_occurrences = [
        o for o in occurrences if o["internal_keys_in_resolved_content"]
    ]
    if purpose == PUBLIC:
        add_check(
            "public_document_has_no_internal_canary",
            not internal_canary_hits,
            "internal sentinels found: " + json.dumps(internal_canary_hits, ensure_ascii=False)
            if internal_canary_hits
            else "no internal-only sentinel appears anywhere in the persisted public document",
        )
        add_check(
            "public_operation_graph_has_no_internal_sample",
            not internal_occurrences,
            f"{len(internal_occurrences)} internal-audience sample occurrence(s) reachable",
        )
        internal_field_detail = json.dumps(
            [
                {
                    "key": o["catalog_key"],
                    "surface": o["surface"],
                    "internal_keys": o["internal_keys_in_resolved_content"],
                }
                for o in resolved_internal_key_occurrences
            ],
            ensure_ascii=False,
        )
        add_check(
            "public_resolved_samples_have_no_internal_fields",
            not resolved_internal_key_occurrences,
            "internal field keys found in resolved sample content: "
            + internal_field_detail
            if resolved_internal_key_occurrences
            else f"no resolved reachable sample contains any of {INTERNAL_FIELD_KEYS}",
        )

        expected_present = {
            "nr.direct.main-public": ("direct-declaration", "main-response"),
            "nr.shared.alpha-public": ("component-reference", "main-response"),
            "nr.shared.beta-public": ("component-reference", "main-response"),
        }
        # alpha/beta must be referenced from BOTH approved routes.
        for key, (provenance, surface) in expected_present.items():
            occs = [o for o in occurrences if o["catalog_key"] == key]
            ok = any(o["provenance"] == provenance and o["surface"] == surface for o in occs)
            add_check(
                f"public_expected_present:{key}:{surface}",
                ok,
                f"occurrences={[(o['provenance'], o['surface']) for o in occs]}",
            )
        for key in ("nr.direct.callback-internal", "nr.shared.gamma-internal"):
            occs = [o for o in occurrences if o["catalog_key"] == key]
            add_check(
                f"public_internal_absent:{key}",
                not occs,
                f"occurrences={[(o['provenance'], o['surface']) for o in occs]}",
            )

        # Every catalog reference that survives must travel an approved route.
        approved_surfaces = {route["surface"] for route in APPROVED_REF_ROUTES}
        rogue_refs = [
            o for o in occurrences
            if o["provenance"] == "component-reference"
            and o["catalog_key"] in BY_KEY
            and o["surface"] not in approved_surfaces
        ]
        rogue_detail = json.dumps(
            [
                {
                    "key": o["catalog_key"],
                    "surface": o["surface"],
                    "pointer": o["examples_map_pointer"],
                }
                for o in rogue_refs
            ],
            ensure_ascii=False,
        )
        add_check(
            "public_refs_use_approved_routes_only",
            not rogue_refs,
            "rogue ref routes: " + rogue_detail
            if rogue_refs
            else f"all catalog $ref entries use approved surfaces {sorted(approved_surfaces)}",
        )
    else:
        # Internal/full release: every fictional sample must survive with its
        # intended wiring and the internal canaries must be present (sanity).
        for sample in SAMPLES:
            info = provenance_by_key[sample.key]
            present = info["classification"] != "absent"
            add_check(
                f"internal_sample_present:{sample.key}",
                present,
                f"classification={info['classification']} "
                f"direct={len(info['direct_occurrences'])} refs={len(info['reference_occurrences'])}",
            )
        add_check(
            "internal_document_keeps_internal_canaries",
            len(internal_canary_hits) >= len(internal_sentinels()),
            f"{len(internal_canary_hits)} internal canary hit(s) across the document",
        )
        add_check(
            "internal_resolved_samples_keep_internal_fields",
            bool(resolved_internal_key_occurrences),
            f"{len(resolved_internal_key_occurrences)} resolved sample occurrence(s) "
            f"carry internal field keys {INTERNAL_FIELD_KEYS}",
        )
        shared_ref_routes = {
            (o["catalog_key"], o["surface"])
            for o in occurrences if o["provenance"] == "component-reference"
        }
        for key in ("nr.shared.alpha-public", "nr.shared.beta-public", "nr.shared.gamma-internal"):
            for surface in ("main-response", "callback-request"):
                add_check(
                    f"internal_shared_ref_route:{key}:{surface}",
                    (key, surface) in shared_ref_routes,
                    f"ref routes present: {sorted(shared_ref_routes)}",
                )

    direct_keys = [k for k, v in provenance_by_key.items() if v["classification"] == "direct-declaration"]
    ref_only_keys = [k for k, v in provenance_by_key.items() if v["classification"] == "reference-only"]
    add_check(
        "provenance_contrast_available",
        bool(direct_keys) and bool(ref_only_keys),
        f"direct={direct_keys}; reference-only={ref_only_keys}",
    )

    return {
        "file": path,
        "purpose": purpose,
        "openapi": doc.get("openapi"),
        "loaded_from_disk": True,
        "ref_count": len(ref_records),
        "broken_refs": broken_refs,
        "occurrences": occurrences,
        "component_examples": component_examples,
        "canary_hits": all_canary_hits,
        "internal_canary_hits": internal_canary_hits,
        "public_canary_hits": public_canary_hits,
        "provenance": provenance_by_key,
        "direct_sample_keys": direct_keys,
        "reference_only_sample_keys": ref_only_keys,
        "checks": checks,
        "passed": all(check["passed"] for check in checks),
    }


def audit_signature(audit: Dict[str, Any]) -> List[Any]:
    """Order-independent signature of the audited sample picture."""
    return sorted(
        (
            o["catalog_key"], o["example_key"], o["provenance"], o["surface"],
            o["audience"], tuple(o["sentinels_in_resolved_content"]),
            tuple(o["internal_keys_in_resolved_content"]),
        )
        for o in audit["occurrences"]
    ) + sorted(
        (h["sentinel"], h["pointer"]) for h in audit["internal_canary_hits"]
    )
