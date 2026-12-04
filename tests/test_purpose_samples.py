"""
Acceptance tests for the tiny publication-purpose sample specification
(question FB-20261205-WORK-57232).

These tests drive the same executable matrix as ``run_purpose_samples.py``:
both generation orders (public-first and internal-first) x both release
purposes, with every document persisted to disk and re-parsed, every ``$ref``
resolved and every fictional sample classified as direct-declaration or
reference-only.
"""
import copy
import json
import os

import pytest

from purpose_samples.audit import audit_document
from purpose_samples.catalog import INTERNAL, PUBLIC, internal_sentinels
from purpose_samples.guard import release_for_purpose
from purpose_samples.matrix import execute_matrix
from purpose_samples.spec import build_raw_document, declared_example_snapshot


def _failed_checks(report):
    failures = []
    for cell in report["cells"]:
        for check in cell["audit"]["checks"]:
            if not check["passed"]:
                failures.append(
                    f"{cell['yaml']}::{check['name']}: {check['detail']}"
                )
        if cell["schema_validation"] != "ok":
            failures.append(f"{cell['yaml']}::schema-validation: {cell['schema_validation']}")
    if not report["isolation_checks_passed"]:
        failures.append(
            "isolation: "
            f"catalog_unchanged={report['catalog_unchanged']} "
            f"source_examples_unchanged={report['source_examples_unchanged']} "
            f"raw_consistent={report['raw_fingerprints_consistent']} "
            f"cross_order_equal={report['cross_order_signatures_equal']}"
        )
    return failures


def test_full_matrix_both_orders_and_purposes(tmp_path):
    report = execute_matrix(str(tmp_path))

    failures = _failed_checks(report)
    assert not failures, "matrix checks failed:\n" + "\n".join(failures)
    assert report["all_passed"] is True

    expected_files = [
        "schema_public-first_public.yaml",
        "schema_public-first_internal.yaml",
        "schema_internal-first_public.yaml",
        "schema_internal-first_internal.yaml",
        "schema_raw_full.yaml",
        "report.json",
        "REPORT.md",
    ]
    for filename in expected_files:
        assert os.path.exists(os.path.join(str(tmp_path), filename)), filename

    # Same-purpose persisted documents are byte-identical regardless of order.
    for purpose in (PUBLIC, INTERNAL):
        first = os.path.join(str(tmp_path), f"schema_public-first_{purpose}.yaml")
        second = os.path.join(str(tmp_path), f"schema_internal-first_{purpose}.yaml")
        assert open(first, "rb").read() == open(second, "rb").read()


def test_public_documents_are_dlp_clean_after_ref_resolution(tmp_path):
    report = execute_matrix(str(tmp_path))
    public_cells = [cell for cell in report["cells"] if cell["purpose"] == PUBLIC]
    assert len(public_cells) == 2

    for cell in public_cells:
        audit = cell["audit"]
        assert audit["passed"]
        assert audit["broken_refs"] == []
        assert audit["internal_canary_hits"] == []
        assert not [o for o in audit["occurrences"] if o["audience"] == INTERNAL]
        assert audit["direct_sample_keys"] == ["nr.direct.main-public"]
        assert audit["reference_only_sample_keys"] == [
            "nr.shared.alpha-public",
            "nr.shared.beta-public",
        ]
        # The internal direct callback sample and the internal shared component
        # were removed together with their $ref entries.
        provenance = audit["provenance"]
        assert provenance["nr.direct.callback-internal"]["classification"] == "absent"
        assert provenance["nr.shared.gamma-internal"]["classification"] == "absent"
        assert set(audit["component_examples"][i]["component"] for i in range(len(audit["component_examples"]))) == {
            "NorthridgeExampleAlpha",
            "NorthridgeExampleBeta",
        }


def test_internal_documents_keep_every_sample_on_both_routes(tmp_path):
    report = execute_matrix(str(tmp_path))
    internal_cells = [cell for cell in report["cells"] if cell["purpose"] == INTERNAL]
    assert len(internal_cells) == 2

    for cell in internal_cells:
        audit = cell["audit"]
        assert audit["passed"]
        assert audit["broken_refs"] == []
        assert len(audit["direct_sample_keys"]) == 2
        assert set(audit["reference_only_sample_keys"]) == {
            "nr.shared.alpha-public",
            "nr.shared.beta-public",
            "nr.shared.gamma-internal",
        }
        for key in (
            "nr.shared.alpha-public",
            "nr.shared.beta-public",
            "nr.shared.gamma-internal",
        ):
            info = audit["provenance"][key]
            surfaces = {occ["surface"] for occ in info["reference_occurrences"]}
            assert surfaces == {"main-response", "callback-request"}, key
        assert len(audit["internal_canary_hits"]) >= len(internal_sentinels())


def test_gate_is_pure_and_never_rewrites_source_declarations():
    raw = build_raw_document()
    raw_snapshot = copy.deepcopy(raw)
    source_snapshot = declared_example_snapshot()

    public_doc, public_gate = release_for_purpose(raw, PUBLIC)

    # The input document and the source OpenApiExample declarations are intact.
    assert raw == raw_snapshot
    assert declared_example_snapshot() == source_snapshot

    # The public projection carries no internal canary anywhere.
    public_blob = json.dumps(public_doc, ensure_ascii=False)
    for sentinel in internal_sentinels():
        assert sentinel not in public_blob

    removed_keys = {removal.example_key for removal in public_gate.removals}
    assert {
        "DirectCallbackInternalReceipt",
        "NorthridgeSharedGamma",
        "NorthridgeExampleGamma",
    }.issubset(removed_keys)

    # The internal projection is content-identical to the complete raw document.
    internal_doc, internal_gate = release_for_purpose(raw, INTERNAL)
    assert internal_doc == raw
    assert internal_gate.removals == []


def test_audit_classifies_direct_vs_reference_only_from_disk(tmp_path):
    raw = build_raw_document()
    public_doc, _ = release_for_purpose(raw, PUBLIC)

    raw_path = os.path.join(str(tmp_path), "raw.yaml")
    public_path = os.path.join(str(tmp_path), "public.yaml")
    import yaml

    with open(raw_path, "w", encoding="utf-8") as handle:
        yaml.safe_dump(raw, handle, sort_keys=False, allow_unicode=True)
    with open(public_path, "w", encoding="utf-8") as handle:
        yaml.safe_dump(public_doc, handle, sort_keys=False, allow_unicode=True)

    raw_audit = audit_document(raw_path, INTERNAL)
    public_audit = audit_document(public_path, PUBLIC)

    assert raw_audit["passed"]
    assert public_audit["passed"]

    alpha = raw_audit["provenance"]["nr.shared.alpha-public"]
    assert alpha["classification"] == "reference-only"
    assert len(alpha["reference_occurrences"]) == 2
    assert all(occ["ref"] == "#/components/examples/NorthridgeExampleAlpha"
               for occ in alpha["reference_occurrences"])

    direct_main = raw_audit["provenance"]["nr.direct.main-public"]
    assert direct_main["classification"] == "direct-declaration"
    assert direct_main["direct_occurrences"][0]["surface"] == "main-response"

    # Resolving the ref from the persisted file yields the fictional value.
    alpha_occurrence = next(
        occ for occ in raw_audit["occurrences"]
        if occ["catalog_key"] == "nr.shared.alpha-public" and occ["surface"] == "main-response"
    )
    assert alpha_occurrence["sentinels_in_resolved_content"] == ["FIC57232-SH-ALPHA-PUB-03"]
    assert alpha_occurrence["internal_keys_in_resolved_content"] == []


if __name__ == "__main__":
    raise SystemExit(pytest.main([__file__, "-v"]))
