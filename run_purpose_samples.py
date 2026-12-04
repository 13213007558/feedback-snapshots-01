#!/usr/bin/env python3
"""
Standalone entry point for the purpose-gated fictional sample specification.

Run from the repository root with the project virtualenv::

    .venv/bin/python run_purpose_samples.py

It writes the four order/purpose documents plus ``report.json`` and
``REPORT.md`` under ``artifacts/purpose-samples/`` and exits non-zero if any
DLP/provenance/isolation check fails.
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from purpose_samples.runtime import ensure_django  # noqa: E402

ensure_django()

from purpose_samples.matrix import DEFAULT_ARTIFACT_DIR, execute_matrix  # noqa: E402


def main() -> int:
    report = execute_matrix(DEFAULT_ARTIFACT_DIR)
    print("=" * 72)
    print(f"artifact directory: {DEFAULT_ARTIFACT_DIR}")
    for cell in report["cells"]:
        audit = cell["audit"]
        status = "PASS" if audit["passed"] and cell["schema_validation"] == "ok" else "FAIL"
        print(
            f"[{status}] order={cell['order']:<15} purpose={cell['purpose']:<8} "
            f"{cell['yaml']:<42} refs={audit['ref_count']:<3} "
            f"internal_canaries={len(audit['internal_canary_hits'])}"
        )
    print("-" * 72)
    print(f"catalog unchanged:            {report['catalog_unchanged']}")
    print(f"source examples unchanged:    {report['source_examples_unchanged']}")
    print(f"raw fingerprints consistent:  {report['raw_fingerprints_consistent']}")
    print(f"cross-order signatures equal: {report['cross_order_signatures_equal']}")
    print(f"ALL PASSED: {report['all_passed']}")
    print("=" * 72)
    return 0 if report["all_passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
