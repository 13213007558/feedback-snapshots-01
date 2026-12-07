"""Build a self-contained manifest of every store and evidence artifact.

The manifest hashes all inputs and outputs so an approver can re-run the
drill elsewhere and confirm they produced byte-identical evidence, and it
re-asserts that the source archive hash still matches the frozen baseline.
"""
from __future__ import annotations

import json
import os

from common import EVIDENCE, HERE, SOURCE_FS, STORES, file_meta, write_evidence


def main() -> int:
    files = []
    for root, _, names in os.walk(STORES):
        for name in sorted(names):
            if name.endswith(".lock") or name.endswith(".tmp"):
                continue
            files.append(file_meta(os.path.join(root, name)))
    evidence = []
    for name in sorted(os.listdir(EVIDENCE)):
        if name == "06-manifest.json":
            continue
        evidence.append(file_meta(os.path.join(EVIDENCE, name)))

    baseline_path = os.path.join(EVIDENCE, "02-source-baseline.json")
    with open(baseline_path, encoding="utf-8") as handle:
        baseline = json.load(handle)
    current_source = file_meta(SOURCE_FS)
    payload = {
        "store_files": sorted(files, key=lambda item: item["path"]),
        "evidence_files": sorted(evidence, key=lambda item: item["path"]),
        "source_still_matches_baseline": (
            current_source["sha256"] == baseline["file"]["sha256"]
        ),
        "baseline_source_sha256": baseline["file"]["sha256"],
        "current_source_sha256": current_source["sha256"],
    }
    path = write_evidence("06-manifest.json", payload)
    print(f"manifest: {len(files)} store files, {len(evidence)} evidence files")
    print(f"source matches baseline: {payload['source_still_matches_baseline']}")
    print(f"evidence: {path}")
    return 0 if payload["source_still_matches_baseline"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
