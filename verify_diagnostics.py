"""End-to-end verification of the shared transcoding diagnostics.

Scenario exercised here:

1. document A (doc_alpha.html) is processed with full output;
2. document B (doc_beta.html) is processed in chunked mode and its read is
   stopped in the middle, so the result must be recognizable as incomplete;
3. document A's remaining processing is replayed to prove the two jobs keep
   independent diagnostic state.

The script compares actual output artifacts, the restricted public
diagnostics and the complete internal warnings, and fails loudly if any
record leaks from one document into the other.
"""

from __future__ import absolute_import, division, unicode_literals

import json
import os
import sys

from transcode_service import transcode
from html5lib._diagnostics import (
    TREE_TRAVERSAL, ENCODING_UNREPRESENTABLE, COMPLETE, INCOMPLETE,
)

HERE = os.path.dirname(os.path.abspath(__file__))
DOC_A = os.path.join(HERE, "transcode_docs", "doc_alpha.html")
DOC_B = os.path.join(HERE, "transcode_docs", "doc_beta.html")
ARTIFACT_DIR = os.environ.get("TMPDIR", "/tmp")

FAILURES = []


def check(condition, label):
    status = "PASS" if condition else "FAIL"
    print("[%s] %s" % (status, label))
    if not condition:
        FAILURES.append(label)


def assert_no_leak(result, other_id, label):
    """Public records must never carry the other document's id or node text."""
    blob = json.dumps(result.public_diagnostics(), ensure_ascii=False)
    check(other_id not in blob,
          "%s: public diagnostics do not reference the other document id" % label)
    forbidden = ["日报", "摘要", "項目", "読み取", "café", "Ωμέγα"]
    leaked = [word for word in forbidden if word in blob]
    check(not leaked,
          "%s: public diagnostics contain no node text (leaked=%r)" % (label, leaked))
    for record in result.public_diagnostics()["records"]:
        check(set(record) == {"sequence", "category", "step", "warning_class"},
              "%s: restricted record exposes only safe fields" % label)
        check("/" not in record["warning_class"],
              "%s: warning class carries no path-like content" % label)


def main():
    with open(DOC_A, "rb") as handle:
        alpha_bytes = handle.read()
    with open(DOC_B, "rb") as handle:
        beta_bytes = handle.read()

    print("== Step 1: full output for document A ==")
    result_a = transcode("doc-alpha", alpha_bytes, output_encoding="ascii")
    check(result_a.complete, "document A is marked complete")
    check(result_a.state == COMPLETE, "document A state is 'complete'")
    public_a = result_a.public_diagnostics()
    internal_a = result_a.internal_warnings()
    print("  public:", json.dumps(public_a, ensure_ascii=False))

    check(public_a["document_id"] == "doc-alpha", "document A keeps its own id")
    check(public_a["step"] == "finished", "document A reached the finished step")
    check(public_a["progress"] == 5, "document A progress index is 5")

    categories_a = {r["category"] for r in public_a["records"]}
    check(TREE_TRAVERSAL in categories_a,
          "document A reports tree-traversal warnings (double-dash comment)")
    check(ENCODING_UNREPRESENTABLE in categories_a,
          "document A reports encoding-unrepresentable warnings (emoji/CJK to ascii)")
    check(public_a["counts"][TREE_TRAVERSAL] >= 1,
          "document A has at least one tree-traversal record")
    check(public_a["counts"][ENCODING_UNREPRESENTABLE] >= 1,
          "document A has at least one encoding record")

    internal_texts_a = result_a.warning_texts()
    check(any("--" in text or "dash" in text for text in internal_texts_a),
          "internal view keeps the full tree warning message")
    check(any("U+" in text for text in internal_texts_a),
          "internal view keeps full encoding warning messages with codepoints")

    print("\n== Step 2: chunked output for document B, stopped mid-stream ==")
    limit = 120
    check(limit < len(beta_bytes),
          "read limit (%d) is smaller than document B (%d bytes)" % (limit, len(beta_bytes)))
    result_b = transcode("doc-beta", beta_bytes, output_encoding="ascii",
                         read_limit=limit)
    check(result_b.incomplete,
          "document B early chunk is recognizable as incomplete")
    check(result_b.state == INCOMPLETE, "document B state is 'incomplete'")
    public_b = result_b.public_diagnostics()
    print("  public:", json.dumps(public_b, ensure_ascii=False))
    check(public_b["document_id"] == "doc-beta", "document B keeps its own id")
    check(len(result_b.output_bytes) > 0, "document B still produced an artifact")
    check(b"caf" not in result_b.output_bytes,
          "document B truncated output stops before later list items")

    print("\n== Step 3: process document B fully after the interruption ==")
    result_b_full = transcode("doc-beta", beta_bytes, output_encoding="ascii")
    check(result_b_full.complete, "document B full rerun is complete")
    public_b_full = result_b_full.public_diagnostics()
    check(public_b_full["counts"][ENCODING_UNREPRESENTABLE]
          >= public_b["counts"][ENCODING_UNREPRESENTABLE],
          "full document B sees at least the warnings of its partial run")

    print("\n== Cross-document isolation ==")
    assert_no_leak(result_a, "doc-beta", "document A")
    assert_no_leak(result_b, "doc-alpha", "document B (partial)")
    assert_no_leak(result_b_full, "doc-alpha", "document B (full)")

    seq_a = [r["sequence"] for r in public_a["records"]]
    seq_b = [r["sequence"] for r in public_b["records"]]
    check(seq_a == list(range(len(seq_a))),
          "document A sequences are numbered from zero independently")
    check(seq_b == list(range(len(seq_b))),
          "document B sequences restart at zero (no shared collector state)")

    internal_blob_b = json.dumps(
        [w.text for w in result_b.internal_warnings()], ensure_ascii=False)
    check("日报" not in internal_blob_b and "Ωμέγα" not in internal_blob_b,
          "document B internal warnings contain no document A node text")
    internal_blob_a = json.dumps(
        [w.text for w in result_a.internal_warnings()], ensure_ascii=False)
    check("項目" not in internal_blob_a and "café" not in internal_blob_a,
          "document A internal warnings contain no document B node text")

    print("\n== Artifacts on disk ==")
    artifacts = {
        "alpha_full.html": result_a.output_bytes,
        "beta_partial.html": result_b.output_bytes,
        "beta_full.html": result_b_full.output_bytes,
    }
    for name, payload in artifacts.items():
        path = os.path.join(ARTIFACT_DIR, name)
        with open(path, "wb") as handle:
            handle.write(payload)
        check(os.path.getsize(path) == len(payload),
              "wrote artifact %s (%d bytes)" % (path, len(payload)))

    diag_path = os.path.join(ARTIFACT_DIR, "public_diagnostics.json")
    with open(diag_path, "w", encoding="utf-8") as handle:
        json.dump({"alpha": public_a,
                   "beta_partial": public_b,
                   "beta_full": public_b_full},
                  handle, ensure_ascii=False, indent=2)
    check(os.path.exists(diag_path), "wrote public diagnostics snapshot")

    print("\n== Summary ==")
    if FAILURES:
        print("%d check(s) failed:" % len(FAILURES))
        for failure in FAILURES:
            print("  - %s" % failure)
        return 1
    print("all checks passed; no cross-document diagnostic mixing detected")
    return 0


if __name__ == "__main__":
    sys.exit(main())
