from __future__ import absolute_import, division, unicode_literals

import warnings

import pytest

from html5lib._diagnostics import (
    DiagnosticCollector, DiagnosticRecord, WarningCapture,
    TREE_TRAVERSAL, ENCODING_UNREPRESENTABLE, COMPLETE, INCOMPLETE, STEPS,
    classify_warning,
)
from html5lib.constants import DataLossWarning


def _warn(message, category=DataLossWarning):
    with warnings.catch_warnings(record=True) as caught:
        warnings.simplefilter("always")
        warnings.warn(message, category)
    return caught[0]


def test_classifies_tree_traversal_warnings():
    assert classify_warning(_warn("Coercing non-XML name: :bad")) == TREE_TRAVERSAL
    assert classify_warning(
        _warn("Comments cannot contain adjacent dashes")) == TREE_TRAVERSAL
    assert classify_warning(
        _warn("Text cannot contain U+000C")) == TREE_TRAVERSAL


def test_classifies_encoding_warnings():
    warning = _warn(
        "Character cannot be represented directly in encoding ascii: U+00E9")
    assert classify_warning(warning) == ENCODING_UNREPRESENTABLE


def test_restricted_record_has_no_node_text():
    collector = DiagnosticCollector("doc-1")
    with collector.at_step("tree-traversal"), WarningCapture(collector):
        warnings.warn("Coercing non-XML name: :secret-node", DataLossWarning)
    record = collector.public_records()[0]
    assert isinstance(record, DiagnosticRecord)
    assert record.as_dict() == {
        "sequence": 0,
        "category": TREE_TRAVERSAL,
        "step": "tree-traversal",
        "warning_class": "DataLossWarning",
    }
    assert ":secret-node" not in repr(record)
    assert "/Users" not in repr(record)


def test_internal_view_keeps_full_message():
    collector = DiagnosticCollector("doc-1")
    with collector.at_step("serializing"), WarningCapture(collector):
        warnings.warn("Coercing non-XML name: :secret-node", DataLossWarning)
    assert ":secret-node" in collector.internal_warnings()[0].text


def test_collector_lifecycle_and_progress():
    collector = DiagnosticCollector("doc-1")
    assert collector.state == INCOMPLETE
    assert collector.step == STEPS[0]
    collector.at_step("reading")
    assert collector.progress == 1
    collector.mark_complete()
    assert collector.state == COMPLETE
    assert collector.step == "finished"
    assert collector.progress == len(STEPS) - 1


def test_mark_incomplete_recognizes_early_chunk_end():
    collector = DiagnosticCollector("doc-1")
    collector.mark_incomplete()
    assert collector.snapshot()["state"] == INCOMPLETE


def test_unknown_step_rejected():
    collector = DiagnosticCollector("doc-1")
    with pytest.raises(ValueError):
        collector.at_step("not-a-real-step")


def test_collectors_do_not_share_state():
    first = DiagnosticCollector("doc-1")
    second = DiagnosticCollector("doc-2")
    with first.at_step("parsing"), WarningCapture(first):
        warnings.warn("Coercing non-XML name: :one", DataLossWarning)
    with second.at_step("parsing"), WarningCapture(second):
        warnings.warn("Coercing non-XML name: :two", DataLossWarning)

    assert first.public_records()[0].sequence == 0
    assert second.public_records()[0].sequence == 0
    assert first.public_records()[0].category == TREE_TRAVERSAL
    assert ":one" in first.internal_warnings()[0].text
    assert ":two" not in first.internal_warnings()[0].text
    assert ":two" in second.internal_warnings()[0].text
    assert ":one" not in second.internal_warnings()[0].text
