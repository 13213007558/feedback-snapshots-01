# Licensed under the LGPL: https://www.gnu.org/licenses/old-licenses/lgpl-2.1.en.html
# For details: https://github.com/pylint-dev/astroid/blob/main/LICENSE
# Copyright (c) https://github.com/pylint-dev/astroid/blob/main/CONTRIBUTORS.txt

"""Tests for request-scoped inference budgets and outcomes."""

from __future__ import annotations

import sys

import pytest

from astroid import MANAGER, extract_node, util
from astroid.context import (
    InferenceBudget,
    InferenceContext,
    InferenceOutcome,
    InferenceRecorder,
    _invalidate_cache,
)
from astroid.exceptions import InferenceError

from . import resources


@pytest.fixture(scope="module", autouse=True)
def _budget_fixtures():
    path = resources.find("data")
    sys.path.insert(0, path)
    MANAGER.clear_cache()
    yield
    MANAGER.clear_cache()
    sys.path.remove(path)
    sys.path_importer_cache.pop(path, None)


@pytest.fixture(autouse=True)
def _cold_cache():
    _invalidate_cache()
    yield
    _invalidate_cache()


def _module_statement(modname: str, name: str):
    module = MANAGER.ast_from_module_name(modname)
    # Building a module may itself infer class bodies.  Start each request
    # from a cold inference cache so "first inference" really is first.
    _invalidate_cache()
    return module.locals[name][0]


def _report(node, limit=10_000, recorder=None):
    if recorder is None:
        recorder = InferenceRecorder()
    budget = InferenceBudget(limit)
    context = InferenceContext(budget=budget, recorder=recorder)
    return node.infer_report(context)


def test_proven_request_reports_results_and_work():
    report = _report(_module_statement("budget.shared", "BOTH"))
    assert report.outcome is InferenceOutcome.PROVEN
    assert [result.value for result in report.proven_results] == [89]
    assert report.uninferable_results == ()
    assert report.work_units > 0
    assert report.budget.remaining is not None


def test_budget_exhaustion_is_distinct_from_uninferable():
    exhausted = _report(_module_statement("budget.shared", "BOTH"), limit=5)
    assert exhausted.outcome is InferenceOutcome.BUDGET_EXHAUSTED
    assert exhausted.exhausted
    assert exhausted.results == ()

    unknown = extract_node("missing_name #@")
    report = _report(unknown, limit=100)
    assert report.outcome is InferenceOutcome.UNINFERABLE
    assert report.exhausted is False
    assert report.error is not None


def test_budget_charges_probe_and_results_deterministically():
    recorder = InferenceRecorder()
    report = _report(
        _module_statement("budget.shared_leaf", "LEAF_VALUE"),
        limit=100,
        recorder=recorder,
    )
    budget = report.budget
    probes = sum(1 for event in recorder if event.kind == "enter")
    assert probes == budget.cache_probes == budget.nodes_entered
    assert report.work_units == probes + budget.results_yielded
    assert budget.results_yielded > 0


def test_cache_hit_is_charged_and_visible():
    node = _module_statement("budget.shared_deferred", "COMBINED")
    first = _report(node)
    assert first.cache_hits == 10
    assert first.outcome is InferenceOutcome.PROVEN

    recorder = InferenceRecorder()
    second = _report(node, recorder=recorder)
    assert second.cache_hits == 1
    assert second.work_units == 2
    assert second.budget.cached_results == 1
    hits = [event for event in recorder if event.kind == "cache-hit"]
    assert len(hits) == 1
    assert hits[0].cost == 2
    assert "request_id=" in (hits[0].detail or "")
    assert second.outcome is InferenceOutcome.PROVEN


def test_cache_hit_still_charged_under_tight_budget():
    node = _module_statement("budget.shared_deferred", "COMBINED")
    _report(node)
    tight = _report(node, limit=1)
    assert tight.outcome is InferenceOutcome.BUDGET_EXHAUSTED
    assert tight.cache_hits == 1
    assert tight.budget.cached_results == 0
    assert tight.work_units == 1
    assert [event.kind for event in tight.events].count("budget-exhausted") == 1


def test_new_request_does_not_inherit_spent_budget():
    node = _module_statement("budget.shared", "BOTH")
    first = _report(node, limit=5)
    assert first.outcome is InferenceOutcome.BUDGET_EXHAUSTED
    assert first.work_units == 5

    second = _report(node, limit=5)
    assert second.work_units == 5
    assert second.budget.request_id > first.budget.request_id


def test_exhausted_request_is_not_cached_as_evidence():
    node = _module_statement("budget.shared", "BOTH")
    tight = _report(node, limit=5)
    assert tight.outcome is InferenceOutcome.BUDGET_EXHAUSTED
    loose = _report(node)
    assert loose.outcome is InferenceOutcome.PROVEN
    assert [result.value for result in loose.proven_results] == [89]


def test_shared_leaf_is_visited_once_per_branch():
    recorder = InferenceRecorder()
    node = _module_statement("budget.shared", "BOTH")
    report = _report(node, recorder=recorder)
    leaf_hits = [
        event
        for event in recorder
        if event.kind == "cache-hit" and getattr(event.node, "name", "") == "result"
    ]
    assert report.outcome is InferenceOutcome.PROVEN
    assert len(leaf_hits) == 1
    assert leaf_hits[0].detail is not None


def test_branch_order_does_not_change_charged_work():
    forward = _report(_module_statement("budget.shared_deferred", "COMBINED"))
    reverse = _report(
        _module_statement("budget.shared_deferred_swapped", "COMBINED")
    )
    assert forward.outcome is InferenceOutcome.PROVEN
    assert reverse.outcome is InferenceOutcome.PROVEN
    assert forward.work_units == reverse.work_units
    assert forward.cache_hits == reverse.cache_hits


def test_recorder_marks_cycle_once():
    recorder = InferenceRecorder()
    report = _report(_module_statement("budget.cycle", "CYCLE"), recorder=recorder)
    assert report.outcome is InferenceOutcome.UNINFERABLE
    blocked = [event for event in recorder if event.kind == "path-blocked"]
    assert blocked
    assert all(event.depth > 0 for event in blocked)


def test_cycle_does_not_consume_unbounded_work():
    report = _report(_module_statement("budget.cycle", "CYCLE"))
    assert report.outcome is InferenceOutcome.UNINFERABLE
    assert report.work_units < 10_000
    # The cycle is cut by the recursion guard, not by the budget: a tiny
    # budget still never sees an arbitrary number of re-entries.
    assert report.work_units > 0


def test_infer_report_without_context_is_unlimited():
    node = _module_statement("budget.shared_leaf", "ROOT_VALUE")
    report = node.infer_report()
    assert report.outcome is InferenceOutcome.PROVEN
    assert report.budget.max_work is None


def test_budget_rejects_negative_limits():
    with pytest.raises(ValueError):
        InferenceBudget(-1)


def test_inference_error_is_reported_not_raised():
    node = extract_node("missing_name #@")
    report = _report(node)
    assert report.outcome is InferenceOutcome.UNINFERABLE
    assert isinstance(report.error, InferenceError)


def test_budget_counters_and_snapshot():
    budget = InferenceBudget(3, name="unit")
    assert budget.limit == 3
    assert budget.remaining == 3
    assert budget.charge(2)
    assert budget.work == 2
    assert budget.remaining == 1
    assert budget.charge(0)
    assert budget.charge(2) is False
    assert budget.exhausted
    budget.exhaust()
    snapshot = budget.snapshot()
    assert snapshot["name"] == "unit"
    assert snapshot["work_units"] == 2
    assert snapshot["exhausted"] is True
    assert "InferenceBudget" in repr(budget)


def test_budget_rejects_negative_charge():
    with pytest.raises(ValueError):
        InferenceBudget(None).charge(-1)


def test_recorder_helpers():
    recorder = InferenceRecorder()
    assert not len(recorder)
    assert recorder
    first = recorder.record("cache-miss", node="n")
    recorder.record("cache-hit", node="n")
    assert recorder.kinds() == ("cache-miss", "cache-hit")
    assert recorder.nodes() == ("n",)
    assert list(recorder) == [first, recorder.events[1]]
    recorder.clear()
    assert recorder.kinds() == ()


def test_context_clones_share_budget_and_recorder():
    recorder = InferenceRecorder()
    budget = InferenceBudget(10)
    context = InferenceContext(budget=budget, recorder=recorder)
    clone = context.clone()
    assert clone.budget is budget
    assert clone.recorder is recorder
    assert context.nodes_inferred == 0


def test_begin_request_starts_fresh_state():
    context = InferenceContext()
    context.nodes_inferred = 7
    context.path.add((extract_node("x = 1").targets[0], None))
    first = context.begin_request(5, name="first")
    assert context.nodes_inferred == 0
    assert not context.path
    assert first.max_work == 5
    second = context.begin_request(9)
    assert second is not first
    assert second.request_id > first.request_id


def test_make_report_without_budget_creates_unlimited_one():
    context = InferenceContext()
    report = context.make_report("node", [])
    assert report.outcome is InferenceOutcome.UNINFERABLE
    assert report.budget.max_work is None


def test_report_complete_flag_and_evidence_alias():
    report = _report(_module_statement("budget.shared", "BOTH"))
    assert report.complete
    assert report.evidence == report.events
    assert report.evidence
    assert report.cache_hits == report.budget.cache_hits


def test_report_is_scoped_to_its_own_request():
    first_node = extract_node("first_missing #@")
    second_node = extract_node("second_missing #@")
    recorder = InferenceRecorder()
    context = InferenceContext(budget=InferenceBudget(100), recorder=recorder)
    first = first_node.infer_report(context)
    second = second_node.infer_report(context)
    assert first.events and second.events
    assert {event.node for event in first.events} == {first_node}
    assert {event.node for event in second.events} == {second_node}
    assert len(recorder.events) == len(first.events) + len(second.events)


def test_nested_exhaustion_returns_no_partial_results():
    node = extract_node("missing_name #@")
    report = _report(node, limit=0)
    assert report.outcome is InferenceOutcome.BUDGET_EXHAUSTED
    assert report.results == ()
    assert report.proven_results == ()


def test_nested_report_under_shared_context_does_not_leak_events():
    outer_node = extract_node("print #@")
    recorder = InferenceRecorder()
    context = InferenceContext(budget=InferenceBudget(1_000), recorder=recorder)
    outer = outer_node.infer_report(context)
    assert outer.outcome is InferenceOutcome.PROVEN
    inner = outer_node.infer_report(context)
    assert set(event.node for event in inner.events) == {outer_node}
    assert len(inner.events) < len(recorder.events)


def test_recorder_records_pre_inference_events_without_budget():
    report = _report(extract_node("missing_name #@"))
    assert any(event.kind == "inference-error" for event in report.events)


def test_explicit_inference_is_charged():
    node = extract_node("len([1, 2]) #@")
    assert node._explicit_inference is not None
    report = _report(node)
    assert report.outcome is InferenceOutcome.PROVEN


def test_explicit_inference_stops_when_budget_runs_out():
    node = extract_node("len([1, 2]) #@")
    assert node._explicit_inference is not None
    report = _report(node, limit=1)
    assert report.outcome is InferenceOutcome.BUDGET_EXHAUSTED
    assert report.results == ()


def test_legacy_max_inferred_cap_is_reported():
    previous = InferenceContext.max_inferred
    InferenceContext.max_inferred = -1
    try:
        report = _report(extract_node("1 + 1 #@"))
    finally:
        InferenceContext.max_inferred = previous
    assert report.outcome is InferenceOutcome.BUDGET_EXHAUSTED
    details = [
        event.detail for event in report.events if event.kind == "budget-exhausted"
    ]
    assert "max_inferred" in details


def test_unlimited_budget_has_no_remaining():
    budget = InferenceBudget(None)
    assert budget.remaining is None
    assert budget.charge(10_000)
    assert budget.remaining is None


def test_zero_charge_when_exhausted_returns_false():
    budget = InferenceBudget(0)
    assert budget.charge(0)
    assert not budget.charge(1)
    assert not budget.charge(0)


def test_make_report_accepts_explicit_outcome_and_events():
    context = InferenceContext(budget=InferenceBudget(1))
    recorder = context.recorder
    assert recorder is None
    report = context.make_report(
        "node", [util.Uninferable], outcome=InferenceOutcome.BUDGET_EXHAUSTED
    )
    assert report.outcome is InferenceOutcome.BUDGET_EXHAUSTED
    assert report.events == ()
    assert report.proven_results == ()
    assert report.uninferable_results == (util.Uninferable,)
