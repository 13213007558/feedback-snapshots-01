"""End-to-end scenario and service-level-objective tests."""

from dualwrite.harness import (
    scenario_continuous_success,
    scenario_hot_failover,
    scenario_midstream_failure_then_retry,
)
from dualwrite.metrics import MEMORY_LIMIT_BYTES, P99_LIMIT_MS, LatencyStats
from dualwrite.reconcile import reconcile, reconcile_scope, rows_from_memory


def test_continuous_success_reconciles_within_slo():
    result = scenario_continuous_success()
    assert result.report.exact_match
    lat = result.objectives["latency"]
    assert lat["p99_ms"] < P99_LIMIT_MS
    assert result.objectives["memory"]["peak_python_bytes"] < MEMORY_LIMIT_BYTES


def test_midstream_failure_holds_on_legacy_then_completes_on_retry():
    result = scenario_midstream_failure_then_retry()
    assert result.background_segments > 0  # other traffic kept flowing
    assert result.report.legacy_micros_ok
    assert result.report.staging_micros_ok
    # The retried segment reconciled exactly (checked inside the scenario).
    assert result.objectives["p99_ok"]
    assert result.objectives["memory_ok"]


def test_hot_failover_backfills_every_gap():
    result = scenario_hot_failover()
    assert result.report.exact_match
    assert result.background_segments > 0
    legacy_seqs = {r.business_seq for r in rows_from_memory(result.legacy_backend)}
    staging_seqs = {r.business_seq for r in rows_from_memory(result.staging_backend)}
    assert legacy_seqs == staging_seqs


def test_both_ends_preserve_their_own_precision():
    result = scenario_continuous_success()
    legacy = rows_from_memory(result.legacy_backend)
    staging = rows_from_memory(result.staging_backend)
    assert all(row.captured_at.microsecond % 1000 == 0 for row in legacy)
    assert any(row.captured_at.microsecond % 1000 != 0 for row in staging)


def test_reconcile_scope_isolates_one_segment():
    result = scenario_midstream_failure_then_retry()
    # Pick a foreground segment range present on both backends.
    legacy = rows_from_memory(result.legacy_backend)
    staging = rows_from_memory(result.staging_backend)
    sample = sorted({r.business_seq for r in legacy if r.business_seq < 1_000_000})[
        :3
    ]
    scoped = reconcile_scope(legacy, staging, sample)
    assert scoped.exact_match
    assert scoped.shared_seqs == sample


def test_percentile_nearest_rank():
    stats = LatencyStats()
    for value in range(1, 101):
        stats.add(float(value))
    assert stats.percentile(stats.samples_ms, 99.0) == 99.0
    assert stats.p99_ms == 99.0
    assert stats.meets_p99_objective(180.0)


def test_p99_objective_violation_is_detected():
    stats = LatencyStats()
    # 200 samples: nearest-rank P99 is the element at index 197, so the three
    # slowest samples (indices 197-199) above the limit breach the objective.
    for _ in range(197):
        stats.add(1.0)
    for _ in range(3):
        stats.add(300.0)
    assert not stats.meets_p99_objective(180.0)
    assert stats.p99_ms == 300.0
