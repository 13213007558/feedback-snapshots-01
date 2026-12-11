"""Command-line demonstration of the corrected rate-control group.

Run from the repository root with the project virtualenv::

    .venv/bin/python -m rate_control_group.demo

It replays the incident timeline, prints the per-second start histogram and
the acceptance check table, runs the P99 overhead probe and exits with
status 0 only when every invariant holds.
"""

from __future__ import annotations

import logging
import sys

from .bench import health_overhead
from .scenario import NarrativeConfig, run_narrative


def render_report(report) -> str:
    lines: list[str] = []
    lines.append("=" * 78)
    lines.append("Dramatiq rate-controlled group: release-after-throttle replay")
    lines.append("=" * 78)
    lines.append(
        f"pid={report.pid} release_at={report.release_at:.3f} "
        f"controlled_starts={len(report.starts)} neighbor_samples={len(report.neighbor_samples)}"
    )
    lines.append("")
    lines.append("Starts per 1.0s bucket after lift (effective limit = %s):" % report.gate_snapshot.get("limit"))
    for index, count in enumerate(report.per_second_counts()):
        lines.append(f"  second +{index}..{index + 1}s: {count:3d} {'#' * count}")
    lines.append("")
    lines.append("Starts per 0.5s bucket after lift:")
    for lo, count in report.histogram(0.5):
        lines.append(f"  +{lo:4.1f}..{lo + 0.5:4.1f}s: {count:3d} {'#' * count}")
    lines.append("")
    lines.append(
        f"rolling_max_1s={report.rolling_max(1.0)} "
        f"first_2s={int(report.timings.get('first_two_seconds', 0))} "
        f"max_post_release_gap_ms={report.timings.get('max_gap_ms', 0):.1f} "
        f"neighbor_p99_ms={report.timings.get('neighbor_p99_ms', 0):.2f}"
    )
    lines.append(
        f"starts_during_pause={report.evidence.get('starts_during_pause')} "
        f"slow_start_offsets_vs_throttle={report.evidence.get('slow_start_offsets')}"
    )
    lines.append(
        f"slow_states={report.evidence.get('slow_states')} " f"cancel_state={report.evidence.get('cancel_state')}"
    )
    lines.append(
        f"neighbor_during_pause_completions={report.evidence.get('neighbor_during_pause_completions')} "
        f"thread_idents_persisted={report.thread_idents_before == report.thread_idents_after}"
    )
    lines.append("")
    lines.append("Acceptance checks:")
    for check in report.checks:
        lines.append(f"  [{'PASS' if check.passed else 'FAIL'}] {check.name}")
        lines.append(f"         {check.detail}")
    lines.append("=" * 78)
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    logging.disable(logging.CRITICAL)
    quick = "--quick" in (argv or sys.argv[1:])
    config = NarrativeConfig(
        rate=10,
        pause_seconds=1.0 if quick else 2.0,
        backlog=24 if quick else 60,
        release_slow_after=0.5 if quick else 1.2,
    )
    report, _service = run_narrative(config)
    print(render_report(report))

    print("\nP99 overhead probe:")
    overhead = health_overhead()
    gate = overhead["gate_acquire"]
    print(f"  gate acquire p50={gate['p50_ms']:.3f}ms p99={gate['p99_ms']:.3f}ms max={gate['max_ms']:.3f}ms")
    print(
        f"  healthy neighbor p99 baseline={overhead['baseline']['p99_ms']:.2f}ms "
        f"with-filter={overhead['middleware_filter']['p99_ms']:.2f}ms "
        f"delta={overhead['delta_p99_ms']:.2f}ms (limit +50ms)"
    )
    print(f"  overhead check: {'PASS' if overhead['passed'] else 'FAIL'}")

    success = report.ok and overhead["passed"]
    print("\nOVERALL:", "PASS" if success else "FAIL")
    return 0 if success else 1


if __name__ == "__main__":
    raise SystemExit(main())
