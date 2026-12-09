"""Independent acceptance gates for a cutover drill report.

The checks bind the report facts to the task's observable end state:
only genuinely failed, original-session messages retry; the new session's
same-sequence healthy work is untouched and completes once; normal tasks have
zero failures; idle consumer channels return inside one second.
"""
from __future__ import annotations

from typing import Any

from model import NEW, OLD


def _check(checks: list[dict[str, Any]], name: str, passed: bool, detail: str,
           *, core: bool = True) -> None:
    checks.append({'name': name, 'passed': bool(passed), 'core': core, 'detail': detail})


def evaluate_report(report: dict[str, Any]) -> dict[str, Any]:
    checks: list[dict[str, Any]] = []
    plan = report['plan']
    facts = report['facts']
    timing = report['timeline']
    idle = report['idle']

    injected = {tuple(pair) for pair in plan['injected_fail_keys']}
    old_retried = {tuple(pair) for pair in facts['old_retry_keys']}
    old_nacked_first = {tuple(pair) for pair in facts['old_nacked_first_keys']}
    new_nack_keys = {tuple(pair) for pair in facts['new_nacked_keys']}
    new_retry_keys = {tuple(pair) for pair in facts['new_retry_keys']}

    _check(checks, 'only_injected_old_segment_enters_retry',
           old_retried == injected and old_nacked_first == injected,
           f'injected={sorted(injected)} old_nacked_first={sorted(old_nacked_first)} '
           f'old_retried={sorted(old_retried)}')

    _check(checks, 'late_old_batch_rejection_never_reaches_new_session',
           not new_nack_keys and not new_retry_keys and facts['new_session_nack_count'] == 0,
           f'new_nacked={sorted(new_nack_keys)} new_retried={sorted(new_retry_keys)} '
           f"new_session_nack_count={facts['new_session_nack_count']}")

    old_keys = {tuple(pair) for pair in facts['old_completion_keys']}
    new_keys = {tuple(pair) for pair in facts['new_completion_keys']}
    expected_old = {(b, s) for b in range(1, plan['batches'] + 1)
                    for s in range(1, plan['per_batch'] + 1)}
    _check(checks, 'every_side_task_completes_exactly_once',
           old_keys == expected_old and new_keys == expected_old
           and facts['old_completion_count'] == plan['total_per_side']
           and facts['new_completion_count'] == plan['total_per_side'],
           f"old_completions={facts['old_completion_count']} new_completions="
           f"{facts['new_completion_count']} expected={plan['total_per_side']}")

    failure_events = {tuple(pair) for pair in facts['business_failure_keys']}
    _check(checks, 'no_healthy_task_fails',
           failure_events == injected,
           f'business_failure_keys={sorted(failure_events)} injected={sorted(injected)}')

    ordering_ok = (timing.get('old_segment_nack_at') is not None
                   and timing.get('new_fail_batch_last_ack_at') is not None
                   and timing['old_segment_nack_at'] > timing['new_fail_batch_last_ack_at'])
    _check(checks, 'old_rejection_is_late_relative_to_new_healthy_completion',
           ordering_ok,
           f"old_segment_nack_at={timing.get('old_segment_nack_at')} "
           f"new_fail_batch_last_ack_at={timing.get('new_fail_batch_last_ack_at')}")

    routing_violations = facts['routing_violations']
    _check(checks, 'every_frame_uses_its_owning_channel',
           not routing_violations, f'routing_violations={routing_violations}')

    recovery = idle.get('recovery_seconds')
    gate = idle.get('gate_seconds', 1.0)
    _check(checks, 'idle_channels_recover_within_one_second',
           recovery is not None and recovery <= gate,
           f'recovery_seconds={recovery} gate={gate} '
           f"old_close_seconds={idle.get('old_close_seconds')} "
           f"baseline_idle={idle.get('baseline_idle_consumer')} "
           f"post_idle={idle.get('post_recovery_idle_consumer')}")

    multiple_frames = facts['old_multiple_frames']
    boundary_ok = all(frame.get('strategy') == 'multiple'
                      and frame.get('channel_number') == facts['old_channel_number']
                      and frame.get('affected_tags') for frame in multiple_frames)
    _check(checks, 'batch_nack_boundary_scoped_to_old_channel',
           len(multiple_frames) == 1 and boundary_ok,
           f'old_multiple_frames={multiple_frames} old_channel_number='
           f"{facts['old_channel_number']}")

    core_failed = [c for c in checks if c['core'] and not c['passed']]
    return {'passed': not core_failed, 'checks': checks,
            'failed_core': [c['name'] for c in core_failed]}
