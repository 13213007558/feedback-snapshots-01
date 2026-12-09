#!/usr/bin/env python3
"""Standalone physical-RSS convergence probe for FB-20261209-SS-R09.

Runs in its own process (so no harness data retention can skew RSS), warms the
stable 32-device fleet, creates a large wave of distinct device labels and
gracefully retires them through ``MetricWrapperBase.retire``.  It then polls
the process resident set for ``--deadline`` seconds and reports whether the
extra RSS returns below 12 MiB.  Reclamation is performed by the library's
daemon reaper (expired entries -> GC -> malloc_trim on Linux); the probe does
not force a reclaim during the measured window.

Example (Linux grading fixture):
    python3 tools/oncall/rss_probe_r09.py --labels 100000 --json-out results/rss-probe.json
"""

import argparse
import json
import sys
import threading
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

import acceptance_r09 as acc  # noqa: E402
from prometheus_client import CollectorRegistry, Counter  # noqa: E402

LIMIT_MIB = 12.0


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--labels', type=int, default=20000)
    parser.add_argument('--waves', type=int, default=1)
    parser.add_argument('--deadline', type=float, default=3.0)
    parser.add_argument('--grace', type=float, default=0.75)
    parser.add_argument('--json-out', default=None)
    parser.add_argument('--strict', action='store_true',
                        help='enforce the 12 MiB assertion on every platform')
    args = parser.parse_args(argv)

    enforce = bool(args.strict or sys.platform.startswith('linux'))
    rss = acc.current_rss_bytes

    registry = CollectorRegistry()
    metric = Counter(
        'probe_device_events_total', 'RSS probe device counter.',
        ['device'], registry=registry)
    for index in range(32):
        metric.labels(device='base-%02d' % index).inc(100)
    acc.release_heap()
    time.sleep(0.2)
    base_rss = rss()

    peak_rss = base_rss
    stop_sampler = threading.Event()

    def sampler():
        nonlocal peak_rss
        while not stop_sampler.is_set():
            peak_rss = max(peak_rss, rss())
            time.sleep(0.005)

    sampler_thread = threading.Thread(target=sampler, name='r09-rss-probe-sampler', daemon=True)
    sampler_thread.start()

    churn_started = time.monotonic()
    per_wave = max(1, args.labels // max(1, args.waves))
    created = 0
    for wave in range(args.waves):
        for index in range(per_wave):
            name = 'churn-%d-%d' % (wave, index)
            child = metric.labels(device=name)
            child.inc(1)
            metric.retire(name, grace=args.grace)
            created += 1
    churn_ended = time.monotonic()
    churn_seconds = churn_ended - churn_started
    backlog = len(metric._retired)
    rss_at_end = rss()

    deadline = churn_ended + args.deadline
    convergence_seconds = None
    curve = []
    while time.monotonic() < deadline:
        current = rss()
        delta_mib = (current - base_rss) / acc.MIB
        elapsed = time.monotonic() - churn_ended
        curve.append({'t': round(elapsed, 3),
                      'rss_mib': round(current / acc.MIB, 2),
                      'delta_mib': round(delta_mib, 2)})
        if convergence_seconds is None and delta_mib < LIMIT_MIB:
            convergence_seconds = elapsed
        time.sleep(0.02)

    stop_sampler.set()
    sampler_thread.join(timeout=2)
    final_rss = rss()
    final_delta_mib = (final_rss - base_rss) / acc.MIB
    peak_delta_mib = (peak_rss - base_rss) / acc.MIB

    # Give the reaper a short deterministic drain for the report state.
    drain_deadline = time.monotonic() + 2.0
    while metric._retired and time.monotonic() < drain_deadline:
        time.sleep(0.02)
    remaining_retired = len(metric._retired)
    acc.release_heap()
    time.sleep(0.1)
    floor_rss = rss()
    floor_delta_mib = (floor_rss - base_rss) / acc.MIB

    passed = (convergence_seconds is not None and final_delta_mib < LIMIT_MIB) if enforce else True
    report = {
        'question_id': acc.QUESTION_ID,
        'platform': sys.platform,
        'python': sys.version.split()[0],
        'labels_created': created,
        'churn_seconds': round(churn_seconds, 3),
        'grace_s': args.grace,
        'backlog_at_churn_end': backlog,
        'remaining_retired_after_drain': remaining_retired,
        'baseline_rss_mib': round(base_rss / acc.MIB, 2),
        'rss_at_churn_end_mib': round(rss_at_end / acc.MIB, 2),
        'peak_delta_mib': round(peak_delta_mib, 2),
        'final_rss_mib': round(final_rss / acc.MIB, 2),
        'final_delta_mib': round(final_delta_mib, 2),
        'floor_rss_mib': round(floor_rss / acc.MIB, 2),
        'floor_delta_mib': round(floor_delta_mib, 2),
        'convergence_seconds': round(convergence_seconds, 3) if convergence_seconds is not None else None,
        'deadline_s': args.deadline,
        'limit_mib': LIMIT_MIB,
        'enforced': enforce,
        'passed': passed,
        'curve': curve,
    }
    print('RSS probe: created=%d churn=%.2fs backlog_end=%d'
          % (created, churn_seconds, backlog))
    print('RSS baseline=%.1f MiB peak_delta=%.2f MiB final_delta=%.2f MiB '
          'convergence=%s s enforced=%s'
          % (base_rss / acc.MIB, peak_delta_mib, final_delta_mib,
             report['convergence_seconds'], enforce))
    print('retired entries remaining after drain: %d' % remaining_retired)
    print('RSS PROBE:', 'PASSED' if passed else 'FAILED')
    if args.json_out:
        out = Path(args.json_out)
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(json.dumps(report, ensure_ascii=False, indent=2), encoding='utf-8')
        print('JSON report: %s' % out)
    return 0 if passed else 1


if __name__ == '__main__':
    raise SystemExit(main())
