#!/usr/bin/env python3
"""Replayable acceptance verification for feedback task 77761.

Scenario
--------
The thread dashboard and the sync verification tool read the same
self-generated minidump.  One thread's CONTEXT record is only half stored
while the other threads are healthy.  The fix must guarantee:

1. Sync (``MinidumpFile``) and async (``AMinidumpFile``) return complete
   contexts bound to the real ThreadId for every healthy thread, including
   under interleaved reads of two dump files and any table position.
2. The insufficient thread is reported only with its own ThreadId and the
   advertised file range (rva .. rva + DataSize); it is never attributed
   to another healthy thread.
3. A bad archive costs less than 12 MiB of additional peak RSS.
4. Healthy-archive query P95 is no more than 1.2x the pristine seed code.

Usage::

    .venv/bin/python scripts/verify_thread_context_77761.py [--baseline-src DIR]

The functional assertions live in ``tests/test_thread_context_identity.py``;
the RSS probe is ``tests/rss_probe_thread_context.py``.  This script runs both
and performs the P95 A/B comparison against the pristine checkout.
"""

import argparse
import json
import os
import subprocess
import sys
import tempfile
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, 'tests'))

import synthetic_minidump as sm  # noqa: E402

DEFAULT_BASELINE = (
    '/Users/apple/Documents/用户反馈项目/run-control/launch-20261211-0000-system-storage/'
    'preparation/sources/skelsec--minidump'
)

BENCH_CODE = r'''
import sys, time, statistics, json, logging
logging.disable(logging.CRITICAL)
import minidump
from minidump.minidumpfile import MinidumpFile
path, rounds = sys.argv[1], int(sys.argv[2])
mf = MinidumpFile.parse(path)
lat = []
for _ in range(rounds):
    t0 = time.perf_counter()
    fresh = MinidumpFile.parse(path)
    count = sum(1 for t in fresh.threads.threads if getattr(t, "ContextObject", None) is not None)
    lat.append((time.perf_counter() - t0) * 1000)
lat.sort()
p95 = lat[min(len(lat) - 1, int(0.95 * len(lat)))]
print(json.dumps({"code": minidump.__file__, "p95_ms": round(p95, 3),
                  "p50_ms": round(statistics.median(lat), 3), "threads": count}))
'''


def run(cmd, **kwargs):
    print('+', ' '.join(str(c) for c in cmd))
    return subprocess.run(cmd, cwd=ROOT, capture_output=True, text=True, **kwargs)


def run_pytest():
    proc = run([sys.executable, '-m', 'pytest', '-p', 'no:cacheprovider', '-q',
                'tests/test_thread_context_identity.py', 'tests/test_thread_context_perf.py'])
    tail = '\n'.join(proc.stdout.splitlines()[-15:])
    print(tail)
    if proc.returncode != 0:
        print(proc.stderr[-4000:])
    return proc.returncode == 0


def run_rss_probe():
    proc = run([sys.executable, os.path.join(ROOT, 'tests', 'rss_probe_thread_context.py')])
    print(proc.stdout.strip())
    if proc.returncode != 0:
        print(proc.stderr[-2000:])
    try:
        payload = json.loads(proc.stdout.strip().splitlines()[-1])
        return payload['passed'], payload
    except Exception:
        return False, None


def build_healthy_benchmark_dump():
    tmp = tempfile.mkdtemp(prefix='md77761-verify-')
    path = os.path.join(tmp, 'healthy_256.dmp')
    specs, truth = sm.healthy_specs(0xABC000, tids=tuple(range(1000, 1256)))
    sm.build_minidump(path, specs, truth=truth)
    return path, tmp


def bench_p95(source_path: str, dump_path: str, cwd: str, rounds: int = 300):
    env = dict(os.environ)
    env['PYTHONPATH'] = source_path
    proc = subprocess.run(
        [sys.executable, '-S', '-c', BENCH_CODE, dump_path, str(rounds)],
        cwd=cwd, env=env, capture_output=True, text=True, timeout=300,
    )
    if proc.returncode != 0:
        raise RuntimeError('benchmark failed for %s:\n%s' % (source_path, proc.stderr[-2000:]))
    return json.loads(proc.stdout.strip().splitlines()[-1])


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--baseline-src', default=DEFAULT_BASELINE)
    parser.add_argument('--skip-pytest', action='store_true')
    args = parser.parse_args()

    results = {}
    ok = True

    if not args.skip_pytest:
        print('\n== 1. Functional + performance pytest suite ==')
        results['pytest'] = run_pytest()
        ok = ok and results['pytest']

    print('\n== 2. Bad-archive RSS budget (< 12 MiB) ==')
    rss_ok, rss_payload = run_rss_probe()
    results['rss'] = rss_ok
    ok = ok and rss_ok
    if rss_payload:
        print('RSS growth: %.3f MiB (limit 12 MiB)' % rss_payload['rss_growth_mib'])

    print('\n== 3. Healthy query P95 vs pristine seed (<= 1.2x) ==')
    dump_path, bench_cwd = build_healthy_benchmark_dump()
    fixed = bench_p95(ROOT, dump_path, bench_cwd)
    print('fixed  :', fixed['p95_ms'], 'ms P95', fixed['code'])
    results['fixed_p95_ms'] = fixed['p95_ms']
    if os.path.isdir(args.baseline_src) and os.path.isfile(
            os.path.join(args.baseline_src, 'minidump', 'minidumpfile.py')):
        baseline = bench_p95(args.baseline_src, dump_path, bench_cwd)
        ratio = fixed['p95_ms'] / baseline['p95_ms'] if baseline['p95_ms'] else float('inf')
        print('baseline:', baseline['p95_ms'], 'ms P95', baseline['code'])
        print('ratio fixed/baseline = %.3f (limit 1.200)' % ratio)
        results['baseline_p95_ms'] = baseline['p95_ms']
        results['p95_ratio'] = round(ratio, 3)
        p95_ok = ratio <= 1.2
        results['p95'] = p95_ok
        ok = ok and p95_ok
    else:
        print('baseline source not found at %s; skipped A/B ratio' % args.baseline_src)
        results['p95'] = None

    print('\n== Acceptance summary ==')
    for key, value in results.items():
        print('%-16s %s' % (key, value))
    print('OVERALL:', 'PASS' if ok else 'FAIL')
    return 0 if ok else 1


if __name__ == '__main__':
    raise SystemExit(main())
