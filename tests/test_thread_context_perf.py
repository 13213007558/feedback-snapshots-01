"""Resource and latency guards for the thread-context fix.

The hard 12 MiB RSS budget is measured in a fresh interpreter by
``rss_probe_thread_context.py`` (matching the independent review probes).
The P95 test is a loose in-process smoke guard; the strict 1.2x comparison
against the pristine seed is performed by
``scripts/verify_thread_context_77761.py``.
"""

import json
import os
import statistics
import subprocess
import sys
import time

import pytest

from tests.synthetic_minidump import build_minidump, healthy_specs

PROJECT_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
RSS_PROBE = os.path.join(PROJECT_ROOT, 'tests', 'rss_probe_thread_context.py')


def test_bad_archive_extra_rss_under_12_mib():
    proc = subprocess.run(
        [sys.executable, RSS_PROBE],
        cwd=PROJECT_ROOT,
        capture_output=True,
        text=True,
        timeout=120,
    )
    assert proc.returncode == 0, proc.stderr[-2000:]
    payload = json.loads(proc.stdout.strip().splitlines()[-1])
    assert payload['passed'] is True
    assert payload['rss_growth_bytes'] < 12 * 1024 * 1024


def test_healthy_context_query_p95_is_small(tmp_path):
    path = str(tmp_path / 'healthy_perf.dmp')
    specs, truth = healthy_specs(0xCAFE000, tids=tuple(range(1, 65)))
    build_minidump(path, specs, truth=truth)

    from minidump.minidumpfile import MinidumpFile
    import logging
    logging.disable(logging.CRITICAL)

    mf = MinidumpFile.parse(path)
    # Warm the cached report path.
    assert all(r.ok for r in mf.resolve_thread_contexts())

    cached_latencies = []
    for _ in range(500):
        start = time.perf_counter()
        reports = mf.resolve_thread_contexts()
        cached_latencies.append((time.perf_counter() - start) * 1000)
    cached_latencies.sort()
    cached_p95 = cached_latencies[min(len(cached_latencies) - 1, int(0.95 * len(cached_latencies)))]
    assert cached_p95 < 5.0, cached_p95

    parse_latencies = []
    for _ in range(100):
        start = time.perf_counter()
        fresh = MinidumpFile.parse(path)
        assert len(fresh.resolve_thread_contexts()) == 64
        parse_latencies.append((time.perf_counter() - start) * 1000)
    parse_latencies.sort()
    parse_p95 = parse_latencies[min(len(parse_latencies) - 1, int(0.95 * len(parse_latencies)))]
    # Generous absolute guard for a 64-thread dump on a shared machine.
    assert parse_p95 < 50.0, parse_p95
    print('\ncached_query_p95_ms=%.3f parse64_p95_ms=%.3f' % (cached_p95, parse_p95))
