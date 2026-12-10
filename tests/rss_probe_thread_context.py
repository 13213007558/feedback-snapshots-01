#!/usr/bin/env python3
"""RSS probe for the task-77761 thread-context fix.

Builds a bad archive (half-stored context, descriptor still declaring the
full canonical size) and an adversarial archive with a gigantic declared
context size, then repeatedly resolves them.  Prints a JSON measurement and
fails if the peak RSS growth exceeds the 12 MiB acceptance budget.

Run with the project interpreter, e.g.::

    .venv/bin/python tests/rss_probe_thread_context.py
"""

import json
import logging
import os
import resource
import sys
import tempfile

logging.disable(logging.CRITICAL)

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import synthetic_minidump as sm  # noqa: E402
from minidump.minidumpfile import MinidumpFile  # noqa: E402

RSS_LIMIT_BYTES = 12 * 1024 * 1024
ITERATIONS = 2000


def peak_rss_bytes():
    value = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
    # macOS reports ru_maxrss in bytes; Linux reports KiB.
    return value if sys.platform == 'darwin' else value * 1024


def main():
    with tempfile.TemporaryDirectory(prefix='md77761-rss-') as tmp:
        bad_specs, _ = sm.scenario_specs(0xDEF000, bad_tid=505, mode='file_eof')
        bad_path = os.path.join(tmp, 'bad.dmp')
        sm.build_minidump(bad_path, bad_specs)

        huge_specs, _ = sm.scenario_specs(0xDEF100, bad_tid=506, mode='huge_declared')
        huge_path = os.path.join(tmp, 'huge.dmp')
        sm.build_minidump(huge_path, huge_specs)

        # Warm up imports, allocation pools and file handles.
        MinidumpFile.parse(bad_path)
        MinidumpFile.parse(huge_path)

        before = peak_rss_bytes()
        for _ in range(ITERATIONS):
            mf = MinidumpFile.parse(bad_path)
            statuses = [(t.ThreadId, t.ContextReport.status) for t in mf.threads.threads]
            assert ('505', 'truncated') in [(str(tid), st) for tid, st in statuses]
        for _ in range(ITERATIONS):
            mf = MinidumpFile.parse(huge_path)
            statuses = [(t.ThreadId, t.ContextReport.status) for t in mf.threads.threads]
            assert ('506', 'truncated') in [(str(tid), st) for tid, st in statuses]
        after = peak_rss_bytes()

    growth = after - before
    result = {
        'peak_rss_before_bytes': before,
        'peak_rss_after_bytes': after,
        'rss_growth_bytes': growth,
        'rss_growth_mib': round(growth / 1024 / 1024, 3),
        'limit_bytes': RSS_LIMIT_BYTES,
        'iterations': ITERATIONS,
        'passed': growth < RSS_LIMIT_BYTES,
    }
    print(json.dumps(result))
    if not result['passed']:
        print('RSS budget exceeded', file=sys.stderr)
        return 1
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
