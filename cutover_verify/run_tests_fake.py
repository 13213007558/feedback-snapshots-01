"""Run the new TestGroupLocalLedger class against the in-process FakeRedis.

Validation-only runner for sandboxes without a reachable Redis. The canonical
run is ``pytest tests/test_group.py`` against real Redis.
"""

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'cutover_verify'))
sys.path.insert(0, str(ROOT))

import fake_redis  # noqa: E402

import tests  # noqa: E402
import tests.test_group as test_group  # noqa: E402
from rq import Queue  # noqa: E402

tests.Redis = fake_redis.FakeRedis
test_group.Redis = fake_redis.FakeRedis
Queue.empty = lambda self: None  # RQTestCase.flushdb already isolates tests

import pytest  # noqa: E402

raise SystemExit(
    pytest.main(
        [
            'tests/test_group.py::TestGroupLocalLedger',
            '-v',
            '-p',
            'no:cacheprovider',
            '--no-header',
        ]
    )
)
