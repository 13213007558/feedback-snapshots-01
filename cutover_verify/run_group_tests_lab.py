"""Run tests/test_group.py inside the Linux lab against the LAB_OLD Redis.

The lab worker injects LAB_OLD_HOST/PORT for the request's private Redis pair.
RQTestCase scans empty logical databases 4..16 on localhost by default; this
runner redirects the test suite's Redis constructor at the lab instance while
preserving the selected database number.
"""

from __future__ import annotations

import os
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

import redis  # noqa: E402

HOST = os.environ.get('LAB_OLD_HOST', '127.0.0.1')
PORT = int(os.environ.get('LAB_OLD_PORT', '6379'))


class LabRedis(redis.Redis):
    def __init__(self, *args, **kwargs):
        kwargs.setdefault('host', HOST)
        kwargs.setdefault('port', PORT)
        super().__init__(*args, **kwargs)


import tests  # noqa: E402
import tests.test_group as test_group  # noqa: E402

tests.Redis = LabRedis
test_group.Redis = LabRedis

import pytest  # noqa: E402

raise SystemExit(
    pytest.main(
        [
            '-v',
            '-p',
            'no:cacheprovider',
            str(ROOT / 'tests' / 'test_group.py'),
        ]
    )
)
