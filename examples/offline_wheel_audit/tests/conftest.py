"""Make the in-tree packaging and the prototype importable from the tests."""

from __future__ import annotations

import shutil
import sys
import tempfile
from collections.abc import Iterator
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[3]
EXAMPLE = Path(__file__).resolve().parents[1]
for path in (ROOT / "src", EXAMPLE):
    if str(path) not in sys.path:
        sys.path.insert(0, str(path))


@pytest.fixture
def work_dir() -> Iterator[Path]:
    """Self-managed temp directory.

    The repository runs pytest with ``-p no:tmpdir`` for speed, so the
    built-in ``tmp_path`` fixture is unavailable; create and clean up our own.
    """
    directory = Path(tempfile.mkdtemp(prefix="offline-audit-"))
    try:
        yield directory
    finally:
        shutil.rmtree(directory, ignore_errors=True)


