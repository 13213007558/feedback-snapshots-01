from __future__ import annotations

import sys
from pathlib import Path

# Make the package importable without an editable install (sandbox has no uv).
ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import pytest  # noqa: E402

from kv_migration.backends.memory import InMemoryBackend, InMemoryDomain  # noqa: E402
from kv_migration.client import MigrationKV  # noqa: E402


@pytest.fixture
def domains() -> tuple[InMemoryDomain, InMemoryDomain]:
    old = InMemoryDomain(epoch=0, name="old")
    new = InMemoryDomain(epoch=1, name="new")
    return old, new


@pytest.fixture
def kv(domains) -> MigrationKV:
    old, new = domains
    return MigrationKV(old=InMemoryBackend(old), new=InMemoryBackend(new), active_epoch=0)
