from __future__ import annotations

import itertools

import pytest

from inventory.dualwrite import DualWriter, CutoverState
from inventory.schema import dsn_from_env
from inventory.store import InventoryStore


def _dsn(label: str) -> str:
    return dsn_from_env(label)


# Monotonic across the whole session so batch ids never collide, even if a
# truncation is skipped or a test leaves committed rows behind.
_GLOBAL_BATCH_IDS = itertools.count(10_000)


@pytest.fixture(scope="session")
def old_store() -> InventoryStore:
    store = InventoryStore("old", _dsn("OLD"), min_size=2, max_size=4)
    store.deploy_schema()
    yield store
    store.close()


@pytest.fixture(scope="session")
def new_store() -> InventoryStore:
    store = InventoryStore("new", _dsn("NEW"), min_size=2, max_size=4)
    store.deploy_schema()
    yield store
    store.close()


@pytest.fixture
def writer(old_store: InventoryStore, new_store: InventoryStore) -> DualWriter:
    old_store.reset()
    new_store.reset()
    return DualWriter(old_store, new_store, state=CutoverState.DUAL)


@pytest.fixture
def batch_id_seq() -> itertools.count:
    return _GLOBAL_BATCH_IDS
