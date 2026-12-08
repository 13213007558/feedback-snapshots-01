"""Unit tests for the refresh barrier (no PostgreSQL required)."""
from __future__ import annotations

import threading
import time

import pytest

from app.dynamic_engine import (
    DynamicEngine,
    RefreshInProgress,
    SessionConfig,
)


def _make_dyn(pool_size=8, max_overflow=8, refresh_overflow=4):
    dyn = DynamicEngine.__new__(DynamicEngine)
    dyn._lock = threading.Lock()
    dyn._config = SessionConfig(1, "app_v1")
    dyn.pool_size = pool_size
    dyn.max_overflow = max_overflow
    dyn.refresh_overflow = refresh_overflow
    dyn.drain_timeout = 5.0
    dyn.checkout_timeout = 30.0
    dyn.application_prefix = "dynengine"
    dyn._cond = threading.Condition()
    dyn._draining = False
    dyn._in_flight = 0
    dyn._stale = 0
    marked = {"n": 0}
    dyn._mark_pool_generation = lambda: marked.__setitem__("n", marked["n"] + 1)
    dyn._marks = marked

    class _FakePool:
        def __init__(self):
            self.disposed = 0

        def checkedout(self):
            return dyn._in_flight

        def checkedin(self):
            return 0

        def dispose(self):
            self.disposed += 1

    fake = type("E", (), {"pool": _FakePool()})()
    fake.dispose = fake.pool.dispose
    dyn.engine = fake
    return dyn


# Checkout/checkin bookkeeping mirroring DynamicEngine's event handlers.
def checkout(dyn, stale=False, wait_timeout=None):
    with dyn._cond:
        if dyn._draining:
            admitted = dyn._cond.wait_for(
                lambda: not dyn._draining,
                timeout=dyn.checkout_timeout if wait_timeout is None
                else wait_timeout,
            )
            assert admitted, "checkout barrier admission timed out"
        dyn._in_flight += 1
    # Track the backend generation the way the real event handler does.
    dyn._last_gen = dyn._config.generation - (1 if stale else 0)


def checkin(dyn, stale=False):
    with dyn._cond:
        dyn._in_flight -= 1
        if stale and dyn._last_gen < dyn._config.generation:
            dyn._stale = max(0, dyn._stale - 1)
        dyn._cond.notify_all()


def test_generation_must_increase():
    dyn = _make_dyn()
    with pytest.raises(ValueError):
        dyn.refresh(SessionConfig(1, "app_v1"))


def test_freeze_waits_for_drain_budget_then_marks_generation():
    dyn = _make_dyn()
    for _ in range(10):
        checkout(dyn, stale=True)

    result = {}

    def do_refresh():
        result["stale"] = dyn.refresh(SessionConfig(2, "app_v2"))

    thread = threading.Thread(target=do_refresh)
    thread.start()
    time.sleep(0.1)
    assert thread.is_alive()          # frozen: 10 stale > refresh_overflow(4)
    assert dyn.is_draining

    for _ in range(6):                # drop to four stale
        checkin(dyn, stale=True)
    thread.join(timeout=2)
    assert not thread.is_alive()
    assert result["stale"] == 4
    assert dyn._marks["n"] == 1       # invalidation timestamp advanced
    assert not dyn.is_draining        # barrier lifted by refresh itself

    for _ in range(4):
        checkin(dyn, stale=True)


def test_concurrent_refresh_rejected():
    dyn = _make_dyn()
    dyn._draining = True
    with pytest.raises(RefreshInProgress):
        dyn.refresh(SessionConfig(2, "app_v2"))


def test_no_new_checkout_during_freeze():
    dyn = _make_dyn()
    for _ in range(6):
        checkout(dyn, stale=True)

    def refresh():
        dyn.refresh(SessionConfig(2, "app_v2"))

    refresher = threading.Thread(target=refresh)
    refresher.start()
    deadline = time.monotonic() + 2
    while not dyn.is_draining and time.monotonic() < deadline:
        time.sleep(0.01)
    assert dyn.is_draining

    admitted = {}

    def queued():
        checkout(dyn)                # must block while frozen
        admitted["got_in"] = True
        checkin(dyn)

    waiter = threading.Thread(target=queued)
    waiter.start()
    time.sleep(0.2)
    assert "got_in" not in admitted  # still parked before QueuePool

    for _ in range(2):               # get stale down to the 4 budget
        checkin(dyn, stale=True)
    refresher.join(timeout=2)
    waiter.join(timeout=2)
    assert admitted.get("got_in") is True
    for _ in range(4):
        checkin(dyn, stale=True)


def test_drain_timeout_restores_barrier():
    dyn = _make_dyn(refresh_overflow=4)
    for _ in range(8):
        checkout(dyn, stale=True)
    with pytest.raises(TimeoutError):
        dyn.refresh(SessionConfig(2, "app_v2"), timeout=0.1)
    assert not dyn.is_draining
    assert dyn._marks["n"] == 0      # generation never marked on timeout
    for _ in range(8):
        checkin(dyn, stale=True)


def test_reap_idle_waits_for_stale_then_disposes():
    dyn = _make_dyn()
    for _ in range(3):
        checkout(dyn, stale=True)
    # The stale counter is seeded by refresh() in production; seed it directly
    # here so reap_idle() has something to wait on.
    with dyn._cond:
        dyn._stale = 3

    result = {}

    def reap():
        result["remaining"] = dyn.reap_idle(timeout=5)

    thread = threading.Thread(target=reap)
    thread.start()
    time.sleep(0.1)
    assert thread.is_alive()        # 3 stale still open
    for _ in range(3):
        checkin(dyn, stale=True)    # each checkin notifies the condition
    thread.join(timeout=2)
    assert not thread.is_alive()
    assert result["remaining"] == 0
    assert dyn.engine.pool.disposed == 1

