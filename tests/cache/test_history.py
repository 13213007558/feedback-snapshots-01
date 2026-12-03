"""Tests for generation-aware history retention.

These tests use the controllable :class:`.ManualClock`, the in-process memory
backend and two different retention windows to exercise business reads,
history reads, generation-scoped reclamation and refresh failures entirely
deterministically.

"""

import datetime
import time

import pytest

from dogpile.cache import make_history_region
from dogpile.cache import make_region
from dogpile.cache.api import NO_VALUE
from dogpile.cache.history import _CleanupItem
from dogpile.cache.history import CleanupPlan
from dogpile.cache.history import HistoryCacheRegion
from dogpile.cache.history import HistoryRefreshError
from dogpile.cache.history import ManualClock
from dogpile.testing import eq_
from dogpile.testing import is_


def _region(
    retention_window,
    clock=None,
    backend="dogpile.cache.memory",
    expiration_time=None,
):
    region = make_history_region(
        history_retention_window=retention_window,
        clock=clock if clock is not None else ManualClock(0.0),
    )
    region.configure(backend, expiration_time=expiration_time)
    return region


def _raw_keys(region):
    return sorted(region.actual_backend._cache)


def _entry_key(region, key, gen):
    return region._entry_key(region._mangle(key), gen)


def _index_key(region, key):
    return region._index_key(region._mangle(key))


class ManualClockTest:
    def test_starts_at_given_time(self):
        clock = ManualClock(42.5)
        eq_(clock.time(), 42.5)

    def test_advance_and_set(self):
        clock = ManualClock(0.0)
        eq_(clock.advance(7), 7.0)
        eq_(clock.time(), 7.0)
        eq_(clock.set(100.0), 100.0)
        eq_(clock.time(), 100.0)

    def test_does_not_move_on_its_own(self):
        clock = ManualClock(3.0)
        eq_(clock.time(), 3.0)
        eq_(clock.time(), 3.0)


class HistoryConfigurationTest:
    def test_disabled_by_default(self):
        region = make_history_region()
        region.configure("dogpile.cache.memory")
        is_(region.history_enabled, False)
        eq_(region.history_retention_window, None)

    def test_timedelta_window(self):
        region = make_history_region(
            history_retention_window=datetime.timedelta(minutes=2)
        )
        eq_(region.history_retention_window, 120.0)
        is_(region.history_enabled, True)

    def test_negative_window_rejected(self):
        with pytest.raises(Exception):
            HistoryCacheRegion(history_retention_window=-1)

    def test_invalid_window_type_rejected(self):
        with pytest.raises(Exception):
            HistoryCacheRegion(history_retention_window="forever")


class NoRetentionParityTest:
    """Without a retention window the region behaves like a plain region."""

    @staticmethod
    def _pair():
        return (
            make_region().configure(
                "dogpile.cache.memory", expiration_time=10
            ),
            make_history_region().configure(
                "dogpile.cache.memory", expiration_time=10
            ),
        )

    def test_set_get_overwrite(self):
        plain, history = self._pair()
        for region in (plain, history):
            region.set("k", "first")
            region.set("k", "second")
            eq_(region.get("k"), "second")

    def test_invalidation_and_regeneration(self):
        plain, history = self._pair()
        for region in (plain, history):
            region.set("k", "v")
            time.sleep(0.1)
            region.invalidate(hard=True)
            is_(region.get("k"), NO_VALUE)
            eq_(region.get_or_create("k", lambda: "regen"), "regen")

    def test_delete_is_idempotent(self):
        plain, history = self._pair()
        for region in (plain, history):
            region.set("k", "v")
            region.delete("k")
            region.delete("k")
            is_(region.get("k"), NO_VALUE)
            eq_(_raw_keys(region), [])

    def test_history_api_is_inert(self):
        region = make_history_region()
        region.configure("dogpile.cache.memory")
        region.set("k", "v")
        eq_(region.get_history("k"), ())
        eq_(region.get_all_history("k"), ())
        is_(region.current_generation("k"), None)
        eq_(len(region.plan_cleanup()), 0)
        eq_(region.plan_cleanup().execute().reclaimed, ())

    def test_refresh_without_retention_returns_no_generation(self):
        region = make_history_region()
        region.configure("dogpile.cache.memory")
        result = region.refresh("k", lambda: "v")
        eq_(result.payload, "v")
        is_(result.generation, None)
        eq_(result.history, ())


class GenerationAndRefreshTest:
    def test_successful_refresh_advances_generation_and_archives(self):
        clock = ManualClock(1000.0)
        region = _region(100, clock)

        first = region.refresh("k", lambda: "v1")
        eq_(first.generation.gen, 1)
        eq_(first.history, ())
        eq_(region.get("k"), "v1")

        clock.advance(10)
        second = region.refresh("k", lambda: "v2")
        eq_(second.generation.gen, 2)
        eq_([entry.gen for entry in second.history], [1])
        eq_(region.get("k"), "v2")
        eq_([entry.payload for entry in region.get_history("k")], ["v1"])

    def test_business_read_only_sees_current_generation(self):
        region = _region(100)
        region.refresh("k", lambda: "v1")
        region.refresh("k", lambda: "v2")
        region.refresh("k", lambda: "v3")
        eq_(region.get("k"), "v3")
        eq_(
            [entry.payload for entry in region.get_history("k")],
            ["v2", "v1"],
        )

    def test_set_with_generation_reports_written_generation(self):
        region = _region(100)
        generation = region.set_with_generation("k", "v")
        eq_(generation.gen, 1)
        eq_(region.current_generation("k").gen, 1)

    def test_refresh_archives_displaced_generation(self):
        region = _region(50, expiration_time=None)
        region.set("m", "first")
        result = region.refresh("m", lambda: "second")
        eq_(result.generation.gen, 2)
        eq_(
            [entry.payload for entry in region.get_all_history("m")],
            ["first"],
        )

    def test_set_multi_archives_each_key(self):
        region = _region(50)
        region.set_multi({"p": 1, "q": 2})
        region.set_multi({"p": 11, "q": 22})
        eq_(region.get_multi(["p", "q"]), [11, 22])
        eq_([entry.gen for entry in region.get_all_history("p")], [1])
        eq_([entry.gen for entry in region.get_all_history("q")], [1])

    def test_failed_refresh_keeps_state_and_reports_it(self):
        clock = ManualClock(0.0)
        region = _region(100, clock)
        region.refresh("k", lambda: "v1")
        clock.advance(10)
        region.refresh("k", lambda: "v2")

        def boom():
            raise RuntimeError("creator blew up")

        with pytest.raises(HistoryRefreshError) as exc_info:
            region.refresh("k", boom)

        error = exc_info.value
        is_(error.key, "k")
        is_(isinstance(error.original, RuntimeError), True)
        eq_(error.last_generation.gen, 2)
        eq_([entry.gen for entry in error.history], [1])
        eq_(region.get("k"), "v2")
        eq_(region.current_generation("k").gen, 2)
        eq_([entry.gen for entry in region.get_history("k")], [1])

    def test_failed_refresh_preserves_original_exception_chain(self):
        region = _region(100)
        region.set("k", "v")
        with pytest.raises(HistoryRefreshError) as exc_info:
            region.refresh("k", self._boom)
        is_(isinstance(exc_info.value.__cause__, ValueError), True)

    @staticmethod
    def _boom():
        raise ValueError("nope")


class HistoryReadWindowTest:
    def test_window_filters_history_but_keeps_storage(self):
        clock = ManualClock(0.0)
        region = _region(100, clock)
        region.refresh("k", lambda: "v1")
        clock.advance(10)
        region.refresh("k", lambda: "v2")  # gen1 retired at t=10

        # just inside the window (t=109, age 99) gen1 is still readable
        clock.advance(99)
        eq_([entry.gen for entry in region.get_history("k")], [1])
        # reaching the window boundary ages it out, but it stays stored
        clock.advance(1)
        eq_([entry.gen for entry in region.get_history("k")], [])
        eq_([entry.gen for entry in region.get_all_history("k")], [1])

    def test_window_zero_expires_immediately(self):
        clock = ManualClock(0.0)
        region = _region(0, clock)
        region.refresh("a", lambda: 1)
        region.refresh("a", lambda: 2)
        eq_(region.get_history("a"), ())
        eq_([entry.gen for entry in region.get_all_history("a")], [1])
        eq_([item.gen for item in region.plan_cleanup("a").items], [1])

    def test_two_retention_windows_operate_independently(self):
        short_clock = ManualClock(0.0)
        long_clock = ManualClock(0.0)
        short = _region(10, short_clock)
        long = _region(100, long_clock)

        for region, clock in ((short, short_clock), (long, long_clock)):
            region.refresh("report", lambda: "r1")
            clock.advance(5)
            region.refresh("report", lambda: "r2")
            clock.advance(10)  # first generation retired 10 seconds ago

        eq_([item.gen for item in short.plan_cleanup("report").items], [1])
        eq_(short.get_history("report"), ())
        eq_(long.plan_cleanup("report").items, ())
        eq_([entry.gen for entry in long.get_history("report")], [1])
        eq_(short.get("report"), "r2")
        eq_(long.get("report"), "r2")


class InvalidationIndependenceTest:
    def test_region_invalidation_does_not_touch_history(self):
        clock = ManualClock(0.0)
        region = _region(100, clock)
        region.refresh("k", lambda: "v1")
        clock.advance(5)
        region.refresh("k", lambda: "v2")

        time.sleep(0.1)
        region.invalidate(hard=True)
        is_(region.get("k"), NO_VALUE)
        eq_([entry.payload for entry in region.get_history("k")], ["v1"])

        new_value = region.get_or_create("k", lambda: "v3")
        eq_(new_value, "v3")
        eq_(region.get("k"), "v3")
        eq_(
            [entry.payload for entry in region.get_all_history("k")],
            ["v2", "v1"],
        )

    def test_delete_removes_live_value_but_retains_history(self):
        region = _region(100)
        region.refresh("k", lambda: "v1")
        region.refresh("k", lambda: "v2")
        region.delete("k")
        is_(region.get("k"), NO_VALUE)
        eq_([entry.payload for entry in region.get_history("k")], ["v1"])


class MultiWorkerTest:
    """Two region instances (workers) sharing one backend dictionary."""

    @staticmethod
    def _workers(window, clock):
        shared = {}
        first = make_history_region(
            history_retention_window=window, clock=clock
        )
        second = make_history_region(
            history_retention_window=window, clock=clock
        )
        first.configure(
            "dogpile.cache.memory", arguments={"cache_dict": shared}
        )
        second.configure(
            "dogpile.cache.memory", arguments={"cache_dict": shared}
        )
        return first, second, shared

    def test_workers_share_generations_and_history(self):
        clock = ManualClock(0.0)
        first, second, _ = self._workers(100, clock)
        first.refresh("k", lambda: "w1-a")
        second.refresh("k", lambda: "w2")

        eq_(first.get("k"), "w2")
        eq_(second.current_generation("k").gen, 2)
        eq_(
            [entry.payload for entry in first.get_history("k")],
            ["w1-a"],
        )

    def test_stale_plan_from_one_worker_spares_new_generation(self):
        clock = ManualClock(0.0)
        first, second, shared = self._workers(100, clock)
        first.refresh("k", lambda: "v1")
        second.refresh("k", lambda: "v2")  # gen1 retired at t=0
        clock.advance(101)

        plan = first.plan_cleanup("k")
        eq_([item.gen for item in plan.items], [1])

        # second worker writes a fresh generation after the plan is captured
        second.refresh("k", lambda: "v3")
        eq_(second.current_generation("k").gen, 3)

        report = plan.execute()
        eq_([item.gen for item in report.reclaimed], [1])
        # the new generation follows normal rules and is untouched
        eq_(second.get("k"), "v3")
        eq_(second.current_generation("k").gen, 3)
        eq_([entry.gen for entry in first.get_all_history("k")], [2])
        # gen1 entry is gone from the real backend, gen3 live value remains
        assert _entry_key(first, "k", 1) not in shared
        assert first._mangle("k") in shared


class CleanupPlanTest:
    def test_plan_captures_only_expired_generations(self):
        clock = ManualClock(0.0)
        region = _region(100, clock)
        region.refresh("k", lambda: "v1")
        clock.advance(10)
        region.refresh("k", lambda: "v2")  # gen1 retired at t=10

        clock.advance(99)  # t=109, gen1 (age 99) still inside window
        eq_(region.plan_cleanup("k").items, ())
        clock.advance(2)  # t=111, gen1 (retired t=10) is past its window
        plan = region.plan_cleanup("k")
        eq_([item.gen for item in plan.items], [1])
        is_(isinstance(plan, CleanupPlan), True)

    def test_stale_plan_reclaims_own_generation_only(self):
        clock = ManualClock(0.0)
        region = _region(100, clock)
        region.refresh("k", lambda: "v1")
        clock.advance(10)
        region.refresh("k", lambda: "v2")
        clock.advance(101)  # t=111, gen1 (retired t=10) past its 100s window
        plan = region.plan_cleanup("k")
        eq_([item.gen for item in plan.items], [1])

        # another worker refreshes the key after the plan was captured
        clock.advance(1)
        region.refresh("k", lambda: "v3")
        eq_(region.get("k"), "v3")
        eq_(region.current_generation("k").gen, 3)

        report = plan.execute()
        eq_([item.gen for item in report.reclaimed], [1])
        eq_(report.planned, 1)
        eq_(report.missing, 0)

        # new generation follows normal invalidation rules, untouched
        eq_(region.get("k"), "v3")
        eq_(region.current_generation("k").gen, 3)
        eq_([entry.gen for entry in region.get_all_history("k")], [2])

    def test_plan_execution_is_idempotent(self):
        clock = ManualClock(0.0)
        region = _region(0, clock)
        region.refresh("k", lambda: "v1")
        clock.advance(1)
        region.refresh("k", lambda: "v2")
        plan = region.plan_cleanup("k")
        first = plan.execute()
        eq_([item.gen for item in first.reclaimed], [1])
        second = plan.execute()
        eq_(second.reclaimed, ())
        eq_(second.missing, 1)

    def test_reclaim_expired_convenience(self):
        clock = ManualClock(0.0)
        region = _region(10, clock)
        region.refresh("k", lambda: "v1")
        region.refresh("k", lambda: "v2")  # gen1 retired at t=0
        clock.advance(11)  # gen1 has now spent 11s in the history window
        report = region.reclaim_expired("k")
        eq_([item.gen for item in report.reclaimed], [1])
        eq_([entry.gen for entry in region.get_all_history("k")], [])

    def test_cleanup_across_all_keys(self):
        clock = ManualClock(0.0)
        region = _region(10, clock)
        region.refresh("a", lambda: 1)
        region.refresh("b", lambda: 1)
        region.refresh("a", lambda: 2)
        region.refresh("b", lambda: 2)  # gen1 of each key retired at t=0
        clock.advance(11)
        report = region.reclaim_expired()
        reclaimed = sorted((item.key, item.gen) for item in report.reclaimed)
        eq_(reclaimed, [(region._mangle("a"), 1), (region._mangle("b"), 1)])

    def test_live_generation_is_never_reclaimed(self):
        clock = ManualClock(0.0)
        region = _region(0, clock)
        region.refresh("k", lambda: "v1")
        plan = CleanupPlan(
            region=region,
            items=(
                _CleanupItem(
                    key="k",
                    mangled_key=region._mangle("k"),
                    gen=1,
                    written_at=0.0,
                ),
            ),
            planned_at=clock.time(),
        )
        report = plan.execute()
        eq_(report.reclaimed, ())
        eq_(region.get("k"), "v1")


class BackendRetentionTest:
    """Check the values physically retained in the backend."""

    def test_backend_holds_live_index_and_entries(self):
        clock = ManualClock(0.0)
        region = _region(100, clock)
        region.refresh("k", lambda: "v1")
        clock.advance(10)
        region.refresh("k", lambda: "v2")

        raw = region.actual_backend._cache
        assert region._mangle("k") in raw
        assert _index_key(region, "k") in raw
        assert _entry_key(region, "k", 1) in raw

    def test_reclaim_removes_entry_and_drops_empty_index(self):
        clock = ManualClock(0.0)
        region = _region(0, clock)
        region.refresh("k", lambda: "v1")
        clock.advance(1)
        region.refresh("k", lambda: "v2")
        region.reclaim_expired("k")
        raw_keys = _raw_keys(region)
        assert _entry_key(region, "k", 1) not in raw_keys
        assert _index_key(region, "k") not in raw_keys
        eq_(raw_keys, [region._mangle("k")])

    def test_reclaim_keeps_index_while_generations_remain(self):
        clock = ManualClock(0.0)
        region = _region(100, clock)
        region.refresh("k", lambda: "v1")
        clock.advance(10)
        region.refresh("k", lambda: "v2")
        clock.advance(10)
        region.refresh("k", lambda: "v3")
        # gen1 retired at t=10; advance so only gen1 is outside the window
        clock.advance(91)
        region.reclaim_expired("k")
        raw = region.actual_backend._cache
        assert _entry_key(region, "k", 1) not in raw
        assert _entry_key(region, "k", 2) in raw
        assert _index_key(region, "k") in raw
        eq_(raw[region._index_key(region._mangle("k"))], {"gens": [2]})


class PickleBackendHistoryTest:
    def test_round_trip_through_memory_pickle(self):
        clock = ManualClock(0.0)
        region = _region(20, clock, backend="dogpile.cache.memory_pickle")
        region.refresh("x", lambda: {"a": 1})
        clock.advance(5)
        region.refresh("x", lambda: {"a": 2})

        eq_(region.get("x"), {"a": 2})
        history = region.get_history("x")
        eq_([entry.payload for entry in history], [{"a": 1}])

        clock.advance(30)
        report = region.reclaim_expired("x")
        eq_([item.gen for item in report.reclaimed], [1])
        eq_(_raw_keys(region), [region._mangle("x")])


class FullLifecycleScenarioTest:
    """End-to-end: success then failure, business/history reads and backend."""

    def test_business_history_and_backend_state_around_cleanup(self):
        clock = ManualClock(0.0)
        region = _region(100, clock)

        # successful refresh
        ok = region.refresh("k", lambda: "v1")
        eq_(ok.generation.gen, 1)
        clock.advance(10)
        region.refresh("k", lambda: "v2")
        eq_(region.get("k"), "v2")
        eq_([entry.payload for entry in region.get_history("k")], ["v1"])

        # failing refresh leaves the last successful generation readable
        def boom():
            raise RuntimeError("refresh failed")

        with pytest.raises(HistoryRefreshError) as exc_info:
            region.refresh("k", boom)
        eq_(exc_info.value.last_generation.gen, 2)
        eq_([entry.gen for entry in exc_info.value.history], [1])
        eq_(region.get("k"), "v2")

        # before reclamation the expired history is still in the backend
        clock.advance(101)  # t=111, gen1 retired at t=10 past its 100s window
        assert _entry_key(region, "k", 1) in region.actual_backend._cache
        eq_(region.get_history("k"), ())

        plan = region.plan_cleanup("k")
        report = plan.execute()
        eq_([item.gen for item in report.reclaimed], [1])

        # after reclamation business reads are unaffected and gen1 is gone
        eq_(region.get("k"), "v2")
        assert _entry_key(region, "k", 1) not in region.actual_backend._cache
        eq_([entry.gen for entry in region.get_all_history("k")], [])
