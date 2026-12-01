import itertools
from unittest import mock

from dogpile.cache import CacheRegion
from dogpile.cache.api import ABSENT
from dogpile.cache.api import CacheBackend
from dogpile.cache.api import CachedValue
from dogpile.cache.api import NO_VALUE
from dogpile.testing import eq_
from dogpile.testing import is_


class Clock:
    def __init__(self, now=100.0):
        self.now = now

    def time(self):
        return self.now

    def advance(self, seconds):
        self.now += seconds

    def __enter__(self):
        self._patch = mock.patch("time.time", self.time)
        self._patch.start()
        return self

    def __exit__(self, *arg):
        self._patch.stop()


class RecordingBackend(CacheBackend):
    """A dict backend that records every access."""

    key_mangler = None
    serializer = None
    deserializer = None

    def __init__(self, arguments=None):
        self.store = (arguments or {}).get("cache_dict", {})
        self.gets = []
        self.sets = []

    def get(self, key):
        self.gets.append(key)
        return self.store.get(key, NO_VALUE)

    def get_multi(self, keys):
        keys = list(keys)
        self.gets.extend(keys)
        return [self.store.get(key, NO_VALUE) for key in keys]

    def set(self, key, value):
        self.sets.append((key, value))
        self.store[key] = value

    def set_multi(self, mapping):
        for key, value in mapping.items():
            self.set(key, value)

    def delete(self, key):
        self.store.pop(key, None)

    def delete_multi(self, keys):
        for key in keys:
            self.store.pop(key, None)


def make_region(
    clock,
    absence_expiration_time=5,
    expiration_time=10,
    async_creation_runner=None,
):
    store: dict = {}
    reg = CacheRegion(
        async_creation_runner=async_creation_runner,
        absence_expiration_time=absence_expiration_time,
    )
    reg.configure(
        "dogpile.cache.null",
        expiration_time=expiration_time,
    )
    backend = RecordingBackend({"cache_dict": store})
    reg.backend = backend
    return reg, backend, store


class ConfirmedAbsenceTest:
    def test_normal_value_uses_regular_expiration(self):
        clock = Clock()
        reg, backend, store = make_region(clock)
        counter = itertools.count(1)

        def creator():
            return "value %d" % next(counter)

        with clock:
            eq_(reg.get_or_create("k", creator), "value 1")
            clock.advance(9)
            eq_(reg.get_or_create("k", creator), "value 1")
            clock.advance(2)
            eq_(reg.get_or_create("k", creator), "value 2")

        assert not store["k"].is_absence
        is_(store["k"].absence_timeout, None)

    def test_absent_is_cached_for_its_own_lifetime(self):
        clock = Clock()
        reg, backend, store = make_region(
            clock, absence_expiration_time=5, expiration_time=10
        )
        calls = []

        def creator():
            calls.append(1)
            return ABSENT

        with clock:
            is_(reg.get_or_create("k", creator), None)
            eq_(len(calls), 1)
            is_(reg.get_or_create("k", creator), None)
            clock.advance(4)
            is_(reg.get_or_create("k", creator), None)
            eq_(len(calls), 1)
            clock.advance(2)
            is_(reg.get_or_create("k", creator), None)
            eq_(len(calls), 2)

        entry = store["k"]
        assert entry.is_absence
        eq_(entry.absence_timeout, 5)

    def test_value_written_after_absence_start_wins(self):
        clock = Clock()
        reg, backend, store = make_region(clock)
        state = {"value": ABSENT}

        with clock:
            # a refresh starts at 100 and resolves to ABSENT at 105
            started = 100
            token = reg._next_generation()
            is_(reg.get_or_create("k", lambda: ABSENT), None)
            clock.advance(5)
            # a later value is cached at 105
            reg.set("k", "late-arriving value")
            # the older work finishes after that and must not win
            stale = CachedValue(
                ABSENT,
                reg._absence_metadata(
                    5, generation=token, started=started
                ),
            )
            stored = reg._set_cached_value_guarded(
                "k", stale, token, started, reg._region_token
            )
            is_(stored, False)
            eq_(reg.get("k"), "late-arriving value")

    def test_absence_lifetime_independent_of_value_lifetime(self):
        clock = Clock()
        reg, backend, store = make_region(
            clock, absence_expiration_time=30, expiration_time=2
        )
        calls = []

        def creator():
            calls.append(1)
            return ABSENT

        with clock:
            is_(reg.get_or_create("k", creator), None)
            clock.advance(10)
            is_(reg.get_or_create("k", creator), None)
        eq_(len(calls), 1)

        with clock:
            clock.advance(25)
            is_(reg.get_or_create("k", creator), None)
        eq_(len(calls), 2)

    def test_plain_get_reports_absent_as_no_value(self):
        clock = Clock()
        reg, backend, store = make_region(clock)

        with clock:
            is_(reg.get_or_create("k", lambda: ABSENT), None)
            is_(reg.get("k"), NO_VALUE)
            eq_(reg.get_multi(["k"]), [NO_VALUE])
            metadata = reg.get_value_metadata("k")
            assert metadata is not None
            assert metadata.is_absence

    def test_absence_without_configured_lifetime_is_not_stored(self):
        clock = Clock()
        reg, backend, store = make_region(
            clock, absence_expiration_time=None
        )
        calls = []

        def creator():
            calls.append(1)
            return ABSENT

        with clock:
            is_(reg.get_or_create("k", creator), None)
            is_(reg.get_or_create("k", creator), None)
        eq_(len(calls), 2)
        assert "k" not in store

    def test_absence_replaced_by_later_value(self):
        clock = Clock()
        reg, backend, store = make_region(clock)
        state = {"value": ABSENT}

        def creator():
            return state["value"]

        with clock:
            is_(reg.get_or_create("k", creator), None)
            state["value"] = "later"
            clock.advance(6)
            eq_(reg.get_or_create("k", creator), "later")
            eq_(reg.get_or_create("k", creator), "later")

        assert not store["k"].is_absence

    def test_failed_refresh_does_not_store(self):
        clock = Clock()
        reg, backend, store = make_region(clock)

        with clock:
            eq_(reg.get_or_create("k", lambda: "value"), "value")
            clock.advance(11)

            def boom():
                raise ConnectionError("data source down")

            try:
                reg.get_or_create("k", boom)
            except ConnectionError:
                pass
            else:
                assert False, "expected ConnectionError"

        eq_(store["k"].payload, "value")

    def test_full_lifecycle(self):
        clock = Clock()
        reg, backend, store = make_region(
            clock, absence_expiration_time=5, expiration_time=10
        )
        calls = []
        state = {"mode": "present"}

        def creator():
            calls.append(state["mode"])
            if state["mode"] == "present":
                return "the value"
            elif state["mode"] == "absent":
                return ABSENT
            elif state["mode"] == "error":
                raise ConnectionError("down")
            else:
                return "reappeared"

        with clock:
            # 1. normal value, valid until 110
            eq_(reg.get_or_create("k", creator), "the value")
            clock.advance(11)
            # 2. confirmed missing, cached at 111
            state["mode"] = "absent"
            is_(reg.get_or_create("k", creator), None)
            assert store["k"].is_absence
            eq_(store["k"].cached_time, 111)
            # 3. absence is cached even though the value lifetime is over
            is_(reg.get_or_create("k", creator), None)
            eq_(len(calls), 2)
            # 4. absence expires at 117; the refresh fails
            clock.advance(6)
            state["mode"] = "error"
            try:
                reg.get_or_create("k", creator)
            except ConnectionError:
                pass
            eq_(len(calls), 3)
            # the failure leaves the old entry in place
            assert store["k"].is_absence
            # 5. the item reappears at 118; the expired absence is a miss
            clock.advance(1)
            state["mode"] = "ok"
            eq_(reg.get_or_create("k", creator), "reappeared")
            eq_(len(calls), 4)
            assert not store["k"].is_absence
            eq_(store["k"].cached_time, 118)

    def test_stale_absence_cannot_overwrite_newer_value(self):
        clock = Clock()
        reg, backend, store = make_region(clock)
        counter = itertools.count(1)

        def creator():
            return "value %d" % next(counter)

        with clock:
            eq_(reg.get_or_create("k", creator), "value 1")

        # a newer write lands at 113
        with mock.patch("time.time", return_value=113):
            reg.set("k", "newer")

        # older background work started at 105 finishes later with ABSENT
        stale = CachedValue(
            ABSENT,
            reg._absence_metadata(5, generation=2, started=105),
        )
        with mock.patch("time.time", return_value=120):
            stored = reg._set_cached_value_guarded(
                "k", stale, 2, 105, reg._region_token
            )
        is_(stored, False)
        eq_(store["k"].payload, "newer")

        with mock.patch("time.time", return_value=121):
            eq_(reg.get("k"), "newer")

    def test_async_runner_late_absence_is_discarded(self):
        clock = Clock()
        pending = []

        def async_creation_runner(cache, key, creator, mutex):
            def runner():
                try:
                    value = creator()
                    cache.set(key, value)
                finally:
                    mutex.release()

            pending.append(runner)

        reg, backend, store = make_region(
            clock,
            absence_expiration_time=5,
            expiration_time=10,
            async_creation_runner=async_creation_runner,
        )
        state = {"value": "old"}

        def creator():
            return state["value"]

        with clock:
            eq_(reg.get_or_create("k", creator), "old")
            clock.advance(11)
            # an expired read hands off to the async runner and returns
            # the stale value for now
            eq_(reg.get_or_create("k", creator), "old")
            eq_(len(pending), 1)
            # a newer value is written before the background work finishes
            clock.advance(2)
            reg.set("k", "fresh")
            eq_(reg.get("k"), "fresh")
            # background work now resolves to a confirmed absence
            state["value"] = ABSENT
            pending.pop()()
            eq_(store["k"].payload, "fresh")
            eq_(reg.get("k"), "fresh")

    def test_async_runner_absence_is_cached_when_not_superseded(self):
        clock = Clock()
        pending = []

        def async_creation_runner(cache, key, creator, mutex):
            def runner():
                try:
                    cache.set(key, creator())
                finally:
                    mutex.release()

            pending.append(runner)

        reg, backend, store = make_region(
            clock,
            absence_expiration_time=5,
            expiration_time=10,
            async_creation_runner=async_creation_runner,
        )
        state = {"value": "old"}

        def creator():
            return state["value"]

        with clock:
            eq_(reg.get_or_create("k", creator), "old")
            clock.advance(11)
            eq_(reg.get_or_create("k", creator), "old")
            state["value"] = ABSENT
            pending.pop()()
            # the background absence is cached and short-circuits a new
            # creator call
            is_(reg.get_or_create("k", creator), None)
        assert store["k"].is_absence


class AbsenceConfigurationTest:
    def test_configure_absence_expiration_time(self):
        reg = CacheRegion().configure(
            "dogpile.cache.memory",
            expiration_time=30,
            absence_expiration_time=7,
        )
        eq_(reg.expiration_time, 30)
        eq_(reg.absence_expiration_time, 7)

    def test_configure_from_config(self):
        reg = CacheRegion()
        reg.configure_from_config(
            {
                "cache.x.backend": "dogpile.cache.memory",
                "cache.x.expiration_time": 30,
                "cache.x.absence_expiration_time": 7,
            },
            "cache.x.",
        )
        eq_(reg.absence_expiration_time, 7)

    def test_timedelta_absence_expiration_time(self):
        import datetime

        reg = CacheRegion(
            absence_expiration_time=datetime.timedelta(seconds=90)
        )
        eq_(reg.absence_expiration_time, 90)

    def test_invalid_absence_expiration_time(self):
        from dogpile.cache import exception

        try:
            CacheRegion(absence_expiration_time="soon")
        except exception.ValidationError as err:
            assert "absence_expiration_time" in str(err)
        else:
            assert False, "expected ValidationError"


class MultiConfirmedAbsenceTest:
    def test_only_explicit_absence_is_negatively_cached(self):
        clock = Clock()
        reg, backend, store = make_region(clock)
        values = {"a": "A", "b": ABSENT, "c": "C"}
        calls = []

        def creator(*keys):
            calls.append(keys)
            return [values[key] for key in keys]

        with clock:
            result = reg.get_or_create_multi(["a", "b", "c"], creator)
            eq_(result, ["A", None, "C"])
            eq_(calls, [("a", "b", "c")])
            clock.advance(1)
            result = reg.get_or_create_multi(["a", "b", "c"], creator)
            eq_(result, ["A", None, "C"])
            # nothing needs regeneration yet
            eq_(len(calls), 1)

        assert not store["a"].is_absence
        assert store["b"].is_absence
        eq_(store["b"].absence_timeout, 5)
        assert not store["c"].is_absence

    def test_multi_absence_expiry_and_regular_refresh(self):
        clock = Clock()
        reg, backend, store = make_region(
            clock, absence_expiration_time=17, expiration_time=10
        )
        modes = {"k1": "value", "k2": "absent"}
        calls = []

        def creator(*keys):
            calls.append(keys)
            out = []
            for k in keys:
                if modes[k] == "value":
                    out.append("value-1")
                elif modes[k] == "absent":
                    out.append(ABSENT)
                else:
                    out.append("value-2")
            return out

        with clock:
            eq_(
                reg.get_or_create_multi(["k1", "k2"], creator),
                ["value-1", None],
            )
            assert not store["k1"].is_absence
            assert store["k2"].is_absence
            # before either lifetime elapses nothing is regenerated
            clock.advance(3)
            eq_(
                reg.get_or_create_multi(["k1", "k2"], creator),
                ["value-1", None],
            )
            eq_(len(calls), 1)
            # value lifetime expires at 110; absence only at 117
            modes["k1"] = "reappeared"
            clock.advance(8)
            eq_(
                reg.get_or_create_multi(["k1", "k2"], creator),
                ["value-2", None],
            )
            eq_(calls[-1], ("k1",))
            # absence lifetime expires at 117
            clock.advance(7)
            modes["k2"] = "reappeared"
            eq_(
                reg.get_or_create_multi(["k1", "k2"], creator),
                ["value-2", "value-2"],
            )
            eq_(calls[-1], ("k2",))

        assert not store["k1"].is_absence
        assert not store["k2"].is_absence

    def test_multi_no_value_is_not_cached_and_retried(self):
        clock = Clock()
        reg, backend, store = make_region(clock)
        answers = {"a": "A", "b": NO_VALUE}
        calls = []

        def creator(*keys):
            calls.append(keys)
            return [answers[k] for k in keys]

        with clock:
            eq_(
                reg.get_or_create_multi(["a", "b"], creator),
                ["A", NO_VALUE],
            )
            # "b" was an unanswered key, so it is asked for again
            answers["b"] = "B"
            eq_(
                reg.get_or_create_multi(["a", "b"], creator),
                ["A", "B"],
            )
        eq_(calls, [("a", "b"), ("b",)])
        assert "a" in store and "b" in store
        assert not store["a"].is_absence
        assert not store["b"].is_absence

    def test_multi_absence_not_written_over_newer_value(self):
        clock = Clock()
        reg, backend, store = make_region(clock)

        with clock:
            eq_(
                reg.get_or_create_multi(
                    ["k"], lambda *keys: ["v1"]
                ),
                ["v1"],
            )
        with mock.patch("time.time", return_value=113):
            reg.set("k", "newer")

        stale = CachedValue(
            ABSENT, reg._absence_metadata(5, generation=2, started=105)
        )
        with mock.patch("time.time", return_value=120):
            stored = reg._set_multi_cached_value_guarded(
                {"k": stale}, 2, 105, reg._region_token
            )
        eq_(stored, {})
        eq_(store["k"].payload, "newer")
