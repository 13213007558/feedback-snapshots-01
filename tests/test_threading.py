import unittest
from threading import Barrier, Condition, Event, Lock, Thread

from cachetools import Budget, BudgetExceeded, LRUCache, cached, cachedmethod


class WaitCondition(Condition):
    def __init__(self, lock=None):
        super().__init__(lock)
        self.waiting = Event()

    def wait(self, timeout=None):
        self.waiting.set()
        return super().wait(timeout)


class ThreadingTest(unittest.TestCase):
    NTHREADS = 10

    TIMEOUT = 10

    def test_cached_lock(self):
        for info in (False, True):
            with self.subTest(info=info):
                barrier = Barrier(self.NTHREADS, timeout=self.TIMEOUT)
                cache = LRUCache(1)

                @cached(cache, lock=Lock(), info=info)
                def func(barrier=barrier):
                    result = object()
                    barrier.wait()
                    return result

                self.run_lock_test(func, cache, info)

    def test_cachedmethod_lock(self):
        for info in (False, True):
            with self.subTest(info=info):
                barrier = Barrier(self.NTHREADS, timeout=self.TIMEOUT)
                cache = LRUCache(1)
                lock = Lock()

                class Cached:
                    @cachedmethod(lambda _: cache, lock=lambda _: lock, info=info)
                    def method(self, barrier=barrier):
                        result = object()
                        barrier.wait()
                        return result

                self.run_lock_test(Cached().method, cache, info)

    def test_cached_cond(self):
        for info in (False, True):
            with self.subTest(info=info):
                cache = LRUCache(1)
                cond = WaitCondition()
                started = Event()
                release = Event()
                calls = []

                @cached(cache, condition=cond, info=info)
                def func(calls=calls, started=started, release=release):
                    calls.append(None)
                    started.set()
                    release.wait(self.TIMEOUT)
                    return object()

                self.run_cond_wait_test(func, cond, started, release, calls)

    def test_cachedmethod_cond(self):
        for info in (False, True):
            with self.subTest(info=info):
                cache = LRUCache(1)
                cond = WaitCondition()
                started = Event()
                release = Event()
                calls = []

                class Cached:
                    @cachedmethod(lambda _: cache, condition=lambda _: cond, info=info)
                    def method(
                        self,
                        calls=calls,
                        started=started,
                        release=release,
                        timeout=self.TIMEOUT,
                    ):
                        calls.append(None)
                        started.set()
                        release.wait(timeout)
                        return object()

                func = Cached().method
                self.run_cond_wait_test(func, cond, started, release, calls)

    def test_cached_lock_cond(self):
        for info in (False, True):
            with self.subTest(info=info):
                cache = LRUCache(1)
                lock = Lock()
                cond = WaitCondition(lock)
                started = Event()
                release = Event()
                calls = []

                @cached(cache, lock=lock, condition=cond, info=info)
                def func(calls=calls, started=started, release=release):
                    calls.append(None)
                    started.set()
                    release.wait(self.TIMEOUT)
                    return object()

                self.run_cond_wait_test(func, cond, started, release, calls)

    def test_cachedmethod_lock_cond(self):
        for info in (False, True):
            with self.subTest(info=info):
                cache = LRUCache(1)
                lock = Lock()
                cond = WaitCondition(lock)
                started = Event()
                release = Event()
                calls = []

                class Cached:
                    @cachedmethod(
                        lambda _: cache,
                        lock=lambda _: lock,
                        condition=lambda _: cond,
                        info=info,
                    )
                    def method(
                        self,
                        calls=calls,
                        started=started,
                        release=release,
                        timeout=self.TIMEOUT,
                    ):
                        calls.append(None)
                        started.set()
                        release.wait(timeout)
                        return object()

                func = Cached().method
                self.run_cond_wait_test(func, cond, started, release, calls)

    def test_cached_cond_budget(self):
        for info in (False, True):
            with self.subTest(info=info):
                cache = LRUCache(2)
                cond = WaitCondition()
                budget = Budget(computes=2, waits=1)
                barrier = Barrier(2, timeout=self.TIMEOUT)
                started = Event()
                calls = []

                @cached(cache, condition=cond, info=info, budget=budget)
                def func(key, calls=calls, started=started, barrier=barrier):
                    calls.append(key)
                    if len(calls) == 1:
                        # abnormally slow first computation, released
                        # by the main thread and then failing
                        started.set()
                        barrier.wait()
                        raise RuntimeError("slow computation")
                    return object()

                self.run_cond_budget_test(
                    func, cond, budget, barrier, started, calls, info
                )

    def test_cachedmethod_cond_budget(self):
        for info in (False, True):
            with self.subTest(info=info):
                cache = LRUCache(2)
                cond = WaitCondition()
                budget = Budget(computes=2, waits=1)
                barrier = Barrier(2, timeout=self.TIMEOUT)
                started = Event()
                calls = []

                class Cached:
                    @cachedmethod(
                        lambda _: cache,
                        condition=lambda _: cond,
                        info=info,
                        budget=lambda _: budget,
                    )
                    def method(
                        self,
                        key,
                        calls=calls,
                        started=started,
                        barrier=barrier,
                    ):
                        calls.append(key)
                        if len(calls) == 1:
                            # abnormally slow first computation, released
                            # by the main thread and then failing
                            started.set()
                            barrier.wait()
                            raise RuntimeError("slow computation")
                        return object()

                func = Cached().method
                self.run_cond_budget_test(
                    func, cond, budget, barrier, started, calls, info
                )

    def test_cached_cond_budget_compute_exceeded(self):
        for info in (False, True):
            with self.subTest(info=info):
                cache = LRUCache(2)
                cond = Condition()
                budget = Budget(computes=1, waits=0)
                started = Event()
                release = Event()

                @cached(cache, condition=cond, info=info, budget=budget)
                def func(key, started=started, release=release, timeout=self.TIMEOUT):
                    started.set()
                    release.wait(timeout)
                    return object()

                # first computation holds the single compute slot
                thread = Thread(target=func, args=["a"])
                thread.start()
                self.assertTrue(started.wait(self.TIMEOUT))
                # no wait slots for the pending key
                with self.assertRaises(BudgetExceeded):
                    func("a")
                # no compute slots for another key
                with self.assertRaises(BudgetExceeded):
                    func("b")
                release.set()
                thread.join(timeout=self.TIMEOUT)
                self.assertFalse(thread.is_alive())
                # the compute slot has been returned
                self.assertIsNotNone(func("b"))

    def test_cached_unrelated_lock_cond(self):
        # a condition variable not created with the lock fails on
        # the first cache miss, even without concurrent calls
        for info in (False, True):
            with self.subTest(info=info):

                @cached(LRUCache(1), lock=Lock(), condition=Condition(), info=info)
                def func():
                    return object()

                with self.assertRaises(RuntimeError):
                    func()

    def test_cachedmethod_unrelated_lock_cond(self):
        for info in (False, True):
            with self.subTest(info=info):
                cache = LRUCache(1)
                lock = Lock()
                cond = Condition()

                class Cached:
                    @cachedmethod(
                        lambda _: cache,
                        lock=lambda _: lock,
                        condition=lambda _: cond,
                        info=info,
                    )
                    def method(self):
                        return object()

                with self.assertRaises(RuntimeError):
                    Cached().method()

    def run_cond_wait_test(self, func, cond, started, release, calls):
        results = [None] * 2

        def run(index):
            results[index] = func()

        first = Thread(target=run, args=[0])
        first.start()
        self.assertTrue(started.wait(self.TIMEOUT))
        second = Thread(target=run, args=[1])
        second.start()
        # second caller must block on the pending key
        self.assertTrue(cond.waiting.wait(self.TIMEOUT))
        release.set()
        for thread in (first, second):
            thread.join(timeout=self.TIMEOUT)
            self.assertFalse(thread.is_alive())
        self.assertEqual(len(calls), 1)
        self.assertIsNotNone(results[0])
        self.assertIs(results[0], results[1])

    def run_cond_budget_test(self, func, cond, budget, barrier, started, calls, info):
        results = [None] * 4
        rejected = []
        errors = []

        def run(index, key):
            try:
                results[index] = func(key)
            except BudgetExceeded:
                rejected.append(key)
            except Exception as exc:
                errors.append(exc)

        slow = Thread(target=run, args=[0, "slow"])
        slow.start()
        # first computation is in flight, waiting on the barrier
        self.assertTrue(started.wait(self.TIMEOUT))

        waiter = Thread(target=run, args=[1, "slow"])
        waiter.start()
        # second caller queues up, holding the single wait slot
        self.assertTrue(cond.waiting.wait(self.TIMEOUT))

        refused = Thread(target=run, args=[2, "slow"])
        refused.start()
        refused.join(timeout=self.TIMEOUT)
        self.assertFalse(refused.is_alive())
        # wait budget exhausted by the crowded key
        self.assertEqual(rejected, ["slow"])

        other = Thread(target=run, args=[3, "other"])
        other.start()
        other.join(timeout=self.TIMEOUT)
        self.assertFalse(other.is_alive())
        # the crowded key does not stall the other key's computation
        self.assertIsNotNone(results[3])
        self.assertEqual(errors, [])

        # release the slow computation, which raises and returns its
        # compute slot for the waiting call to retry
        barrier.wait()
        slow.join(timeout=self.TIMEOUT)
        self.assertFalse(slow.is_alive())
        waiter.join(timeout=self.TIMEOUT)
        self.assertFalse(waiter.is_alive())

        # the slow computation raised, the waiting call computed the value
        self.assertEqual(len(errors), 1)
        self.assertIsInstance(errors[0], RuntimeError)
        self.assertIsNotNone(results[1])
        self.assertEqual(calls, ["slow", "other", "slow"])

        # cache hits are returned as usual, without further calls
        self.assertIs(func("slow"), results[1])
        self.assertIs(func("other"), results[3])
        self.assertEqual(calls, ["slow", "other", "slow"])

        # all budget slots have been returned
        with budget.compute(), budget.compute(), budget.wait():
            pass

        if info:
            cache_info = func.cache_info()
            self.assertEqual(cache_info.hits, 2)
            self.assertEqual(cache_info.misses, 3)

    def run_lock_test(self, func, cache, info):
        self.run_threading_test(func, cache)

        if info:
            cache_info = func.cache_info()
            self.assertEqual(cache_info.hits + cache_info.misses, self.NTHREADS)
            self.assertGreaterEqual(cache_info.misses, 1)

    def run_threading_test(self, func, cache):
        results = [None] * self.NTHREADS

        def run(index):
            results[index] = func()

        threads = [Thread(target=run, args=[i]) for i in range(self.NTHREADS)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(timeout=self.TIMEOUT)
            self.assertFalse(thread.is_alive())
        self.assertEqual(len(cache), 1)

        # multiple threads may compute the value, but the first one
        # should always win and all concurrent invocations should
        # return the same result
        cached_result = next(iter(cache.values()))
        for result in results:
            self.assertIs(result, cached_result)
