"""Tests for the reserved fast lane of :class:`gevent.threadpool.ThreadPool`.

This is the regression coverage for the R25 incident: a wave of long batch
file checks must not be able to head-of-line block short latency-sensitive
tasks, while the total number of native worker threads stays bounded by
``maxsize`` and every already-started long task still runs to completion.
"""
from __future__ import print_function

import contextlib
import gc
import sys
import threading
import time

import gevent
from gevent.threadpool import ThreadPool
import gevent.testing as greentest


class TestFastLane(greentest.TestCase):
    __timeout__ = greentest.LARGE_TIMEOUT

    def setUp(self):
        super(TestFastLane, self).setUp()
        self._pools = []

    def tearDown(self):
        for pool in self._pools:
            with contextlib.suppress(Exception):
                pool.kill()
        self._pools = []
        # Worker greenlets/threads linger until a gc cycle, as in the
        # threadpool test suite's own cleanup.
        for _ in range(3):
            gc.collect()
        super(TestFastLane, self).tearDown()

    def _make_pool(self, maxsize, **kwargs):
        pool = ThreadPool(maxsize, **kwargs)
        self._pools.append(pool)
        return pool

    def test_spawn_fast_requires_reserved_lane(self):
        pool = self._make_pool(2)
        self.assertEqual(pool.fast_size, 0)
        with self.assertRaises(ValueError):
            pool.spawn_fast(lambda: 1)
        # The legacy lane is unchanged.
        self.assertEqual(pool.spawn(lambda: 42).get(timeout=5), 42)

    def test_fast_lane_isolated_while_normal_lane_saturated(self):
        maxsize = 10
        fast_size = 2
        normal_cap = maxsize - fast_size
        pool = self._make_pool(maxsize, fast_size=fast_size)

        started = [threading.Event() for _ in range(normal_cap)]
        release_long = threading.Event()
        ident_lock = threading.Lock()
        normal_idents = set()

        def long_gated(index):
            thread_ident = threading.get_ident()
            with ident_lock:
                normal_idents.add(thread_ident)
            started[index].set()
            # Block the native worker for real until the fast burst is done.
            if not release_long.wait(15):
                raise RuntimeError('long gate was not released')
            return ('long', index, thread_ident)

        long_results = [pool.spawn(long_gated, index)
                       for index in range(normal_cap)]
        for event in started:
            self.assertTrue(event.wait(5))
        # Let the hub thread finish adjust()/worker registration.
        gevent.sleep(0.2)

        stats = pool.stats()
        self.assertEqual(stats['normal_workers'], normal_cap)
        self.assertEqual(stats['fast_workers'], 0)  # fast lane is lazy
        self.assertLessEqual(stats['workers'], maxsize)

        # A burst of short tasks must be served by the reserved lane even
        # though all eight normal workers are stuck in gated long checks.
        short_count = 24
        begin = time.monotonic()
        fast_results = [
            pool.spawn_fast(lambda index=index: ('fast', index, threading.get_ident()),
                            index)
            for index in range(short_count)
        ]
        fast_values = [result.get(timeout=10) for result in fast_results]
        burst_elapsed = time.monotonic() - begin

        self.assertEqual([value[1] for value in fast_values],
                         list(range(short_count)))
        fast_idents = {value[2] for value in fast_values}
        self.assertLessEqual(len(fast_idents), fast_size)
        self.assertTrue(fast_idents.isdisjoint(normal_idents))
        # Generous bound for shared/CI machines; the tuned acceptance probe
        # enforces the production 40 ms P99 gate.
        self.assertLess(burst_elapsed, 3.0)

        stats = pool.stats()
        self.assertLessEqual(stats['workers'], maxsize)
        self.assertLessEqual(stats['fast_workers'], fast_size)
        self.assertGreaterEqual(stats['fast_workers'], 1)
        # Main thread plus at most maxsize pooled native workers.
        self.assertLessEqual(len(sys._current_frames()), maxsize + 2)

        # Release the long checks: every started check must settle correctly.
        release_long.set()
        long_values = [result.get(timeout=10) for result in long_results]
        self.assertEqual(len(long_values), normal_cap)
        self.assertTrue(all(value[0] == 'long' for value in long_values))
        self.assertEqual({value[1] for value in long_values},
                         set(range(normal_cap)))
        pool.join()

    def test_spawn_fast_propagates_exceptions(self):
        pool = self._make_pool(4, fast_size=1)

        def boom():
            raise RuntimeError('fast-lane-boom')

        with self.assertRaises(RuntimeError):
            pool.spawn_fast(boom).get(timeout=5)

        # The lane remains usable after a failed task; its slot is released.
        self.assertEqual(pool.spawn_fast(lambda: 'ok').get(timeout=5), 'ok')

    def test_fast_sequential_latency_with_saturated_normals(self):
        maxsize, fast_size = 6, 2
        normal_cap = maxsize - fast_size
        pool = self._make_pool(maxsize, fast_size=fast_size)
        started = threading.Event()
        release_long = threading.Event()

        def long_gated():
            started.set()
            release_long.wait(15)
            return 'long'

        long_result = pool.spawn(long_gated)
        self.assertTrue(started.wait(5))
        gevent.sleep(0.1)
        # Occupy the remaining normal workers too.
        extra = [pool.spawn(long_gated) for _ in range(normal_cap - 1)]
        gevent.sleep(0.2)
        self.assertEqual(pool.stats()['normal_workers'], normal_cap)

        latencies = []
        for _ in range(12):
            t0 = time.monotonic()
            value = pool.spawn_fast(lambda: time.sleep(0.002) or 'short').get(timeout=5)
            latencies.append((time.monotonic() - t0) * 1000.0)
            self.assertEqual(value, 'short')
        self.assertLess(max(latencies), 200.0)

        release_long.set()
        self.assertEqual(long_result.get(timeout=10), 'long')
        for result in extra:
            self.assertEqual(result.get(timeout=10), 'long')
        pool.join()


if __name__ == '__main__':
    greentest.main()
