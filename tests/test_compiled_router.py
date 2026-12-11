from threading import Barrier
from threading import Thread
from time import sleep
from unittest.mock import MagicMock

import pytest

from falcon.routing import compiled
from falcon.routing import CompiledRouter
from falcon.routing import CompiledRouterOptions
from falcon.routing.compiled import UnacceptableRouteError


def test_find_src(monkeypatch):
    called = False
    find = CompiledRouter.find

    def mock(*args):
        nonlocal called
        called = True
        find(*args)

    monkeypatch.setattr(CompiledRouter, 'find', mock)
    router = CompiledRouter()

    assert router.finder_src is not None
    assert called


@pytest.fixture
def patch_add_route(monkeypatch):
    add_route = CompiledRouter.add_route
    mock = MagicMock(side_effect=lambda *a, **k: add_route(router, *a, **k))
    monkeypatch.setattr(CompiledRouter, 'add_route', mock)
    router = CompiledRouter()
    return mock, router


@pytest.mark.parametrize(
    'kwargs',
    (
        {},
        {'compile': False},
        {'compile': False, 'suffix': 'other'},
        {'suffix': 'other'},
    ),
)
def test_no_compile_kw(patch_add_route, kwargs):
    mock, router = patch_add_route

    res = MockResource()
    router.add_route('/foo', res, **kwargs)

    assert mock.call_count == 1
    mock.assert_has_calls(((('/foo', res), kwargs),))
    assert router._find == router._compile_and_find


def test_compile(patch_add_route):
    mock, router = patch_add_route

    res = MockResource()
    router.add_route('/foo', res, compile=True)
    assert mock.call_count == 1
    assert router._find != router._compile_and_find


def test_add_route_after_first_request():
    router = CompiledRouter()

    router.add_route('/foo', MockResource())
    assert router.find('/foo') is not None
    assert router._find != router._compile_and_find

    router.add_route('/bar', MockResource(), suffix='other')
    assert router._find == router._compile_and_find
    assert router.find('/bar') is not None
    assert router._find != router._compile_and_find


def test_multithread_compile(monkeypatch):
    def side_effect():
        sleep(0.05)
        return lambda *args: None

    mock = MagicMock(side_effect=side_effect)
    monkeypatch.setattr(CompiledRouter, '_compile', mock)

    router = CompiledRouter()
    mr = MockResource()

    router.add_route('/foo', mr)

    calls = 0
    num_threads = 3
    barrier = Barrier(num_threads)

    def find():
        nonlocal calls
        barrier.wait()
        assert router.find('/foo') is None
        calls += 1

    threads = [Thread(target=find) for i in range(num_threads)]
    for t in threads:
        t.start()

    for t in threads:
        t.join()

    assert calls == 3
    mock.assert_called_once_with()


class MockResource:
    def on_get(self, req, res):
        pass

    def on_get_other(self, req, res):
        pass


def test_cannot_replace_compiled():
    opt = CompiledRouterOptions()
    with pytest.raises(AttributeError, match='Cannot set'):
        opt.converters = {}
    with pytest.raises(AttributeError, match='object has no attribute'):
        opt.other = 123


def test_converter_not_subclass():
    class X:
        def convert(self, v):
            return v

    router = CompiledRouter()
    router.options.converters['x'] = X

    router.add_route('/foo/{bar:x}', MockResource())
    res = router.find('/foo/bar')
    assert res is not None
    assert res[2] == {'bar': 'bar'}
    assert router.find('/foo/bar/bar') is None


def test_base_classes():
    with pytest.raises(NotImplementedError):
        compiled._CxChild().src(42)


class TestAtomicRouteTableSwitch:
    def test_version_increments_only_on_commit(self):
        router = CompiledRouter()
        assert router.version == 0

        router.add_route('/foo', MockResource())
        # Dirty marking alone does not publish a new table
        assert router.version == 0

        assert router.find('/foo') is not None
        assert router.version == 1

        router.add_route('/bar', MockResource(), compile=True)
        assert router.version == 2

    def test_failed_add_route_keeps_active_version(self):
        router = CompiledRouter()
        resource = MockResource()
        router.add_route('/foo/{name}', resource, compile=True)
        version = router.version

        with pytest.raises(UnacceptableRouteError):
            router.add_route('/foo/{other}', MockResource())

        assert router.version == version
        assert router.find('/foo/bar')[0] is resource

    def test_inflight_find_uses_previous_snapshot(self):
        router = CompiledRouter()
        old_resource = MockResource()
        router.add_route('/foo', old_resource, compile=True)

        state = router._state
        router.add_route('/bar', MockResource(), compile=True)
        assert router._state is not state

        # A request that grabbed the previous snapshot before the commit
        # routes consistently through the old table and finishes naturally.
        params = {}
        node = state.find(
            ['foo'], state.return_values, state.patterns, state.converters, params
        )
        assert node.resource is old_resource
        assert (
            state.find(
                ['bar'], state.return_values, state.patterns, state.converters, {}
            )
            is None
        )

    def test_batch_publish_is_atomic(self):
        router = CompiledRouter()
        router.add_route('/foo', MockResource(), compile=True)
        version = router.version

        with router._compile_lock:
            for num in range(10):
                router.add_route(f'/bar/{num}', MockResource())
            router.add_route('/bar/last', MockResource(), compile=True)

        assert router.version == version + 1
        for num in range(10):
            assert router.find(f'/bar/{num}') is not None

    def test_concurrent_finds_never_observe_torn_state(self):
        router = CompiledRouter()
        healthy = MockResource()
        router.add_route('/healthy/static', healthy)
        router.add_route('/healthy/{item}', healthy)
        assert router.find('/healthy/static') is not None

        num_threads = 4
        barrier = Barrier(num_threads + 1)
        errors = []
        done = []

        def hammer():
            barrier.wait()
            while not done:
                result = router.find('/healthy/static')
                if result is None or result[0] is not healthy:
                    errors.append(('static', result))
                result = router.find('/healthy/item-1')
                if result is None or result[0] is not healthy:
                    errors.append(('var', result))

        threads = [Thread(target=hammer) for _ in range(num_threads)]
        for thread in threads:
            thread.start()

        barrier.wait()
        for num in range(50):
            router.add_route(f'/new/{num}/{{item}}', MockResource())
            router.find('/healthy/static')
        done.append(True)

        for thread in threads:
            thread.join()

        assert not errors


def test_find_serves_committed_table_while_publish_in_progress():
    router = CompiledRouter()
    resource = MockResource()
    router.add_route('/foo', resource, compile=True)
    version = router.version

    # NOTE: Hold the compile lock to simulate a batch publish in progress;
    #   a concurrent lookup must be served by the committed snapshot
    #   instead of blocking on the lock.
    with router._compile_lock:
        router.add_route('/bar', MockResource())

        found = []
        errors = []

        def lookup():
            try:
                found.append(router.find('/foo'))
                found.append(router.find('/bar'))
            except Exception as ex:
                errors.append(ex)

        thread = Thread(target=lookup)
        thread.start()
        thread.join(timeout=5)

    assert not thread.is_alive()
    assert not errors
    assert found[0][0] is resource
    # NOTE: The unpublished route is not visible before the commit.
    assert found[1] is None
    assert router.version == version

    assert router.find('/bar') is not None
    assert router.version == version + 1


def test_find_waits_for_initial_compilation():
    router = CompiledRouter()
    resource = MockResource()
    router.add_route('/foo', resource)

    # NOTE: With no committed snapshot to fall back to, a lookup arriving
    #   while the first compilation is in progress has to wait for it.
    router._compile_lock.acquire()
    found = []

    def lookup():
        found.append(router.find('/foo'))

    thread = Thread(target=lookup)
    thread.start()
    sleep(0.1)
    assert thread.is_alive()
    router._compile_lock.release()
    thread.join(timeout=5)

    assert not thread.is_alive()
    assert found[0][0] is resource
