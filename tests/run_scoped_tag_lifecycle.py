"""Stdlib-driven runner for the scoped-tag lifecycle tests.

The CI toolchain pins pytest-asyncio 0.21.x, which provides the ``event_loop``
fixture the async tests use. Where that plugin is unavailable, this module runs
the identical coroutines with a fresh ``asyncio`` event loop per test, so the
SDK's real task factory (context + scoped-tag propagation) is exercised without
any test-plugin event-loop machinery.

Run with:  .venv/bin/python -m tests.run_scoped_tag_lifecycle
"""
import asyncio
import inspect
import sys
import traceback
import types

# The test module imports pytest only for markers, raises and fixtures. Provide
# a minimal stub so it can be imported without a pytest installation.
if 'pytest' not in sys.modules:
    pytest = types.ModuleType('pytest')

    class _Raises:
        def __init__(self, expected):
            self.expected = expected

        def __enter__(self):
            return self

        def __exit__(self, exc_type, exc_val, exc_tb):
            if exc_type is None:
                raise AssertionError('expected %s' % self.expected.__name__)
            return issubclass(exc_type, self.expected)

    def _fixture(*args, **kwargs):
        def decorator(func):
            return func
        return decorator

    pytest.raises = _Raises
    pytest.fixture = _fixture
    pytest.mark = types.SimpleNamespace(asyncio=lambda func: func)
    sys.modules['pytest'] = pytest

from tests import test_scoped_tag_lifecycle as suite  # noqa: E402


ASYNC_TESTS = [
    suite.test_cancelled_request_closes_tag_for_running_descendants,
    suite.test_same_named_tag_isolated_between_concurrent_requests,
    suite.test_local_only_cleanup_leaks_tag_to_running_descendants,
    suite.test_unregistered_tag_keeps_trace_behavior,
]


async def _invoke(test_func):
    loop = asyncio.get_event_loop()
    kwargs = {}
    parameters = inspect.signature(test_func).parameters
    if 'event_loop' in parameters:
        kwargs['event_loop'] = loop
    if 'recorder' in parameters:
        kwargs['recorder'] = suite._make_recorder(loop)
    await test_func(**kwargs)


def main():
    failures = 0
    for test_func in ASYNC_TESTS:
        # A brand-new loop per test mirrors the function-scoped fixture and
        # guarantees no task/context leakage between tests.
        loop = asyncio.new_event_loop()
        try:
            loop.run_until_complete(_invoke(test_func))
            print('PASS %s' % test_func.__name__)
        except Exception:
            failures += 1
            print('FAIL %s' % test_func.__name__)
            traceback.print_exc()
        finally:
            loop.close()

    if failures:
        print('%d test(s) failed' % failures)
        return 1
    print('all %d scoped-tag lifecycle tests passed' % len(ASYNC_TESTS))
    return 0


if __name__ == '__main__':
    sys.exit(main())
