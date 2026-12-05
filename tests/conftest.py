"""Local pytest-asyncio compatibility notes.

The repository pins ``pytest-asyncio==0.21.2`` (see tox.ini), whose deprecated
``event_loop`` fixture and implicit (strict-by-default-with-marker) mode the
async test suite is written against. On environments with pytest-asyncio >= 1
the legacy ``event_loop`` fixture was removed, so async tests here additionally
ship a stdlib-driven runner (see ``tests/run_scoped_tag_lifecycle.py``) that
executes the exact same coroutines through the SDK's real task factory.

When the pinned toolchain is available, the async tests run unchanged via tox.
"""
import inspect

import pytest

try:
    import pytest_asyncio
    _HAS_ASYNCIO_PLUGIN = True
except ImportError:  # pragma: no cover - plugin optional for the stdlib runner
    pytest_asyncio = None
    _HAS_ASYNCIO_PLUGIN = False


if _HAS_ASYNCIO_PLUGIN and int(pytest_asyncio.__version__.split('.')[0]) >= 1:
    def pytest_configure(config):
        config.option.asyncio_mode = 'auto'

    def pytest_collection_modifyitems(config, items):
        for item in items:
            if inspect.iscoroutinefunction(item.function):
                item.add_marker(pytest.mark.asyncio)
