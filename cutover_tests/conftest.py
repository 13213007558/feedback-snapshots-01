"""Standalone pytest config for the cutover tests.

The repository's root ``conftest.py`` requires a reachable Docker daemon to
spin up RabbitMQ.  The cutover state machine is transport agnostic and is
fully exercised against an in-memory fake broker, so these tests disable
pytest-asyncio plugins and drive the event loop explicitly with
``asyncio.run``.  They therefore run anywhere with no backing services.
"""

import asyncio
import inspect
from typing import Any, Callable

import pytest


def pytest_configure(config: pytest.Config) -> None:
    config.pluginmanager.set_blocked("pytest_asyncio")
    config.pluginmanager.set_blocked("aiomisc_pytest")


@pytest.fixture
def run_async() -> Callable[..., Any]:
    def runner(coro_func: Callable[..., Any], *args: Any, **kwargs: Any) -> Any:
        if not inspect.iscoroutinefunction(coro_func):
            raise TypeError("run_async expects a coroutine function")
        return asyncio.run(coro_func(*args, **kwargs))

    return runner


@pytest.fixture
def event_loop_factory() -> Callable[..., asyncio.AbstractEventLoop]:
    def factory() -> asyncio.AbstractEventLoop:
        return asyncio.new_event_loop()

    return factory
