"""Zero-dependency async runner for the object store tests.

The canonical tests are pytest-style in ``test_object_store.py``. This runner
exists for environments where pytest cannot be installed: it understands the
small fixture subset used here (plain and ``@pytest.fixture`` callables,
including fixture arguments) and ``async def`` test functions, plus
``pytest.raises``. Run with::

    PYTHONPATH=... python tests/run_standalone.py
"""

from __future__ import annotations

import asyncio
import inspect
import sys
import traceback
import types
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))


class _Raises:
    def __init__(self, expected):
        self.expected = expected

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc, tb):
        if exc_type is None:
            raise AssertionError(f"expected {self.expected.__name__} but nothing was raised")
        return issubclass(exc_type, self.expected)


class _Mark:
    @staticmethod
    def asyncio(fn):
        return fn


_pytest_shim = types.ModuleType("pytest")
_pytest_shim.fixture = lambda fn=None, **kw: (fn if fn else (lambda f: f))
_pytest_shim.raises = _Raises
_pytest_shim.mark = _Mark()
sys.modules.setdefault("pytest", _pytest_shim)

import test_object_store as suite  # noqa: E402

suite.pytest = _pytest_shim


def _resolve(name, seen, cache):
    if name in cache:
        return cache[name]
    fixture = seen[name]
    if not callable(fixture):
        cache[name] = fixture
        return fixture
    params = [_resolve(arg, seen, cache) for arg in inspect.signature(fixture).parameters]
    value = fixture(*params)
    cache[name] = value
    return value


class _MonkeyPatch:
    def __init__(self):
        self._undo = []

    def setattr(self, target, name, value):
        old = getattr(target, name)
        self._undo.append((target, name, old))
        setattr(target, name, value)

    def restore(self):
        for target, name, old in reversed(self._undo):
            setattr(target, name, old)
        self._undo.clear()


async def main() -> int:
    fixtures = {
        name: obj
        for name, obj in vars(suite).items()
        if callable(obj)
        and not name.startswith("_")
        and name not in ("fake_broker",)
        and name.endswith(("broker", "store"))
    }
    fixtures["monkeypatch"] = _MonkeyPatch()
    tests = [
        (name, obj)
        for name, obj in vars(suite).items()
        if inspect.iscoroutinefunction(obj) and name.startswith("test_")
    ]

    passed = 0
    failures: list[tuple[str, Exception]] = []
    for name, test in sorted(tests):
        kwargs = {}
        cache: dict[str, object] = {}
        for param in inspect.signature(test).parameters:
            if param not in fixtures:
                raise AssertionError(f"test {name} needs unknown fixture {param}")
            kwargs[param] = _resolve(param, fixtures, cache)
        try:
            await test(**kwargs)
        except Exception as exc:
            failures.append((name, exc))
            print(f"FAIL {name}")
        else:
            passed += 1
            print(f"PASS {name}")
        finally:
            if isinstance(kwargs.get("monkeypatch"), _MonkeyPatch):
                kwargs["monkeypatch"].restore()

    for name, exc in failures:
        print(f"\n=== {name} ===")
        traceback.print_exception(type(exc), exc, exc.__traceback__)

    print(f"\n{passed} passed, {len(failures)} failed, {passed + len(failures)} total")
    return 1 if failures else 0


if __name__ == "__main__":
    raise SystemExit(asyncio.run(main()))
