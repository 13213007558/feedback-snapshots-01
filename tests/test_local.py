import asyncio
import contextvars
import gc
import threading
from threading import Thread

import pytest

from asgiref.local import Local, _DefaultLocal, _ThreadCriticalLocal
from asgiref.sync import async_to_sync, sync_to_async


@pytest.mark.asyncio
async def test_local_task():
    """
    Tests that local works just inside a normal task context
    """

    test_local = Local()
    # Unassigned should be an error
    with pytest.raises(AttributeError):
        test_local.foo
    # Assign and check it persists
    test_local.foo = 1
    assert test_local.foo == 1
    # Delete and check it errors again
    del test_local.foo
    with pytest.raises(AttributeError):
        test_local.foo
    # Delete again now that it's already gone
    with pytest.raises(AttributeError):
        del test_local.foo


def test_local_thread():
    """
    Tests that local works just inside a normal thread context
    """

    test_local = Local()
    # Unassigned should be an error
    with pytest.raises(AttributeError):
        test_local.foo
    # Assign and check it persists
    test_local.foo = 2
    assert test_local.foo == 2
    # Delete and check it errors again
    del test_local.foo
    with pytest.raises(AttributeError):
        test_local.foo


def test_local_thread_nested():
    """
    Tests that local does not leak across threads
    """

    test_local = Local()
    # Unassigned should be an error
    with pytest.raises(AttributeError):
        test_local.foo

    # Assign and check it does not persist inside the thread
    class TestThread(threading.Thread):
        # Failure reason
        failed = "unknown"

        def run(self):
            # Make sure the attribute is not there
            try:
                test_local.foo
                self.failed = "leak inside"
                return
            except AttributeError:
                pass
            # Check the value is good
            self.failed = "set inside"
            test_local.foo = 123
            assert test_local.foo == 123
            # Binary signal that these tests passed to the outer thread
            self.failed = ""

    test_local.foo = 8
    thread = TestThread()
    thread.start()
    thread.join()
    assert thread.failed == ""
    # Check it didn't leak back out
    assert test_local.foo == 8


def test_local_cycle():
    """
    Tests that Local can handle cleanup up a cycle to itself
    (Borrowed and modified from the CPython threadlocal tests)
    """

    locals = None
    matched = 0
    e1 = threading.Event()
    e2 = threading.Event()

    def f():
        nonlocal matched
        # Involve Local in a cycle
        cycle = [Local()]
        cycle.append(cycle)
        cycle[0].foo = "bar"

        # GC the cycle
        del cycle
        gc.collect()

        # Trigger the local creation outside
        e1.set()
        e2.wait()

        # New Locals should be empty
        matched = len(
            [local for local in locals if getattr(local, "foo", None) == "bar"]
        )

    t = threading.Thread(target=f)
    t.start()
    e1.wait()
    # Creates locals outside of the inner thread
    locals = [Local() for i in range(100)]
    e2.set()
    t.join()

    assert matched == 0


@pytest.mark.asyncio
async def test_local_task_to_sync():
    """
    Tests that local carries through sync_to_async
    """
    # Set up the local
    test_local = Local()
    test_local.foo = 3

    # Look at it in a sync context
    def sync_function():
        assert test_local.foo == 3
        test_local.foo = "phew, done"

    await sync_to_async(sync_function)()
    # Check the value passed out again
    assert test_local.foo == "phew, done"


def test_local_thread_to_async():
    """
    Tests that local carries through async_to_sync
    """
    # Set up the local
    test_local = Local()
    test_local.foo = 12

    # Look at it in an async context
    async def async_function():
        assert test_local.foo == 12
        test_local.foo = "inside"

    async_to_sync(async_function)()
    # Check the value passed out again
    assert test_local.foo == "inside"


@pytest.mark.asyncio
async def test_local_task_to_sync_to_task():
    """
    Tests that local carries through sync_to_async and then back through
    async_to_sync
    """
    # Set up the local
    test_local = Local()
    test_local.foo = 756

    # Look at it in an async context inside a sync context
    def sync_function():
        async def async_function():
            assert test_local.foo == 756
            test_local.foo = "dragons"

        async_to_sync(async_function)()

    await sync_to_async(sync_function)()
    # Check the value passed out again
    assert test_local.foo == "dragons"


@pytest.mark.asyncio
async def test_local_many_layers():
    """
    Tests that local carries through a lot of layers of sync/async
    """
    # Set up the local
    test_local = Local()
    test_local.foo = 8374

    # Make sure we go between each world at least twice
    def sync_function():
        async def async_function():
            def sync_function_2():
                async def async_function_2():
                    assert test_local.foo == 8374
                    test_local.foo = "miracles"

                async_to_sync(async_function_2)()

            await sync_to_async(sync_function_2)()

        async_to_sync(async_function)()

    await sync_to_async(sync_function)()
    # Check the value passed out again
    assert test_local.foo == "miracles"


@pytest.mark.asyncio
async def test_local_critical_no_task_to_thread():
    """
    Tests that local doesn't go through sync_to_async when the local is set
    as thread-critical.
    """
    # Set up the local
    test_local = Local(thread_critical=True)
    test_local.foo = 86

    # Look at it in a sync context
    def sync_function():
        with pytest.raises(AttributeError):
            test_local.foo
        test_local.foo = "secret"
        assert test_local.foo == "secret"
        del test_local.foo
        with pytest.raises(AttributeError):
            del test_local.foo

    await sync_to_async(sync_function)()
    # Check the value outside is not touched
    assert test_local.foo == 86


def test_local_critical_no_thread_to_task():
    """
    Tests that local does not go through async_to_sync when the local is set
    as thread-critical
    """
    # Set up the local
    test_local = Local(thread_critical=True)
    test_local.foo = 89

    # Look at it in an async context
    async def async_function():
        with pytest.raises(AttributeError):
            test_local.foo
        test_local.foo = "numbers"
        assert test_local.foo == "numbers"

    async_to_sync(async_function)()
    # Check the value outside
    assert test_local.foo == 89


@pytest.mark.asyncio
async def test_local_threads_and_tasks():
    """
    Tests that local and threads don't interfere with each other.
    """

    test_local = Local()
    test_local.counter = 0

    def sync_function(expected):
        assert test_local.counter == expected
        test_local.counter += 1

    async def async_function(expected):
        assert test_local.counter == expected
        test_local.counter += 1

    await sync_to_async(sync_function)(0)
    assert test_local.counter == 1

    await async_function(1)
    assert test_local.counter == 2

    class TestThread(threading.Thread):
        def run(self):
            with pytest.raises(AttributeError):
                test_local.counter
            test_local.counter = -1

    await sync_to_async(sync_function)(2)
    assert test_local.counter == 3

    threads = [TestThread() for _ in range(5)]
    for thread in threads:
        thread.start()

    threads[0].join()

    await sync_to_async(sync_function)(3)
    assert test_local.counter == 4

    await async_function(4)
    assert test_local.counter == 5

    for thread in threads[1:]:
        thread.join()

    await sync_to_async(sync_function)(5)
    assert test_local.counter == 6


def test_thread_critical_local_not_context_dependent_in_sync_thread():
    # Test function is sync, thread critical local should
    # be visible everywhere in the sync thread, even if set
    # from inside a sync_to_async/async_to_sync stack (so
    # long as it was set in sync code)
    test_local_tc = Local(thread_critical=True)
    test_local_not_tc = Local(thread_critical=False)
    test_thread = threading.current_thread()

    @sync_to_async
    def inner_sync_function():
        # sync_to_async should run this code inside the original
        # sync thread, confirm this here
        assert test_thread == threading.current_thread()
        test_local_tc.test_value = "_123_"
        test_local_not_tc.test_value = "_456_"

    @async_to_sync
    async def async_function():
        await asyncio.create_task(inner_sync_function())

    async_function()

    # assert: the inner_sync_function should have set a value
    # visible here
    assert test_local_tc.test_value == "_123_"
    # however, if the local was non-thread-critical, then the
    # inner value was set inside a new async context, meaning that
    # we do not see it, as context vars don't propagate up the stack
    assert not hasattr(test_local_not_tc, "test_value")


def test_visibility_thread_asgiref() -> None:
    """Check visibility with subthreads."""
    test_local = Local()
    test_local.value = 0

    def _test() -> None:
        # Local() is cleared when changing thread
        assert not hasattr(test_local, "value")
        setattr(test_local, "value", 1)
        assert test_local.value == 1

    thread = Thread(target=_test)
    thread.start()
    thread.join()

    assert test_local.value == 0


def test_local_not_inherited_by_new_thread() -> None:
    """
    A value set in one sync thread must not be visible in a separately spawned
    sync thread.

    On Python 3.14+ a new thread inherits a copy of the spawning thread's
    context when ``sys.flags.thread_inherit_context`` is enabled. That flag
    defaults to on for free-threaded builds and off for the regular GIL build
    (where it is opt-in via ``-X thread_inherit_context=1`` /
    ``PYTHON_THREAD_INHERIT_CONTEXT=1``). When enabled it would otherwise leak
    non-thread-critical ``Local`` data across unrelated threads.
    """
    test_local = Local()
    test_local.value = "parent"

    # Capture the child's observation in the parent so an in-thread assertion
    # failure actually fails the test.
    observed: "dict[str, object]" = {}

    def child() -> None:
        observed["has_value"] = hasattr(test_local, "value")
        # The child gets its own isolated storage.
        test_local.value = "child"
        observed["child_value"] = test_local.value

    # Force the worst case by running the child in a copy of this thread's
    # context (mirroring thread_inherit_context), so the test exercises the leak
    # path on every build regardless of the flag default.
    parent_context = contextvars.copy_context()
    thread = Thread(target=lambda: parent_context.run(child))
    thread.start()
    thread.join()

    assert observed["has_value"] is False
    assert observed["child_value"] == "child"
    # The child's write must not leak back to the parent either.
    assert test_local.value == "parent"


@pytest.mark.asyncio
async def test_visibility_task() -> None:
    """Check visibility with asyncio tasks."""
    test_local = Local()
    test_local.value = 0

    async def _test() -> None:
        # Local is inherited when changing task
        assert test_local.value == 0
        test_local.value = 1
        assert test_local.value == 1

    await asyncio.create_task(_test())

    # Changes should not leak to the caller
    assert test_local.value == 0


@pytest.mark.asyncio
async def test_deletion() -> None:
    """Check visibility of deletions with asyncio tasks."""
    test_local = Local()
    test_local.value = 123

    async def _test() -> None:
        # Local is inherited when changing task
        assert test_local.value == 123
        del test_local.value
        assert not hasattr(test_local, "value")

    await asyncio.create_task(_test())
    assert test_local.value == 123


def test_data_name_protected() -> None:
    test_local = Local()
    test_local.important = "keep me"
    # ``_data`` is the name ``_CVar`` uses for its backing ContextVar,
    # so it may not be set by user code.
    with pytest.raises(AttributeError):
        test_local._data = "user supplied value"
    assert test_local.important == "keep me"


def test_new_returns_specialized_subclass() -> None:
    default = Local()
    tc = Local(thread_critical=True)
    assert type(default) is _DefaultLocal
    assert type(tc) is _ThreadCriticalLocal
    assert isinstance(default, Local)
    assert isinstance(tc, Local)
    assert type(tc) is not type(default)  # type: ignore[comparison-overlap]


def test_local_cannot_be_subclassed() -> None:
    class MyLocal(Local):  # type: ignore[misc]
        pass

    with pytest.raises(TypeError, match="cannot be subclassed"):
        MyLocal()


def test_local_managed_thread_critical_mutually_exclusive() -> None:
    with pytest.raises(ValueError, match="managed"):
        Local(thread_critical=True, managed=True)


def test_local_managed_value_is_copied_per_context() -> None:
    """
    Managed values are snapshotted on first read within a context: mutating
    the returned object affects neither the stored baseline nor other
    contexts, and re-reads in the same context return the same snapshot.
    """
    test_local = Local(managed=True)
    baseline = {"a": 1}
    test_local.data = baseline

    snapshot = test_local.data
    assert snapshot == baseline
    assert snapshot is not baseline

    snapshot["b"] = 2
    assert test_local.data is snapshot
    assert baseline == {"a": 1}


def test_local_managed_reset_and_delete() -> None:
    """
    Explicitly setting a managed attribute replaces the baseline and
    discards the context's snapshot; deleting removes both.
    """
    test_local = Local(managed=True)
    test_local.data = {"a": 1}
    test_local.data["b"] = 2
    assert test_local.data == {"a": 1, "b": 2}

    test_local.data = {"c": 3}
    assert test_local.data == {"c": 3}

    del test_local.data
    with pytest.raises(AttributeError):
        test_local.data
    with pytest.raises(AttributeError):
        del test_local.data


@pytest.mark.asyncio
async def test_local_unmanaged_mutation_shared_by_default() -> None:
    """
    Without managed=True, in-place mutation of a stored mutable is shared
    with the parent context, as with plain contextvars.
    """
    test_local = Local()
    test_local.data = {"a": 1}

    async def child() -> None:
        test_local.data["b"] = 2

    await asyncio.create_task(child())
    assert test_local.data == {"a": 1, "b": 2}


@pytest.mark.asyncio
async def test_local_managed_capabilities_scenario() -> None:
    """
    A mutable role-capability table in a managed Local: a sibling task
    trims permissions inside its own scope, the concurrent sibling and the
    parent caller keep the full table, the trimmed snapshot crosses an
    explicit sync_to_async bridge, and a fresh native thread inherits
    nothing.
    """
    caps_local = Local(managed=True)
    baseline = {"invoice:read", "invoice:write", "ledger:delete"}
    caps_local.capabilities = baseline

    trimmed = asyncio.Event()

    async def restrictor() -> set:
        # First read snapshots the table into this task's scope.
        table = caps_local.capabilities
        table.discard("ledger:delete")
        table.discard("invoice:write")
        assert caps_local.capabilities == {"invoice:read"}

        # The same request explicitly crosses the sync bridge; the sync
        # callback must see the snapshot this scope actually carries.
        def sync_authorize() -> tuple:
            return (
                "invoice:read" in caps_local.capabilities,
                "ledger:delete" in caps_local.capabilities,
            )

        allowed_read, allowed_delete = await sync_to_async(sync_authorize)()
        assert allowed_read is True
        assert allowed_delete is False

        # A fresh native thread is not intentionally re-homed, so the
        # material must not be transferred to it.
        outcome = []

        def thread_probe() -> None:
            try:
                caps_local.capabilities
            except AttributeError:
                outcome.append("isolated")
            else:
                outcome.append("leaked")

        probe = threading.Thread(target=thread_probe)
        probe.start()
        probe.join()
        assert outcome == ["isolated"]

        trimmed.set()
        return set(caps_local.capabilities)

    async def auditor() -> set:
        # Concurrent sibling reading through the original accessor only
        # ever sees the common initial configuration.
        await trimmed.wait()
        return set(caps_local.capabilities)

    restricted_view, auditor_view = await asyncio.gather(restrictor(), auditor())
    assert restricted_view == {"invoice:read"}
    assert auditor_view == baseline

    # Back in the parent call, the table is intact and the baseline object
    # itself was never mutated.
    assert caps_local.capabilities == baseline
    assert caps_local.capabilities is not baseline
    assert baseline == {"invoice:read", "invoice:write", "ledger:delete"}


def test_local_managed_thread_to_async() -> None:
    """
    Managed snapshots follow the context across async_to_sync: the async
    child reads and trims its own snapshot, and that snapshot is carried
    back to the sync caller (mirroring how plain attribute sets propagate
    back), while the originally stored object is never mutated.
    """
    test_local = Local(managed=True)
    baseline = {"read", "write"}
    test_local.caps = baseline

    async def async_function() -> None:
        assert test_local.caps == {"read", "write"}
        test_local.caps.discard("write")
        assert test_local.caps == {"read"}

    async_to_sync(async_function)()
    assert test_local.caps == {"read"}
    assert baseline == {"read", "write"}
