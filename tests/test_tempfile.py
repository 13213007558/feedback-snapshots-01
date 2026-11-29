from __future__ import annotations

import os
import pathlib
import shutil
import tempfile
from typing import Any, AnyStr
from unittest.mock import patch

import pytest

from anyio import (
    CancelScope,
    ClosedResourceError,
    Event,
    HandoffError,
    HandoffFile,
    HandoffRejected,
    HandoffRevoked,
    HandoffTemporaryFile,
    HandoffTicket,
    NamedTemporaryFile,
    SpooledTemporaryFile,
    TemporaryDirectory,
    TemporaryFile,
    create_task_group,
    from_thread,
    get_cancelled_exc_class,
    gettempdir,
    gettempdirb,
    mkdtemp,
    mkstemp,
    wait_all_tasks_blocked,
)
from anyio.lowlevel import checkpoint


class TestTemporaryFile:
    async def test_temporary_file(self) -> None:
        data = b"temporary file data"
        async with TemporaryFile[bytes]() as af:
            await af.write(data)
            await af.seek(0)
            result = await af.read()

        assert result == data
        assert af.closed


class TestNamedTemporaryFile:
    async def test_named_temporary_file(self) -> None:
        data = b"named temporary file data"
        async with NamedTemporaryFile[bytes]() as af:
            filename = af.name
            assert os.path.exists(filename)  # type: ignore[arg-type]

            await af.write(data)
            await af.seek(0)
            assert await af.read() == data

        assert not os.path.exists(filename)  # type: ignore[arg-type]

    async def test_exception_handling(self) -> None:
        async with NamedTemporaryFile[bytes]() as af:
            filename = af.name
            assert os.path.exists(filename)  # type: ignore[arg-type]

        assert not os.path.exists(filename)  # type: ignore[arg-type]

        with pytest.raises(ValueError):
            await af.write(b"should fail")


class TestSpooledTemporaryFile:
    async def test_cancelled_during_rollover(self) -> None:
        original = tempfile.TemporaryFile

        def create(**kwargs: Any) -> Any:
            from_thread.run_sync(scope.cancel)
            return original(**kwargs)

        async with SpooledTemporaryFile() as stf:
            await stf.write(b"hello world")
            await stf.seek(5)
            with CancelScope() as scope:
                with patch("anyio._core._tempfile.tempfile.TemporaryFile", create):
                    await stf.rollover()

            assert stf._rolled
            assert await stf.tell() == 5
            await stf.seek(0)
            assert await stf.read() == b"hello world"

    @pytest.mark.parametrize("use_writelines", [False, True])
    async def test_default_max_size_no_rollover(self, use_writelines: bool) -> None:
        data = b"hello world"
        async with SpooledTemporaryFile() as stf:
            if use_writelines:
                await stf.writelines([b"hello", b" world"])
            else:
                assert await stf.write(data) == len(data)

            assert not stf._rolled
            await stf.seek(0)
            assert await stf.read() == data

    async def test_writewithout_rolled(self) -> None:
        rollover_called = False

        async def fake_rollover() -> None:
            nonlocal rollover_called
            rollover_called = True
            await original_rollover()

        async with SpooledTemporaryFile(max_size=10) as stf:
            original_rollover = stf.rollover
            with patch.object(stf, "rollover", fake_rollover):
                assert await stf.write(b"12345") == 5
                assert not rollover_called

                await stf.write(b"67890X")
                assert rollover_called

    async def test_writelines(self) -> None:
        rollover_called = False

        async def fake_rollover() -> None:
            nonlocal rollover_called
            rollover_called = True
            await original_rollover()

        async with SpooledTemporaryFile(max_size=20) as stf:
            original_rollover = stf.rollover
            with patch.object(stf, "rollover", fake_rollover):
                await stf.writelines([b"hello", b"world"])
                assert not rollover_called
                await stf.seek(0)

                assert await stf.read() == b"helloworld"
                await stf.writelines([b"1234567890123456"])
                assert rollover_called

    async def test_rollover_preserves_position(self) -> None:
        """Rollover preserves the position of a partially read file."""
        async with SpooledTemporaryFile[bytes](max_size=1024) as stf:
            await stf.write(b"hello world")
            await stf.seek(2)
            await stf.rollover()
            assert await stf.tell() == 2
            assert await stf.read() == b"llo world"

    async def test_closed_state(self) -> None:
        async with SpooledTemporaryFile(max_size=10) as stf:
            assert not stf.closed

        assert stf.closed

    async def test_exact_boundary_no_rollover(self) -> None:
        async with SpooledTemporaryFile(max_size=10) as stf:
            await stf.write(b"0123456789")
            assert not stf._rolled

            await stf.write(b"x")
            assert stf._rolled

    async def test_readinto(self) -> None:
        async with SpooledTemporaryFile(max_size=1024, mode="w+b") as stf:
            await stf.write(b"hello world")
            await stf.seek(0)
            buf = bytearray(5)
            assert await stf.readinto(buf) == 5
            assert bytes(buf) == b"hello"

    async def test_readinto1(self) -> None:
        async with SpooledTemporaryFile(max_size=1024, mode="w+b") as stf:
            await stf.write(b"hello world")
            await stf.seek(0)
            buf = bytearray(5)
            assert await stf.readinto1(buf) == 5
            assert bytes(buf) == b"hello"


class TestTemporaryDirectory:
    async def test_cancellation_during_creation(self) -> None:
        original = tempfile.TemporaryDirectory
        manager = TemporaryDirectory()
        paths: list[pathlib.Path] = []

        def create(**kwargs: Any) -> tempfile.TemporaryDirectory[str]:
            directory = original(**kwargs)
            paths.append(pathlib.Path(directory.name))
            from_thread.run_sync(scope.cancel)
            return directory

        with CancelScope() as scope:
            with patch("anyio._core._tempfile.tempfile.TemporaryDirectory", create):
                async with manager:
                    await checkpoint()

        try:
            assert scope.cancelled_caught
            assert len(paths) == 1
            assert not paths[0].exists()
        finally:
            await manager.cleanup()

    async def test_context_manager(self) -> None:
        async with TemporaryDirectory() as td:
            td_path = pathlib.Path(td)
            assert td_path.exists() and td_path.is_dir()

            file_path = td_path / "test.txt"
            file_path.write_text("temp dir test", encoding="utf-8")
            assert file_path.exists()

        assert not td_path.exists()

    async def test_cleanup_method(self) -> None:
        td = TemporaryDirectory()
        td_str = await td.__aenter__()
        td_path = pathlib.Path(td_str)

        file_path = td_path / "file.txt"
        file_path.write_text("cleanup test", encoding="utf-8")

        await td.cleanup()
        assert not td_path.exists()

    async def test_exception_handling(self) -> None:
        async with TemporaryDirectory() as td:
            td_path = pathlib.Path(td)
            assert td_path.exists() and td_path.is_dir()

        assert not td_path.exists()

        with pytest.raises(FileNotFoundError):
            (td_path / "nonexistent.txt").write_text("should fail", encoding="utf-8")

    async def test_exit_with_cancellation(self) -> None:
        """
        Test that the directory is cleaned up even if the host task is cancelled
        while exiting the context manager.

        ``__aexit__`` runs the synchronous cleanup in a worker thread via
        ``to_thread.run_sync``, which performs a cancellation checkpoint on entry.
        Wrapping that call in a shielded cancel scope ensures that a pending
        cancellation does not prevent the cleanup from running.
        """
        with CancelScope() as outer_scope:
            async with TemporaryDirectory() as td:
                td_path = pathlib.Path(td)
                assert td_path.exists() and td_path.is_dir()
                outer_scope.cancel()

        assert not td_path.exists()

    async def test_cleanup_method_with_cancellation(self) -> None:
        """
        Test that the ``cleanup()`` method removes the directory even if the host
        task is already cancelled when it is called, and that the pending
        cancellation is still delivered to the caller afterwards.
        """
        td = TemporaryDirectory()
        async with td as td_str:
            td_path = pathlib.Path(td_str)
            assert td_path.exists() and td_path.is_dir()
            with CancelScope() as outer_scope:
                outer_scope.cancel()
                with pytest.raises(get_cancelled_exc_class()):
                    await td.cleanup()

            assert not td_path.exists()


@pytest.mark.parametrize(
    "suffix, prefix, text, content",
    [
        (".txt", "mkstemp_", True, "mkstemp"),
        (b".txt", b"mkstemp_", False, b"mkstemp"),
    ],
)
async def test_mkstemp(
    suffix: AnyStr,
    prefix: AnyStr,
    text: bool,
    content: AnyStr,
) -> None:
    fd, path = await mkstemp(suffix=suffix, prefix=prefix, text=text)

    assert isinstance(fd, int)
    if text:
        assert isinstance(path, str)
    else:
        assert isinstance(path, bytes)

    if text:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            f.write(content)
        with open(path, encoding="utf-8") as f:
            read_content = f.read()
    else:
        with os.fdopen(fd, "wb") as f:
            f.write(content)
        with open(os.fsdecode(path), "rb") as f:
            read_content = f.read()

    assert read_content == content

    os.remove(path)


@pytest.mark.parametrize("prefix", [b"mkdtemp_", "mkdtemp_"])
async def test_mkdtemp(prefix: AnyStr) -> None:
    d = await mkdtemp(prefix=prefix)

    if isinstance(d, bytes):
        dp = pathlib.Path(os.fsdecode(d))
    else:
        dp = pathlib.Path(d)

    assert dp.is_dir()

    shutil.rmtree(dp)


async def test_gettemp_functions() -> None:
    tdir = await gettempdir()
    tdirb = await gettempdirb()

    assert tdir == tempfile.gettempdir()
    assert tdirb == tempfile.gettempdirb()


class TestHandoffTemporaryFile:
    """
    Tests for handing a temporary file off to an independent consumer.

    All ownership decisions are made from file descriptor identity (device and inode
    numbers), never from the file name, so files with the same name or prefix can be
    produced and handed off independently.

    """

    @staticmethod
    def _identity(fd: int) -> tuple[int, int]:
        st = os.fstat(fd)
        return st.st_dev, st.st_ino

    async def test_handoff_to_independent_consumer(
        self, tmp_path: pathlib.Path
    ) -> None:
        """
        The consumer gets a read-only descriptor for the very file that was produced,
        with an independent file position, and it survives the producing context.

        """
        async with HandoffTemporaryFile(dir=tmp_path, prefix="handoff-") as producer:
            await producer.write(b"payload for the consumer")
            await producer.flush()
            producer_identity = self._identity(producer.fileno())
            producer_position = await producer.tell()
            assert producer_position == len(b"payload for the consumer")
            path = pathlib.Path(producer.name)  # type: ignore[arg-type]
            ticket = await producer.handoff()
            handed_off = await ticket.accept()

            # The consumer's identity must be read from its own descriptor and must
            # match the producer's descriptor.
            assert handed_off.identity.device == producer_identity[0]
            assert handed_off.identity.inode == producer_identity[1]
            assert self._identity(handed_off.fileno()) == producer_identity

            # The consumer's descriptor is read-only and independent: it starts at
            # offset 0 even though the producer's file position was at the end (a
            # duplicated descriptor would have shared the offset and read nothing).
            assert not os.isatty(handed_off.fileno())
            assert await handed_off.tell() == 0
            assert await handed_off.read() == b"payload for the consumer"

            # The producer keeps its own descriptor until its context exits; the
            # consumer's descriptor is a separate one.
            assert producer.fileno() != handed_off.fileno()

        # Exiting the producing context (before the consumer's handle is closed) must
        # leave the accepted file in place for the consumer.
        try:
            assert path.exists()
            await handed_off.seek(0)
            assert await handed_off.read() == b"payload for the consumer"
        finally:
            await handed_off.aclose()

    async def test_consumer_owns_cleanup_after_producer_exit(
        self, tmp_path: pathlib.Path
    ) -> None:
        """
        Exiting the producing context after the handoff must neither close the
        consumer's descriptor nor remove the file; the consumer's close does that.

        """
        handoff_file: HandoffFile | None = None
        async with HandoffTemporaryFile(dir=tmp_path, prefix="outlive-") as producer:
            await producer.write(b"outlives producer")
            await producer.flush()
            ticket = await producer.handoff()
            handoff_file = await ticket.accept()
            path = pathlib.Path(producer.name)  # type: ignore[arg-type]

        assert handoff_file is not None
        assert not handoff_file.closed

        # The producer's descriptor was closed on exit, but the file remains.
        assert path.exists()
        await handoff_file.seek(0)
        assert await handoff_file.read() == b"outlives producer"

        # The consumer is now solely responsible for closing and cleanup.
        await handoff_file.aclose()
        assert handoff_file.closed
        assert not path.exists()
        with pytest.raises(ClosedResourceError):
            await handoff_file.read()

    async def test_cancelled_before_confirm_revokes_ticket(
        self, tmp_path: pathlib.Path
    ) -> None:
        """
        A producer that is cancelled before the ticket is accepted takes the file back:
        the file is removed, and accepting raises :exc:`~HandoffRevoked`.

        """
        tickets: list[object] = []
        with CancelScope() as scope:
            async with HandoffTemporaryFile(
                dir=tmp_path, prefix="cancelled-"
            ) as producer:
                await producer.write(b"never handed off")
                await producer.flush()
                path = pathlib.Path(producer.name)  # type: ignore[arg-type]
                tickets.append(await producer.handoff())
                await checkpoint()
                scope.cancel()
                await checkpoint()

        assert scope.cancelled_caught
        assert len(tickets) == 1
        assert not path.exists()

        ticket = tickets[0]
        with pytest.raises(HandoffRevoked):
            await ticket.accept()  # type: ignore[attr-defined]

    async def test_exception_before_confirm_revokes_ticket(
        self, tmp_path: pathlib.Path
    ) -> None:
        """A producer that raises before confirmation also takes the file back."""
        with pytest.raises(ValueError):
            async with HandoffTemporaryFile(dir=tmp_path, prefix="error-") as producer:
                await producer.write(b"never handed off")
                await producer.flush()
                path = pathlib.Path(producer.name)  # type: ignore[arg-type]
                ticket = await producer.handoff()
                raise ValueError("producer failed")

        assert not path.exists()
        with pytest.raises(HandoffRevoked):
            await ticket.accept()

    async def test_ticket_is_single_use(self, tmp_path: pathlib.Path) -> None:
        async with HandoffTemporaryFile(dir=tmp_path) as producer:
            ticket = await producer.handoff()
            first = await ticket.accept()
            try:
                with pytest.raises(HandoffError):
                    await ticket.accept()
            finally:
                await first.aclose()

    async def test_second_handoff_rejected(self, tmp_path: pathlib.Path) -> None:
        async with HandoffTemporaryFile(dir=tmp_path) as producer:
            await producer.handoff()
            with pytest.raises(HandoffRejected):
                await producer.handoff()

    async def test_accept_after_producer_exit_revoked(
        self, tmp_path: pathlib.Path
    ) -> None:
        async with HandoffTemporaryFile(dir=tmp_path) as producer:
            ticket = await producer.handoff()

        with pytest.raises(HandoffRevoked):
            await ticket.accept()

    async def test_producer_closes_own_descriptor_after_handoff(
        self, tmp_path: pathlib.Path
    ) -> None:
        """
        Once the consumer has accepted, the producer's descriptor is closed on exit,
        while the consumer's stays open.

        """
        async with HandoffTemporaryFile(dir=tmp_path) as producer:
            await producer.write(b"data")
            await producer.flush()
            producer_fd = producer.fileno()
            ticket = await producer.handoff()
            handed_off = await ticket.accept()
            consumer_fd = handed_off.fileno()
            assert consumer_fd != producer_fd

            # While both contexts are active, each descriptor is separately valid.
            assert os.fstat(producer_fd).st_ino == handed_off.identity.inode
            assert os.fstat(consumer_fd).st_ino == handed_off.identity.inode

        # The consumer's descriptor is unaffected by the producer's exit.
        assert os.fstat(consumer_fd).st_ino == handed_off.identity.inode

        # Exiting the producing context closed the producer's descriptor.
        with pytest.raises(OSError):
            os.fstat(producer_fd)

        # The consumer is responsible for closing its own descriptor and cleanup.
        await handed_off.aclose()
        with pytest.raises(OSError):
            os.fstat(consumer_fd)
        assert handed_off.closed

    async def test_consumer_survives_producer_cancellation_after_handoff(
        self, tmp_path: pathlib.Path
    ) -> None:
        """
        Once accepted, the consumer's file is not affected by the producer being
        cancelled on exit.

        """
        handoff_file: HandoffFile | None = None
        with CancelScope() as scope:
            async with HandoffTemporaryFile(dir=tmp_path) as producer:
                await producer.write(b"survives cancellation")
                await producer.flush()
                ticket = await producer.handoff()
                handoff_file = await ticket.accept()
                path = pathlib.Path(producer.name)  # type: ignore[arg-type]
                scope.cancel()
                await checkpoint()

        assert scope.cancelled_caught
        assert handoff_file is not None
        assert path.exists()
        await handoff_file.seek(0)
        assert await handoff_file.read() == b"survives cancellation"
        await handoff_file.aclose()
        assert not path.exists()

    async def test_failed_accept_reclaims_file(self, tmp_path: pathlib.Path) -> None:
        """
        If accepting fails before the consumer gets a descriptor, the producer still
        owns the file: it is reclaimed and the ticket is revoked.

        """

        def failing_open(state: object) -> HandoffFile:
            raise HandoffError("simulated failure")

        async with HandoffTemporaryFile(
            dir=tmp_path, prefix="accept-fail-"
        ) as producer:
            await producer.write(b"not accepted")
            await producer.flush()
            path = pathlib.Path(producer.name)  # type: ignore[arg-type]
            ticket = await producer.handoff()
            with patch(
                "anyio._core._tempfile._open_handoff_file", failing_open
            ), pytest.raises(HandoffError):
                await ticket.accept()

            assert not path.exists()
            assert ticket.revoked

        # The producer's context exit is a no-op for an already reclaimed file.
        assert not path.exists()

    async def test_replaced_path_not_unlinked(self, tmp_path: pathlib.Path) -> None:
        """
        If another file is created at the handed-off path after the original was
        removed, neither side's cleanup may remove that unrelated file.

        """
        handle: HandoffFile | None = None
        async with HandoffTemporaryFile(dir=tmp_path, prefix="replace-") as producer:
            await producer.write(b"original")
            await producer.flush()
            path_str = producer.name
            assert path_str is not None
            ticket = await producer.handoff()
            handle = await ticket.accept()

            # Simulate the original name being replaced by an unrelated file.
            path = pathlib.Path(path_str)
            path.unlink()
            path.write_bytes(b"unrelated")

        assert handle is not None
        assert not handle.closed
        await handle.aclose()
        assert path.read_bytes() == b"unrelated"

    async def test_replaced_path_is_not_accepted(self, tmp_path: pathlib.Path) -> None:
        """
        If the original file's name is replaced by a different file before acceptance,
        the accept refuses to hand off the replacement rather than trusting the path.

        """
        async with HandoffTemporaryFile(dir=tmp_path, prefix="swap-") as producer:
            await producer.write(b"original")
            await producer.flush()
            path = pathlib.Path(producer.name)  # type: ignore[arg-type]
            ticket = await producer.handoff()

            # Remove the original name and put an unrelated file in its place.
            path.unlink()
            path.write_bytes(b"unrelated")
            try:
                with pytest.raises(HandoffError):
                    await ticket.accept()

                # The replacement file was left alone.
                assert path.read_bytes() == b"unrelated"
            finally:
                path.unlink()

    async def test_accept_after_cancelled_exit_revoked(
        self, tmp_path: pathlib.Path
    ) -> None:
        """
        A producer cancelled while a consumer is about to accept either hands the file
        over (and the consumer owns it) or revokes the ticket; it never leaks a file.

        """
        results: list[str] = []
        path_holder: list[pathlib.Path] = []
        accepted: list[HandoffFile] = []

        async def consume(ticket: HandoffTicket, start: Event) -> None:
            await start.wait()
            try:
                accepted.append(await ticket.accept())
            except HandoffRevoked:
                results.append("revoked")

        async with create_task_group() as tg:
            start = Event()
            with CancelScope() as scope:
                async with HandoffTemporaryFile(
                    dir=tmp_path, prefix="race-"
                ) as producer:
                    await producer.write(b"racy")
                    await producer.flush()
                    path_holder.append(
                        pathlib.Path(producer.name)  # type: ignore[arg-type]
                    )
                    ticket = await producer.handoff()
                    tg.start_soon(consume, ticket, start)
                    start.set()
                    scope.cancel()
                    await checkpoint()

            await wait_all_tasks_blocked()

        path = path_holder[0]
        if accepted:
            assert not results
            assert path.exists()
            await accepted[0].aclose()
            assert not path.exists()
        else:
            assert results == ["revoked"]
            assert not path.exists()

    async def test_same_prefix_is_not_mistaken_for_handoff(
        self, tmp_path: pathlib.Path
    ) -> None:
        """
        A different file whose name shares the prefix must not be accepted as the
        handed-off file: identity comes from the descriptor, not the name.

        """
        async with HandoffTemporaryFile(
            dir=tmp_path, prefix="shared-prefix-"
        ) as producer:
            await producer.write(b"real handoff")
            await producer.flush()
            producer_identity = self._identity(producer.fileno())
            ticket = await producer.handoff()

            # Create a decoy with the same prefix (and, deliberately, a name that
            # sorts before the real file) and check that it is not accepted.
            decoy = tmp_path / "shared-prefix-0000"
            decoy.write_bytes(b"decoy")
            try:
                decoy_identity = (decoy.stat().st_dev, decoy.stat().st_ino)
                assert decoy_identity != producer_identity

                handed_off = await ticket.accept()
                try:
                    assert handed_off.identity.inode == producer_identity[1]
                    assert handed_off.identity.inode != decoy_identity[1]
                    assert await handed_off.read() == b"real handoff"
                finally:
                    await handed_off.aclose()

            finally:
                decoy.unlink()

    async def test_consumer_read_only(self, tmp_path: pathlib.Path) -> None:
        """The consumer gets a read-only descriptor; it cannot mutate the file."""
        async with HandoffTemporaryFile(dir=tmp_path) as producer:
            await producer.write(b"immutable")
            await producer.flush()
            ticket = await producer.handoff()
            async with await ticket.accept() as handed_off:
                with pytest.raises(OSError):
                    os.write(handed_off.fileno(), b"nope")

    async def test_two_parallel_tasks(self, tmp_path: pathlib.Path) -> None:
        """
        Two producers run in parallel: one is cancelled before confirmation, the other
        completes its handoff. Only the cancelled one's file is reclaimed; the accepted
        one stays readable and is cleaned up by its consumer.

        """
        cancelled_path: pathlib.Path | None = None
        accepted_path: pathlib.Path | None = None
        accepted_handle: HandoffFile | None = None
        ready = Event()
        confirmed = Event()

        async def cancelled_producer() -> None:
            nonlocal cancelled_path
            with CancelScope() as scope:
                async with HandoffTemporaryFile(
                    dir=tmp_path, prefix="parallel-cancel-"
                ) as producer:
                    await producer.write(b"cancelled")
                    await producer.flush()
                    cancelled_path = pathlib.Path(producer.name)  # type: ignore[arg-type]
                    ticket = await producer.handoff()
                    assert not ticket.accepted
                    ready.set()
                    await confirmed.wait()
                    scope.cancel()
                    await checkpoint()

        async def accepted_producer() -> None:
            nonlocal accepted_path, accepted_handle
            async with HandoffTemporaryFile(
                dir=tmp_path, prefix="parallel-accept-"
            ) as producer:
                await producer.write(b"accepted")
                await producer.flush()
                accepted_path = pathlib.Path(producer.name)  # type: ignore[arg-type]
                ticket = await producer.handoff()
                accepted_handle = await ticket.accept()
                ready.set()
                # Stay inside the producing context until the other one is cancelled.
                await confirmed.wait()

        async with create_task_group() as tg:
            tg.start_soon(cancelled_producer)
            tg.start_soon(accepted_producer)
            await ready.wait()
            await ready.wait()
            await wait_all_tasks_blocked()
            confirmed.set()

        # The cancelled producer's file was reclaimed before confirmation, while the
        # accepted one survived its producing context.
        assert cancelled_path is not None and not cancelled_path.exists()
        assert accepted_path is not None and accepted_path.exists()
        assert accepted_handle is not None

        await accepted_handle.seek(0)
        assert await accepted_handle.read() == b"accepted"
        await accepted_handle.aclose()
        assert not accepted_path.exists()
