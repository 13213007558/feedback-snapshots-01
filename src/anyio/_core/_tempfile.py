from __future__ import annotations

import os
import sys
import tempfile
import threading
from collections.abc import Iterable
from dataclasses import dataclass
from io import BytesIO, TextIOWrapper
from types import TracebackType
from typing import (
    IO,
    TYPE_CHECKING,
    Any,
    AnyStr,
    Generic,
    Self,
    overload,
)

from .. import to_thread
from .._core._exceptions import ClosedResourceError
from .._core._fileio import AsyncFile
from ..lowlevel import checkpoint_if_cancelled
from ._tasks import CancelScope

if TYPE_CHECKING:
    from _typeshed import OpenBinaryMode, OpenTextMode, ReadableBuffer, WriteableBuffer


class TemporaryFile(Generic[AnyStr]):
    """
    An asynchronous temporary file that is automatically created and cleaned up.

    This class provides an asynchronous context manager interface to a temporary file.
    The file is created using Python's standard `tempfile.TemporaryFile` function in a
    background thread, and is wrapped as an asynchronous file using `AsyncFile`.

    :param mode: The mode in which the file is opened. Defaults to "w+b".
    :param buffering: The buffering policy (-1 means the default buffering).
    :param encoding: The encoding used to decode or encode the file. Only applicable in
        text mode.
    :param newline: Controls how universal newlines mode works (only applicable in text
        mode).
    :param suffix: The suffix for the temporary file name.
    :param prefix: The prefix for the temporary file name.
    :param dir: The directory in which the temporary file is created.
    :param errors: The error handling scheme used for encoding/decoding errors.
    """

    _async_file: AsyncFile[AnyStr]

    @overload
    def __init__(
        self: TemporaryFile[bytes],
        mode: OpenBinaryMode = ...,
        buffering: int = ...,
        encoding: str | None = ...,
        newline: str | None = ...,
        suffix: str | None = ...,
        prefix: str | None = ...,
        dir: str | None = ...,
        *,
        errors: str | None = ...,
    ): ...
    @overload
    def __init__(
        self: TemporaryFile[str],
        mode: OpenTextMode,
        buffering: int = ...,
        encoding: str | None = ...,
        newline: str | None = ...,
        suffix: str | None = ...,
        prefix: str | None = ...,
        dir: str | None = ...,
        *,
        errors: str | None = ...,
    ): ...

    def __init__(
        self,
        mode: OpenTextMode | OpenBinaryMode = "w+b",
        buffering: int = -1,
        encoding: str | None = None,
        newline: str | None = None,
        suffix: str | None = None,
        prefix: str | None = None,
        dir: str | None = None,
        *,
        errors: str | None = None,
    ) -> None:
        self.mode = mode
        self.buffering = buffering
        self.encoding = encoding
        self.newline = newline
        self.suffix: str | None = suffix
        self.prefix: str | None = prefix
        self.dir: str | None = dir
        self.errors = errors

    async def __aenter__(self) -> AsyncFile[AnyStr]:
        fp = await to_thread.run_sync(
            lambda: tempfile.TemporaryFile(
                self.mode,
                self.buffering,
                self.encoding,
                self.newline,
                self.suffix,
                self.prefix,
                self.dir,
                errors=self.errors,
            )
        )
        self._async_file = AsyncFile(fp)
        return self._async_file

    async def __aexit__(
        self,
        exc_type: type[BaseException] | None,
        exc_value: BaseException | None,
        traceback: TracebackType | None,
    ) -> None:
        await self._async_file.aclose()


class NamedTemporaryFile(Generic[AnyStr]):
    """
    An asynchronous named temporary file that is automatically created and cleaned up.

    This class provides an asynchronous context manager for a temporary file with a
    visible name in the file system. It uses Python's standard
    :func:`~tempfile.NamedTemporaryFile` function and wraps the file object with
    :class:`AsyncFile` for asynchronous operations.

    :param mode: The mode in which the file is opened. Defaults to "w+b".
    :param buffering: The buffering policy (-1 means the default buffering).
    :param encoding: The encoding used to decode or encode the file. Only applicable in
        text mode.
    :param newline: Controls how universal newlines mode works (only applicable in text
        mode).
    :param suffix: The suffix for the temporary file name.
    :param prefix: The prefix for the temporary file name.
    :param dir: The directory in which the temporary file is created.
    :param delete: Whether to delete the file when it is closed.
    :param errors: The error handling scheme used for encoding/decoding errors.
    :param delete_on_close: (Python 3.12+) Whether to delete the file on close.
    """

    _async_file: AsyncFile[AnyStr]

    @overload
    def __init__(
        self: NamedTemporaryFile[bytes],
        mode: OpenBinaryMode = ...,
        buffering: int = ...,
        encoding: str | None = ...,
        newline: str | None = ...,
        suffix: str | None = ...,
        prefix: str | None = ...,
        dir: str | None = ...,
        delete: bool = ...,
        *,
        errors: str | None = ...,
        delete_on_close: bool = ...,
    ): ...
    @overload
    def __init__(
        self: NamedTemporaryFile[str],
        mode: OpenTextMode,
        buffering: int = ...,
        encoding: str | None = ...,
        newline: str | None = ...,
        suffix: str | None = ...,
        prefix: str | None = ...,
        dir: str | None = ...,
        delete: bool = ...,
        *,
        errors: str | None = ...,
        delete_on_close: bool = ...,
    ): ...

    def __init__(
        self,
        mode: OpenBinaryMode | OpenTextMode = "w+b",
        buffering: int = -1,
        encoding: str | None = None,
        newline: str | None = None,
        suffix: str | None = None,
        prefix: str | None = None,
        dir: str | None = None,
        delete: bool = True,
        *,
        errors: str | None = None,
        delete_on_close: bool = True,
    ) -> None:
        self._params: dict[str, Any] = {
            "mode": mode,
            "buffering": buffering,
            "encoding": encoding,
            "newline": newline,
            "suffix": suffix,
            "prefix": prefix,
            "dir": dir,
            "delete": delete,
            "errors": errors,
        }
        if sys.version_info >= (3, 12):
            self._params["delete_on_close"] = delete_on_close

    async def __aenter__(self) -> AsyncFile[AnyStr]:
        fp = await to_thread.run_sync(
            lambda: tempfile.NamedTemporaryFile(**self._params)
        )
        self._async_file = AsyncFile(fp)
        return self._async_file

    async def __aexit__(
        self,
        exc_type: type[BaseException] | None,
        exc_value: BaseException | None,
        traceback: TracebackType | None,
    ) -> None:
        await self._async_file.aclose()


class SpooledTemporaryFile(AsyncFile[AnyStr]):
    """
    An asynchronous spooled temporary file that starts in memory and is spooled to disk.

    This class provides an asynchronous interface to a spooled temporary file, much like
    Python's standard :class:`~tempfile.SpooledTemporaryFile`. It supports asynchronous
    write operations and provides a method to force a rollover to disk.

    :param max_size: Maximum size in bytes before the file is rolled over to disk.
        A value of 0 (the default) disables automatic rollover.
    :param mode: The mode in which the file is opened. Defaults to "w+b".
    :param buffering: The buffering policy (-1 means the default buffering).
    :param encoding: The encoding used to decode or encode the file (text mode only).
    :param newline: Controls how universal newlines mode works (text mode only).
    :param suffix: The suffix for the temporary file name.
    :param prefix: The prefix for the temporary file name.
    :param dir: The directory in which the temporary file is created.
    :param errors: The error handling scheme used for encoding/decoding errors.
    """

    _rolled: bool = False

    @overload
    def __init__(
        self: SpooledTemporaryFile[bytes],
        max_size: int = ...,
        mode: OpenBinaryMode = ...,
        buffering: int = ...,
        encoding: str | None = ...,
        newline: str | None = ...,
        suffix: str | None = ...,
        prefix: str | None = ...,
        dir: str | None = ...,
        *,
        errors: str | None = ...,
    ): ...
    @overload
    def __init__(
        self: SpooledTemporaryFile[str],
        max_size: int = ...,
        mode: OpenTextMode = ...,
        buffering: int = ...,
        encoding: str | None = ...,
        newline: str | None = ...,
        suffix: str | None = ...,
        prefix: str | None = ...,
        dir: str | None = ...,
        *,
        errors: str | None = ...,
    ): ...

    def __init__(
        self,
        max_size: int = 0,
        mode: OpenBinaryMode | OpenTextMode = "w+b",
        buffering: int = -1,
        encoding: str | None = None,
        newline: str | None = None,
        suffix: str | None = None,
        prefix: str | None = None,
        dir: str | None = None,
        *,
        errors: str | None = None,
    ) -> None:
        self._tempfile_params: dict[str, Any] = {
            "mode": mode,
            "buffering": buffering,
            "encoding": encoding,
            "newline": newline,
            "suffix": suffix,
            "prefix": prefix,
            "dir": dir,
            "errors": errors,
        }
        self._max_size = max_size
        if "b" in mode:
            super().__init__(BytesIO())  # type: ignore[arg-type]
        else:
            super().__init__(
                TextIOWrapper(  # type: ignore[arg-type]
                    BytesIO(),
                    encoding=encoding,
                    errors=errors,
                    newline=newline,
                    write_through=True,
                )
            )

    async def aclose(self) -> None:
        if not self._rolled:
            self._fp.close()
            return

        await super().aclose()

    async def _check(self) -> None:
        if self._rolled or not self._max_size or self._fp.tell() <= self._max_size:
            return

        await self.rollover()

    async def rollover(self) -> None:
        if self._rolled:
            return

        await checkpoint_if_cancelled()
        with CancelScope(shield=True):
            self._rolled = True
            buffer = self._fp
            position = buffer.tell()
            buffer.seek(0)
            self._fp = await to_thread.run_sync(
                lambda: tempfile.TemporaryFile(**self._tempfile_params)
            )
            await self.write(buffer.read())
            await self.seek(position)
            buffer.close()

    @property
    def closed(self) -> bool:
        return self._fp.closed

    async def read(self, size: int = -1) -> AnyStr:
        if not self._rolled:
            await checkpoint_if_cancelled()
            return self._fp.read(size)

        return await super().read(size)  # type: ignore[return-value]

    async def read1(self: SpooledTemporaryFile[bytes], size: int = -1) -> bytes:
        if not self._rolled:
            await checkpoint_if_cancelled()
            return self._fp.read1(size)

        return await super().read1(size)

    async def readline(self) -> AnyStr:
        if not self._rolled:
            await checkpoint_if_cancelled()
            return self._fp.readline()

        return await super().readline()  # type: ignore[return-value]

    async def readlines(self) -> list[AnyStr]:
        if not self._rolled:
            await checkpoint_if_cancelled()
            return self._fp.readlines()

        return await super().readlines()  # type: ignore[return-value]

    async def readinto(self: SpooledTemporaryFile[bytes], b: WriteableBuffer) -> int:
        if not self._rolled:
            await checkpoint_if_cancelled()
            return self._fp.readinto(b)

        return await super().readinto(b)

    async def readinto1(self: SpooledTemporaryFile[bytes], b: WriteableBuffer) -> int:
        if not self._rolled:
            await checkpoint_if_cancelled()
            return self._fp.readinto1(b)

        return await super().readinto1(b)

    async def seek(self, offset: int, whence: int | None = os.SEEK_SET) -> int:
        if not self._rolled:
            await checkpoint_if_cancelled()
            return self._fp.seek(offset, whence)

        return await super().seek(offset, whence)

    async def tell(self) -> int:
        if not self._rolled:
            await checkpoint_if_cancelled()
            return self._fp.tell()

        return await super().tell()

    async def truncate(self, size: int | None = None) -> int:
        if not self._rolled:
            await checkpoint_if_cancelled()
            return self._fp.truncate(size)

        return await super().truncate(size)

    @overload
    async def write(self: SpooledTemporaryFile[bytes], b: ReadableBuffer) -> int: ...
    @overload
    async def write(self: SpooledTemporaryFile[str], b: str) -> int: ...

    async def write(self, b: ReadableBuffer | str) -> int:
        """
        Asynchronously write data to the spooled temporary file.

        If the file has not yet been rolled over, the data is written synchronously,
        and a rollover is triggered if the size exceeds the maximum size.

        :param b: The data to write.
        :return: The number of bytes written.
        :raises RuntimeError: If the underlying file is not initialized.

        """
        if not self._rolled:
            await checkpoint_if_cancelled()
            result = self._fp.write(b)
            await self._check()
            return result

        return await super().write(b)  # type: ignore[misc]

    @overload
    async def writelines(
        self: SpooledTemporaryFile[bytes], lines: Iterable[ReadableBuffer]
    ) -> None: ...
    @overload
    async def writelines(
        self: SpooledTemporaryFile[str], lines: Iterable[str]
    ) -> None: ...

    async def writelines(self, lines: Iterable[str] | Iterable[ReadableBuffer]) -> None:
        """
        Asynchronously write a list of lines to the spooled temporary file.

        If the file has not yet been rolled over, the lines are written synchronously,
        and a rollover is triggered if the size exceeds the maximum size.

        :param lines: An iterable of lines to write.
        :raises RuntimeError: If the underlying file is not initialized.

        """
        if not self._rolled:
            await checkpoint_if_cancelled()
            result = self._fp.writelines(lines)
            await self._check()
            return result

        return await super().writelines(lines)  # type: ignore[misc]


class TemporaryDirectory(Generic[AnyStr]):
    """
    An asynchronous temporary directory that is created and cleaned up automatically.

    This class provides an asynchronous context manager for creating a temporary
    directory. It wraps Python's standard :class:`~tempfile.TemporaryDirectory` to
    perform directory creation and cleanup operations in a background thread.

    :param suffix: Suffix to be added to the temporary directory name.
    :param prefix: Prefix to be added to the temporary directory name.
    :param dir: The parent directory where the temporary directory is created.
    :param ignore_cleanup_errors: Whether to ignore errors during cleanup
    :param delete: Whether to delete the directory upon closing (Python 3.12+).
    """

    def __init__(
        self,
        suffix: AnyStr | None = None,
        prefix: AnyStr | None = None,
        dir: AnyStr | None = None,
        *,
        ignore_cleanup_errors: bool = False,
        delete: bool = True,
    ) -> None:
        self.suffix: AnyStr | None = suffix
        self.prefix: AnyStr | None = prefix
        self.dir: AnyStr | None = dir
        self.ignore_cleanup_errors = ignore_cleanup_errors
        self.delete = delete

        self._tempdir: tempfile.TemporaryDirectory | None = None

    async def __aenter__(self) -> str:
        params: dict[str, Any] = {
            "suffix": self.suffix,
            "prefix": self.prefix,
            "dir": self.dir,
            "ignore_cleanup_errors": self.ignore_cleanup_errors,
        }
        if sys.version_info >= (3, 12):
            params["delete"] = self.delete

        self._tempdir = await to_thread.run_sync(
            lambda: tempfile.TemporaryDirectory(**params)
        )
        return self._tempdir.name

    async def __aexit__(
        self,
        exc_type: type[BaseException] | None,
        exc_value: BaseException | None,
        traceback: TracebackType | None,
    ) -> None:
        if self._tempdir is not None:
            with CancelScope(shield=True):
                await to_thread.run_sync(
                    self._tempdir.__exit__, exc_type, exc_value, traceback
                )

    async def cleanup(self) -> None:
        if self._tempdir is not None:
            with CancelScope(shield=True):
                await to_thread.run_sync(self._tempdir.cleanup)

            await checkpoint_if_cancelled()


@overload
async def mkstemp(
    suffix: str | None = None,
    prefix: str | None = None,
    dir: str | None = None,
    text: bool = False,
) -> tuple[int, str]: ...


@overload
async def mkstemp(
    suffix: bytes | None = None,
    prefix: bytes | None = None,
    dir: bytes | None = None,
    text: bool = False,
) -> tuple[int, bytes]: ...


async def mkstemp(
    suffix: AnyStr | None = None,
    prefix: AnyStr | None = None,
    dir: AnyStr | None = None,
    text: bool = False,
) -> tuple[int, str | bytes]:
    """
    Asynchronously create a temporary file and return an OS-level handle and the file
    name.

    This function wraps `tempfile.mkstemp` and executes it in a background thread.

    :param suffix: Suffix to be added to the file name.
    :param prefix: Prefix to be added to the file name.
    :param dir: Directory in which the temporary file is created.
    :param text: Whether the file is opened in text mode.
    :return: A tuple containing the file descriptor and the file name.

    """
    return await to_thread.run_sync(tempfile.mkstemp, suffix, prefix, dir, text)


@overload
async def mkdtemp(
    suffix: str | None = None,
    prefix: str | None = None,
    dir: str | None = None,
) -> str: ...


@overload
async def mkdtemp(
    suffix: bytes | None = None,
    prefix: bytes | None = None,
    dir: bytes | None = None,
) -> bytes: ...


async def mkdtemp(
    suffix: AnyStr | None = None,
    prefix: AnyStr | None = None,
    dir: AnyStr | None = None,
) -> str | bytes:
    """
    Asynchronously create a temporary directory and return its path.

    This function wraps `tempfile.mkdtemp` and executes it in a background thread.

    :param suffix: Suffix to be added to the directory name.
    :param prefix: Prefix to be added to the directory name.
    :param dir: Parent directory where the temporary directory is created.
    :return: The path of the created temporary directory.

    """
    return await to_thread.run_sync(tempfile.mkdtemp, suffix, prefix, dir)


async def gettempdir() -> str:
    """
    Asynchronously return the name of the directory used for temporary files.

    This function wraps `tempfile.gettempdir` and executes it in a background thread.

    :return: The path of the temporary directory as a string.

    """
    return await to_thread.run_sync(tempfile.gettempdir)


async def gettempdirb() -> bytes:
    """
    Asynchronously return the name of the directory used for temporary files in bytes.

    This function wraps `tempfile.gettempdirb` and executes it in a background thread.

    :return: The path of the temporary directory as bytes.

    """
    return await to_thread.run_sync(tempfile.gettempdirb)


class HandoffError(Exception):
    """Base class for errors raised while preparing or accepting a file handoff."""


class HandoffRevoked(HandoffError):
    """
    Raised when a handoff ticket is accepted after the producing context has taken the
    file back (e.g. due to cancellation or an exception).

    """


class HandoffRejected(HandoffError):
    """Raised when a file that was never handed off is tried to be accepted."""


@dataclass(frozen=True)
class HandoffIdentity:
    """
    The identity of a file, taken from an open file descriptor.

    This is derived from ``fstat()``, not from the file name, so a different file that
    happens to share a name (or a name prefix) is never confused with the handed-off
    file.

    :ivar int device: the device the file resides on (``st_dev``)
    :ivar int inode: the inode number of the file (``st_ino``)

    .. versionadded:: 4.17
    """

    device: int
    inode: int

    @classmethod
    def from_stat(cls, st: os.stat_result) -> HandoffIdentity:
        return cls(st.st_dev, st.st_ino)


class _HandoffState:
    """
    The state shared between a producer and its one-shot ticket.

    Every state transition happens under a plain :class:`threading.Lock`, so a
    cancellation delivered to the producer at a checkpoint can never interleave with a
    half-finished handoff. The producer's exit and the consumer's accept are both
    critical sections: whichever gets the lock first decides whether the file is handed
    off or taken back.

    """

    __slots__ = (
        "_lock",
        "exited",
        "identity",
        "path",
        "producer_fp",
        "state",
    )

    def __init__(self, path: str | None, producer_fp: IO[Any]) -> None:
        self._lock = threading.Lock()
        self.path = path
        self.producer_fp = producer_fp
        self.state = "pending"
        self.exited = False
        self.identity = HandoffIdentity.from_stat(os.fstat(producer_fp.fileno()))


class HandoffFile:
    """
    A read-only handle to a file that was handed off from a producing context to an
    independent consumer.

    The handle wraps its own file object (opened from the handed-off file's identity),
    so closing it never affects the producer's file object and vice versa. Closing the
    handle also removes the file from the file system.

    The handle is obtained exactly once through :meth:`HandoffTicket.accept`; after it
    has been closed, further reads raise :exc:`~.ClosedResourceError`.

    .. versionadded:: 4.17
    """

    __slots__ = (
        "_closed",
        "_fp",
        "_identity",
        "_owns_path",
        "_path",
        "_unlinked",
    )

    def __init__(
        self,
        fp: IO[bytes],
        *,
        identity: HandoffIdentity,
        path: str | None,
        owns_path: bool,
    ) -> None:
        self._fp = fp
        self._identity = identity
        self._path = path
        self._owns_path = owns_path
        self._closed = False
        self._unlinked = False

    @property
    def name(self) -> str | None:
        """The path of the file, if it still has one on the file system."""
        return self._path

    @property
    def identity(self) -> HandoffIdentity:
        """The identity of the underlying file, derived from its descriptor."""
        return self._identity

    @property
    def closed(self) -> bool:
        """``True`` if the handle has been closed."""
        return self._closed

    def fileno(self) -> int:
        """Return the file descriptor of the consumer's file object."""
        return self._fp.fileno()

    def _check_open(self) -> None:
        if self._closed:
            raise ClosedResourceError

    async def read(self, size: int = -1) -> bytes:
        """
        Read up to ``size`` bytes from the file.

        :param size: the maximum number of bytes to read (``-1`` reads until EOF)
        :return: the bytes that were read

        """
        self._check_open()
        return await to_thread.run_sync(self._fp.read, size)

    async def seek(self, offset: int, whence: int = os.SEEK_SET) -> int:
        """
        Change the file position.

        :param offset: the offset to seek to
        :param whence: the reference point for ``offset``
        :return: the new absolute position

        """
        self._check_open()
        return await to_thread.run_sync(self._fp.seek, offset, whence)

    async def tell(self) -> int:
        """Return the current file position."""
        self._check_open()
        return await to_thread.run_sync(self._fp.tell)

    async def aclose(self) -> None:
        """
        Close the handle.

        This releases the consumer's descriptor, and removes the file from the file
        system. The producer's file object is never touched.

        """
        if self._closed:
            return

        self._closed = True
        with CancelScope(shield=True):
            await to_thread.run_sync(self._close_sync)

    def _close_sync(self) -> None:
        self._fp.close()
        if self._owns_path and self._path is not None and not self._unlinked:
            self._unlinked = True
            _unlink_if_same(self._path, self._identity)

    async def __aenter__(self) -> Self:
        return self

    async def __aexit__(
        self,
        exc_type: type[BaseException] | None,
        exc_value: BaseException | None,
        traceback: TracebackType | None,
    ) -> None:
        await self.aclose()


class HandoffTicket:
    """
    A one-shot ticket for accepting a file that was handed off to an independent
    consumer.

    The ticket is created by :meth:`HandoffTemporaryFile.handoff`. It can be accepted
    exactly once, and only while the producing context still holds the file. Once the
    producing context exits (normally, by an exception, or by cancellation) before the
    handoff has been accepted, the ticket is revoked, and accepting it raises
    :exc:`~HandoffRevoked`.

    .. versionadded:: 4.17
    """

    __slots__ = "_state"

    def __init__(self, state: _HandoffState) -> None:
        self._state = state

    @property
    def path(self) -> str | None:
        """The path of the handed-off file, if it has a name."""
        return self._state.path

    @property
    def accepted(self) -> bool:
        """``True`` if the ticket has already been accepted."""
        return self._state.state == "accepted"

    @property
    def revoked(self) -> bool:
        """``True`` if the ticket can no longer be accepted."""
        return self._state.state == "revoked"

    async def accept(self) -> HandoffFile:
        """
        Accept the handed-off file.

        :return: a read-only handle to the file
        :raises ~.HandoffRevoked: if the producing context has taken the file back
        :raises ~.HandoffError: if the ticket has already been accepted

        """
        state = self._state
        with state._lock:
            if state.state == "accepted":
                raise HandoffError("the handoff has already been accepted")

            if state.state == "revoked" or state.exited:
                state.state = "revoked"
                raise HandoffRevoked("the producing context has taken the file back")

            # Reserve the handoff. From this point on, the producer's exit must not
            # reclaim the file even if this task is cancelled before it finishes.
            state.state = "accepted"

        try:
            return await to_thread.run_sync(_open_handoff_file, state)
        except BaseException:
            # The consumer never received a descriptor, so the handoff is undone and
            # the file is reclaimed. The producer only closes its own descriptor, so
            # the consumer only closes what it opened itself.
            with state._lock:
                state.state = "revoked"

            with CancelScope(shield=True):
                if state.path is not None:
                    await to_thread.run_sync(_unlink_path, state.path, state.identity)

            raise


def _close_producer_file(fp: IO[Any]) -> None:
    fp.close()


def _unlink_path(path: str, identity: HandoffIdentity | None) -> None:
    """
    Remove ``path``, but only if it still refers to the file with ``identity``.

    If the name has been replaced by a different file, that file is left alone: proof
    of ownership is the descriptor identity, not the path.

    """
    if identity is not None:
        _unlink_if_same(path, identity)
        return

    try:
        os.unlink(path)
    except FileNotFoundError:
        pass


def _unlink_if_same(path: str, identity: HandoffIdentity) -> None:
    try:
        st = os.lstat(path)
    except FileNotFoundError:
        return
    except OSError:
        return

    if HandoffIdentity.from_stat(st) == identity:
        try:
            os.unlink(path)
        except FileNotFoundError:
            pass


def _open_handoff_file(state: _HandoffState) -> HandoffFile:
    """
    Open the consumer's read-only descriptor for the handed-off file.

    The producer's descriptor may already have been closed by the producing context
    exiting concurrently, in which case the file is reopened by its path but only
    accepted if its device and inode numbers match the identity recorded at handoff
    time. The path is never trusted on its own.

    """
    try:
        producer_fd: int | None = state.producer_fp.fileno()
    except (ValueError, OSError):
        producer_fd = None

    if state.path is None:
        raise HandoffError("the handed-off file has no path to reopen")

    consumer_fp = _open_readonly(producer_fd, state.identity, state.path)
    if HandoffIdentity.from_stat(os.fstat(consumer_fp.fileno())) != state.identity:
        consumer_fp.close()
        raise HandoffError(
            "the consumer descriptor does not refer to the handed-off file"
        )

    return HandoffFile(
        consumer_fp,
        identity=state.identity,
        path=state.path,
        owns_path=True,
    )


def _open_readonly(
    producer_fd: int | None, identity: HandoffIdentity, path: str
) -> IO[bytes]:
    """
    Open a new, read-only descriptor for the file behind ``producer_fd``.

    The descriptor is never duplicated with ``os.dup()``, as that would share the file
    position (and thus the read/write offset) with the producer. On Linux the
    descriptor is reopened through ``/proc/self/fd``, which yields an independent open
    file description for the same file. Elsewhere the path is opened again (the file is
    created with ``delete=False``), but the result is only accepted if its device and
    inode numbers match the identity read from the producer's descriptor. The path is
    therefore never trusted as proof of ownership.

    """
    if producer_fd is not None and os.path.isdir("/proc/self/fd"):
        try:
            fd = os.open(f"/proc/self/fd/{producer_fd}", os.O_RDONLY)
        except OSError:
            pass
        else:
            try:
                same_file = HandoffIdentity.from_stat(os.fstat(fd)) == identity
            except OSError:
                same_file = False

            if same_file:
                return os.fdopen(fd, "rb", buffering=0)

            os.close(fd)

    flags = os.O_RDONLY | getattr(os, "O_CLOEXEC", 0)
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW

    try:
        fd = os.open(path, flags)
    except OSError as exc:
        raise HandoffError(
            "cannot create an independent read-only descriptor for this file"
        ) from exc

    try:
        same_file = HandoffIdentity.from_stat(os.fstat(fd)) == identity
    except OSError:
        same_file = False

    if same_file:
        return os.fdopen(fd, "rb", buffering=0)

    os.close(fd)
    raise HandoffError("the path no longer refers to the handed-off file")


class HandoffTemporaryFile(Generic[AnyStr]):
    """
    An asynchronous temporary file whose contents can be handed off to an independent
    consumer.

    Unlike :class:`TemporaryFile`, this class separates the producer's context from the
    consumer's ownership. Inside the ``async with`` block, the producer owns the file.
    :meth:`handoff` creates a one-shot ticket which an independent task may accept.
    Accepting the ticket reads the file's identity from the open descriptor (not from
    its name) and opens a separate, read-only descriptor for the consumer.

    If the producing context exits before the ticket is accepted, the file is closed
    and removed, and the ticket is revoked. If the ticket has been accepted, the file
    survives the producing context, the producer's descriptor is closed, and the
    consumer's handle is responsible for closing its descriptor and removing the file.

    The file is created with ``tempfile.NamedTemporaryFile(delete=False)``, so it has a
    name while it is being produced.

    :param mode: the mode in which the file is opened (it must allow both reading and
        writing)
    :param buffering: the buffering policy (``-1`` means the default buffering)
    :param encoding: the encoding used in text mode
    :param newline: controls how universal newlines mode works in text mode
    :param suffix: the suffix for the temporary file name
    :param prefix: the prefix for the temporary file name
    :param dir: the directory in which the temporary file is created
    :param errors: the error handling scheme used for encoding/decoding errors

    .. versionadded:: 4.17
    """

    def __init__(
        self,
        mode: OpenBinaryMode | OpenTextMode = "w+b",
        buffering: int = -1,
        encoding: str | None = None,
        newline: str | None = None,
        suffix: str | None = None,
        prefix: str | None = None,
        dir: str | None = None,
        *,
        errors: str | None = None,
    ) -> None:
        if "+" not in mode:
            raise ValueError("the mode must allow both reading and writing")

        self.mode = mode
        self.buffering = buffering
        self.encoding = encoding
        self.newline = newline
        self.suffix = suffix
        self.prefix = prefix
        self.dir = dir
        self.errors = errors
        self._fp: IO[Any] | None = None
        self._path: str | None = None
        self._ticket: HandoffTicket | None = None
        self._state: _HandoffState | None = None
        self._exited = False

    async def __aenter__(self) -> Self:
        params: dict[str, Any] = {
            "mode": self.mode,
            "buffering": self.buffering,
            "encoding": self.encoding,
            "newline": self.newline,
            "suffix": self.suffix,
            "prefix": self.prefix,
            "dir": self.dir,
            "delete": False,
            "errors": self.errors,
        }
        fp = await to_thread.run_sync(lambda: tempfile.NamedTemporaryFile(**params))
        self._fp = fp
        self._path = fp.name
        self._exited = False
        return self

    async def __aexit__(
        self,
        exc_type: type[BaseException] | None,
        exc_value: BaseException | None,
        traceback: TracebackType | None,
    ) -> None:
        self._exited = True
        state = self._state
        producer_fp = self._fp
        self._fp = None

        reclaim = True
        if state is not None:
            with state._lock:
                state.exited = True
                if state.state == "pending":
                    state.state = "revoked"

                # Only reclaim the file if no consumer has reserved it. The reservation
                # is taken under the same lock, so a consumer either owns the file or
                # is guaranteed to fail and reclaim it itself.
                reclaim = state.state == "revoked"

        with CancelScope(shield=True):
            # The producer always closes its own descriptor on exit; only the removal
            # of the name depends on whether a consumer has taken the file over.
            if producer_fp is not None:
                await to_thread.run_sync(_close_producer_file, producer_fp)

            if reclaim and self._path is not None:
                await to_thread.run_sync(
                    _unlink_path, self._path, state.identity if state else None
                )

    async def handoff(self) -> HandoffTicket:
        """
        Create a one-shot ticket that an independent consumer can accept.

        :return: the handoff ticket
        :raises ~.HandoffRejected: if the file is not open, or a ticket has already been
            created

        """
        if self._fp is None or self._exited:
            raise HandoffRejected("the temporary file is not open")

        if self._ticket is not None:
            raise HandoffRejected("this temporary file has already been handed off")

        self._state = _HandoffState(self._path, self._fp)
        # Flush so that the consumer sees everything written before the handoff.
        self._fp.flush()
        self._ticket = HandoffTicket(self._state)
        return self._ticket

    def _check_open(self) -> IO[Any]:
        if self._fp is None:
            raise ClosedResourceError

        return self._fp

    def __getattr__(self, name: str) -> Any:
        fp = self.__dict__.get("_fp")
        if fp is None:
            raise ClosedResourceError

        return getattr(fp, name)

    @property
    def name(self) -> str | None:
        """The path of the file, if it has a name."""
        return self._path

    def fileno(self) -> int:
        """Return the file descriptor of the producer's file object."""
        return self._check_open().fileno()

    async def write(self, b: ReadableBuffer | str) -> int:
        """
        Write data to the file.

        :param b: the data to write
        :return: the number of bytes or characters written

        """
        return await to_thread.run_sync(self._check_open().write, b)

    async def writelines(self, lines: Iterable[ReadableBuffer] | Iterable[str]) -> None:
        """
        Write a sequence of lines to the file.

        :param lines: the lines to write

        """
        await to_thread.run_sync(self._check_open().writelines, lines)

    async def flush(self) -> None:
        """Flush the write buffers to the file."""
        await to_thread.run_sync(self._check_open().flush)

    async def seek(self, offset: int, whence: int = os.SEEK_SET) -> int:
        """
        Change the producer's file position.

        :param offset: the offset to seek to
        :param whence: the reference point for ``offset``
        :return: the new absolute position

        """
        return await to_thread.run_sync(self._check_open().seek, offset, whence)

    async def tell(self) -> int:
        """Return the producer's current file position."""
        return await to_thread.run_sync(self._check_open().tell)

    async def read(self, size: int = -1) -> AnyStr:
        """
        Read from the producer's file object.

        :param size: the maximum number of bytes or characters to read
        :return: the data that was read

        """
        return await to_thread.run_sync(self._check_open().read, size)
