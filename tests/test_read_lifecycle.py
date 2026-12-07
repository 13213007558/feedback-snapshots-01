"""Resource lifecycle tests for the read entry points.

These tests answer two questions for every way an archive can be read:

* who owns the underlying resource when the context manager exits, and
* when both reading and releasing fail, which error reaches the caller.

The native ``archive_read_close`` and ``archive_read_free`` calls and the
Python callbacks are counted with recorders, and file descriptors are
wrapped instead of closed wholesale so borrowed handles can be checked.
"""

import os
from ctypes import POINTER, cast, c_void_p, create_string_buffer
from unittest.mock import patch

import pytest

from libarchive import (
    ArchiveError, custom_reader, fd_reader, file_reader, memory_reader,
    memory_writer, stream_reader,
)
from libarchive import ffi


ENTRY_NAMES = ('one', 'two', 'three')
READ_FATAL = ffi.ARCHIVE_FATAL      # -30: the first failure
CLOSE_FAILED = ffi.ARCHIVE_FAILED   # -25: the release-time failure


def make_archive_bytes():
    buf = bytes(bytearray(4096 * 16))
    with memory_writer(buf, 'ustar') as archive:
        for name in ENTRY_NAMES:
            archive.add_file_from_memory(name, len(name), name.encode())
    return bytes(buf)


@pytest.fixture
def archive_path(tmp_path):
    path = tmp_path / 'archive.tar'
    path.write_bytes(make_archive_bytes())
    return str(path)


class RecordingFileDescriptor:
    """File-object wrapper that records whether the fd was taken over."""

    def __init__(self, path):
        self._file = open(path, 'rb')
        self.closed_by_owner = False

    def fileno(self):
        return self._file.fileno()

    def seek(self, *args):
        return self._file.seek(*args)

    def read(self, *args):
        return self._file.read(*args)

    def close(self):
        self.closed_by_owner = True
        self._file.close()


class RecordingCallbacks:
    """Read/close callbacks backed by an in-memory archive.

    ``read_fail_after`` makes the read callback return ``ARCHIVE_FATAL``
    once the given number of successful reads have happened, and
    ``close_retcode`` controls what the close callback reports when
    libarchive releases the archive.
    """

    block_size = 512

    def __init__(self, data, read_fail_after=None, close_retcode=0):
        self._data = data
        self._buffer = create_string_buffer(self.block_size)
        self._buffer_p = cast(self._buffer, c_void_p)
        self._position = 0
        self.read_calls = 0
        self.close_calls = 0
        self.read_fail_after = read_fail_after
        self.close_retcode = close_retcode

    def read(self, archive_p, context, pointer_pointer):
        self.read_calls += 1
        if self.read_fail_after is not None and \
                self.read_calls > self.read_fail_after:
            return READ_FATAL
        remaining = len(self._data) - self._position
        size = min(self.block_size, remaining)
        self._buffer.raw = (
            self._data[self._position:self._position + self.block_size] +
            b'\0' * (self.block_size - size)
        )
        self._position += size
        cast(pointer_pointer, POINTER(c_void_p))[0] = self._buffer_p
        return size

    def close(self, archive_p, context):
        self.close_calls += 1
        return self.close_retcode


class RecordingStream:
    """Minimal seekable stream recording ``readinto``/``close`` calls."""

    def __init__(self, data):
        self._data = data
        self._position = 0
        self.readinto_calls = 0
        self.closed = False

    def seekable(self):
        return True

    def seek(self, offset, whence=os.SEEK_SET):
        if whence == os.SEEK_SET:
            self._position = offset
        elif whence == os.SEEK_CUR:
            self._position += offset
        else:
            self._position = len(self._data) + offset
        return self._position

    def tell(self):
        return self._position

    def readinto(self, buffer):
        self.readinto_calls += 1
        size = min(len(buffer), len(self._data) - self._position)
        buffer[:size] = self._data[self._position:self._position + size]
        self._position += size
        return size

    def close(self):
        self.closed = True


@pytest.fixture
def native_counters():
    with patch.object(ffi, 'read_close', wraps=ffi.read_close) as close, \
            patch.object(ffi, 'read_free', wraps=ffi.read_free) as free:
        yield close, free


def entry_names(archive):
    return [entry.pathname for entry in archive]


def test_full_read_releases_native_archive(archive_path, native_counters):
    close, free = native_counters
    data = make_archive_bytes()
    stream = RecordingStream(data)
    callbacks = RecordingCallbacks(data)

    with file_reader(archive_path) as archive:
        assert entry_names(archive) == list(ENTRY_NAMES)
    with memory_reader(data) as archive:
        assert entry_names(archive) == list(ENTRY_NAMES)
    with stream_reader(stream) as archive:
        assert entry_names(archive) == list(ENTRY_NAMES)
    with custom_reader(callbacks.read, close_func=callbacks.close) as archive:
        assert entry_names(archive) == list(ENTRY_NAMES)

    # One explicit close and one free per archive, nothing left dangling.
    assert close.call_count == 4
    assert free.call_count == 4
    assert callbacks.close_calls == 1
    # The stream is user-owned: libarchive must not close it for us.
    assert stream.closed is False


def test_early_exit_still_closes_and_frees_once(archive_path, native_counters):
    close, free = native_counters
    data = make_archive_bytes()
    callbacks = RecordingCallbacks(data)

    with file_reader(archive_path) as archive:
        first = next(iter(archive))
        assert first.pathname == ENTRY_NAMES[0]

    with custom_reader(callbacks.read, close_func=callbacks.close) as archive:
        first = next(iter(archive))
        assert first.pathname == ENTRY_NAMES[0]

    assert close.call_count == 2
    assert free.call_count == 2
    assert callbacks.close_calls == 1


def test_fd_reader_keeps_borrowed_descriptor_open(archive_path, native_counters):
    close, free = native_counters
    descriptor = RecordingFileDescriptor(archive_path)

    try:
        with fd_reader(descriptor.fileno()) as archive:
            assert entry_names(archive) == list(ENTRY_NAMES)

        # The fd was lent to libarchive: ownership stays with the caller,
        # who must still be able to read from and close the handle.
        assert descriptor.closed_by_owner is False
        descriptor.seek(0)
        assert descriptor.read(4) == make_archive_bytes()[:4]
        assert close.call_count == 1
        assert free.call_count == 1
    finally:
        descriptor.close()


def test_read_error_propagates_first_with_close_error_as_context(
    native_counters,
):
    close, free = native_counters
    data = make_archive_bytes()
    callbacks = RecordingCallbacks(
        data, read_fail_after=1, close_retcode=CLOSE_FAILED,
    )

    with pytest.raises(ArchiveError) as exc_info:
        with custom_reader(callbacks.read, close_func=callbacks.close) \
                as archive:
            entries = iter(archive)
            assert next(entries).pathname == ENTRY_NAMES[0]
            # The next header needs more data, so the fatal read callback
            # makes this call fail first.
            next(entries)

    error = exc_info.value
    assert error.retcode == READ_FATAL
    assert isinstance(error.__context__, ArchiveError)
    assert error.__context__.retcode == CLOSE_FAILED
    assert close.call_count == 1
    assert free.call_count == 1
    assert callbacks.close_calls == 1


def test_custom_reader_works_without_seek_callback(native_counters):
    close, free = native_counters
    data = make_archive_bytes()
    callbacks = RecordingCallbacks(data)

    with custom_reader(callbacks.read) as archive:
        assert entry_names(archive) == list(ENTRY_NAMES)

    assert close.call_count == 1
    assert free.call_count == 1
    assert callbacks.close_calls == 0
