"""Tests for libarchive.probe: real-library round-trips and an in-memory
stand-in of the native interface simulating builds where a symbol exists
but the actual write path fails."""
import ctypes
from ctypes import POINTER, cast, c_void_p, create_string_buffer
from os.path import join

from libarchive import memory_reader, probe_format, probe_formats
from libarchive.exception import ArchiveError
from libarchive.probe import PROBE_MEMBER_NAME, PROBE_PAYLOAD

from . import data_dir


def entry_name(entry):
    name = entry.pathname
    if isinstance(name, bytes):
        name = name.decode('utf-8', errors='surrogateescape')
    return name


# ---------------------------------------------------------------------------
# In-memory stand-in for the native libarchive interface.
#
# It implements a trivial container format:
#   b'FAKE\n'
#   per entry: b'ENTRY <path_len> <size>\n' + path + b'\n' + data + b'END\n'
#   b'DONE\n'
# and can be told to fail at format-setup time or midway through write_data.
# ---------------------------------------------------------------------------

class FakeEntry:
    def __init__(self):
        self.pathname = None
        self.size = 0
        self.data = b''
        self.freed = False


class FakeHandle:
    def __init__(self, fake, kind):
        self.fake = fake
        self.kind = kind
        self.write_cb = None
        self.entries = []
        self.entry_index = 0
        self.data_offset = 0
        self.freed = False
        self.failed = False
        fake.handles.append(self)


class FakeFFI:
    """A drop-in `ffi_module` for probe_format()."""

    def __init__(self, broken_formats=(), fail_write_data_at=None):
        # formats whose symbol exists but whose setup call fails
        self.broken_formats = set(broken_formats)
        # 1-based index of the write_data call that fails midway, if any
        self.fail_write_data_at = fail_write_data_at
        self.handles = []
        self.write_data_calls = 0

    # -- archive_entry -----------------------------------------------------

    def entry_new(self):
        return FakeEntry()

    def entry_free(self, entry):
        entry.freed = True

    def entry_copy_pathname(self, entry, pathname):
        entry.pathname = pathname

    def entry_set_size(self, entry, size):
        entry.size = size

    def entry_set_filetype(self, entry, filetype):
        pass

    def entry_set_perm(self, entry, perm):
        pass

    def entry_pathname(self, entry):
        return entry.pathname

    # -- archive_write -----------------------------------------------------

    def write_new(self):
        return FakeHandle(self, 'write')

    def get_write_format_function(self, format_name):
        if format_name in self.broken_formats:
            def broken_set_format(archive_p):
                raise ArchiveError(
                    'format %r rejected at setup time' % format_name
                )
            return broken_set_format
        if format_name != 'faketar':
            raise ValueError(
                'the write format %r is not available' % format_name
            )

        def set_format(archive_p):
            return 0
        return set_format

    def get_write_filter_function(self, filter_name):
        if filter_name != 'none':
            raise ValueError(
                'the write filter %r is not available' % filter_name
            )

        def add_filter(archive_p):
            return 0
        return add_filter

    def write_open(self, archive_p, context, open_cb, write_cb, close_cb):
        archive_p.write_cb = write_cb
        self._emit(archive_p, b'FAKE\n')
        return 0

    def _emit(self, handle, data):
        buf = create_string_buffer(data, len(data))
        written = handle.write_cb(
            None, None, cast(buf, POINTER(c_void_p)), len(data)
        )
        assert written == len(data)

    def write_header(self, archive_p, entry):
        self._emit(
            archive_p,
            b'ENTRY %d %d\n' % (len(entry.pathname), entry.size) +
            entry.pathname + b'\n'
        )
        return 0

    def write_data(self, archive_p, data, length):
        self.write_data_calls += 1
        if self.write_data_calls == self.fail_write_data_at:
            # fail midway: part of the payload has already gone out
            self._emit(archive_p, data[:length // 2])
            raise ArchiveError('simulated mid-write failure')
        self._emit(archive_p, data[:length])
        return length

    def write_finish_entry(self, archive_p):
        self._emit(archive_p, b'END\n')
        return 0

    def write_close(self, archive_p):
        self._emit(archive_p, b'DONE\n')
        return 0

    def write_fail(self, archive_p):
        archive_p.failed = True
        return 0

    def write_free(self, archive_p):
        archive_p.freed = True
        return 0

    # -- archive_read ------------------------------------------------------

    def read_new(self):
        return FakeHandle(self, 'read')

    def get_read_format_function(self, format_name):
        assert format_name == 'all'

        def support_format(archive_p):
            return 0
        return support_format

    def get_read_filter_function(self, filter_name):
        assert filter_name == 'all'

        def support_filter(archive_p):
            return 0
        return support_filter

    def read_open_memory(self, archive_p, buf_p, size):
        data = ctypes.string_at(buf_p, size)
        archive_p.entries = self._parse(data)
        return 0

    @staticmethod
    def _parse(data):
        if not data.startswith(b'FAKE\n'):
            raise ArchiveError('Unrecognized archive format')
        pos = len(b'FAKE\n')
        entries = []
        while not data.startswith(b'DONE\n', pos):
            if not data.startswith(b'ENTRY ', pos):
                raise ArchiveError('Damaged fake archive')
            header_end = data.index(b'\n', pos)
            path_len, size = map(int, data[pos + 6:header_end].split())
            pos = header_end + 1
            entry = FakeEntry()
            entry.pathname = data[pos:pos + path_len]
            if len(entry.pathname) != path_len:
                raise ArchiveError('Damaged fake archive')
            pos += path_len + 1
            entry.size = size
            entry.data = data[pos:pos + size]
            if len(entry.data) != size:
                raise ArchiveError('Damaged fake archive')
            pos += size
            if not data.startswith(b'END\n', pos):
                raise ArchiveError('Damaged fake archive')
            pos += 4
            entries.append(entry)
        return entries

    def read_next_header2(self, archive_p, entry_p):
        if archive_p.entry_index >= len(archive_p.entries):
            return 1  # ARCHIVE_EOF
        current = archive_p.entries[archive_p.entry_index]
        entry_p.pathname = current.pathname
        entry_p.size = current.size
        entry_p.data = current.data
        archive_p.entry_index += 1
        archive_p.data_offset = 0
        return 0

    def read_data(self, archive_p, buf, size):
        current = archive_p.entries[archive_p.entry_index - 1]
        chunk = current.data[archive_p.data_offset:
                             archive_p.data_offset + size]
        if not chunk:
            return 0
        ctypes.memmove(buf, chunk, len(chunk))
        archive_p.data_offset += len(chunk)
        return len(chunk)

    def read_free(self, archive_p):
        archive_p.freed = True
        return 0


def read_members_via_fake(fake, data):
    """Open `data` with the fake native interface and return its members."""
    read_p = fake.read_new()
    fake.get_read_filter_function('all')(read_p)
    fake.get_read_format_function('all')(read_p)
    buf = create_string_buffer(data, len(data))
    fake.read_open_memory(read_p, cast(buf, c_void_p), len(data))
    members = []
    entry = fake.entry_new()
    block = create_string_buffer(10240)
    try:
        while 1:
            if fake.read_next_header2(read_p, entry) == 1:
                break
            chunks = []
            while 1:
                n = fake.read_data(read_p, block, 10240)
                if n <= 0:
                    break
                chunks.append(block.raw[:n])
            members.append((entry.pathname, b''.join(chunks)))
    finally:
        fake.entry_free(entry)
        fake.read_free(read_p)
    return members


# ---------------------------------------------------------------------------
# Fake-native-interface tests
# ---------------------------------------------------------------------------

def test_setup_failure_despite_existing_symbol():
    fake = FakeFFI(broken_formats={'brokentar'})
    result = probe_format('brokentar', ffi_module=fake)
    assert not result.ok
    assert result.failed_at == 'write_set_format_brokentar'
    assert 'rejected at setup' in result.error
    # the failure was recorded along with the underlying calls
    assert result.calls == [
        'write_new', 'write_set_format_brokentar',
        'write_fail', 'write_free',
    ]
    # the failed archive struct was failed and freed
    handle, = fake.handles
    assert handle.failed and handle.freed


def test_mid_write_failure_releases_resources_and_keeps_partial_bytes():
    fake = FakeFFI(fail_write_data_at=1)
    result = probe_format('faketar', ffi_module=fake)
    assert not result.ok
    assert result.failed_at == 'write_data'
    assert 'mid-write' in result.error
    # the bytes generated before the failure are recorded
    expected_prefix = (
        b'FAKE\nENTRY %d %d\n' % (len(PROBE_MEMBER_NAME), len(PROBE_PAYLOAD)) +
        PROBE_MEMBER_NAME + b'\n' + PROBE_PAYLOAD[:len(PROBE_PAYLOAD) // 2]
    )
    assert result.data == expected_prefix
    assert 'write_fail' in result.calls
    assert result.calls[-1] == 'write_free'
    handle, = fake.handles
    assert handle.failed and handle.freed
    # a failed probe must not pollute later use of the same library:
    # probing a working combination straight afterwards succeeds
    good = probe_format('faketar', ffi_module=fake)
    assert good.ok
    assert all(h.freed for h in fake.handles)


def test_successful_probe_output_can_be_opened_repeatedly():
    fake = FakeFFI()
    result = probe_format('faketar', filter_name='none', ffi_module=fake)
    assert result.ok
    assert result.failed_at is None and result.error is None
    assert result.members == [(PROBE_MEMBER_NAME, PROBE_PAYLOAD)]
    # the generated bytes can be opened and read more than once
    for _ in range(2):
        assert read_members_via_fake(fake, result.data) == result.members
    # every archive struct ever allocated was freed
    assert all(h.freed for h in fake.handles)


def test_probe_formats_reports_each_candidate():
    fake = FakeFFI(broken_formats={'brokentar'})
    results = probe_formats(
        ['faketar', ('brokentar', None), 'missingfmt'], ffi_module=fake
    )
    assert [r.ok for r in results] == [True, False, False]
    assert results[1].failed_at == 'write_set_format_brokentar'
    assert results[2].failed_at == 'write_set_format_missingfmt'
    assert all(h.freed for h in fake.handles)


# ---------------------------------------------------------------------------
# Tests against the locally available libarchive
# ---------------------------------------------------------------------------

def test_real_library_roundtrip():
    result = probe_format('ustar')
    assert result.ok, result.error
    assert result.data  # actual generated bytes were recorded
    assert result.members == [(PROBE_MEMBER_NAME, PROBE_PAYLOAD)]
    # underlying calls were recorded, including resource release
    assert result.calls[0] == 'write_new'
    assert 'write_set_format_ustar' in result.calls
    assert 'write_close' in result.calls
    assert 'read_open_memory' in result.calls
    assert 'write_free' in result.calls
    assert result.calls[-1] == 'read_free'


def test_real_library_roundtrip_with_filter():
    result = probe_format('ustar', 'gzip')
    assert result.ok, result.error
    assert result.data[:2] == b'\x1f\x8b'
    assert result.members == [(PROBE_MEMBER_NAME, PROBE_PAYLOAD)]


def test_real_library_unavailable_format_fails_cleanly():
    result = probe_format('definitely-not-a-format')
    assert not result.ok
    assert result.failed_at == 'write_set_format_definitely-not-a-format'
    assert 'not available' in result.error
    assert result.data == b''
    assert result.calls[-2:] == ['write_fail', 'write_free']


def test_real_library_probe_output_can_be_opened_repeatedly():
    result = probe_format('ustar')
    assert result.ok, result.error
    for _ in range(2):
        with memory_reader(result.data) as archive:
            assert [entry_name(e) for e in archive] == ['libarchive-c-probe']


def test_failed_probe_does_not_pollute_normal_reads():
    failed = probe_format('definitely-not-a-format')
    assert not failed.ok
    # the normal entry points still read existing archives afterwards
    with open(join(data_dir, 'testtar.tar'), 'rb') as f:
        payload = f.read()
    with memory_reader(payload) as archive:
        names = [entry_name(e) for e in archive]
    assert 'ustar/conttype' in names
    # and a working probe still succeeds
    assert probe_format('ustar').ok


def test_real_library_write_success_alone_is_not_enough():
    # libarchive can write shar archives but has no read format for them,
    # so the write phase succeeds yet the combination must be rejected
    result = probe_format('shar')
    assert not result.ok
    assert result.data  # the write phase did produce bytes
    assert result.failed_at is not None
    assert 'read_free' in result.calls
