from contextlib import contextmanager
from ctypes import byref, c_longlong, c_size_t, c_void_p
import os

from .ffi import (
    archive_error, write_disk_new, write_disk_set_options, write_free,
    write_header, read_data_block, write_data_block, write_finish_entry,
    ARCHIVE_EOF
)
from .read import fd_reader, file_reader, memory_reader


EXTRACT_OWNER = 0x0001
EXTRACT_PERM = 0x0002
EXTRACT_TIME = 0x0004
EXTRACT_NO_OVERWRITE = 0x0008
EXTRACT_UNLINK = 0x0010
EXTRACT_ACL = 0x0020
EXTRACT_FFLAGS = 0x0040
EXTRACT_XATTR = 0x0080
EXTRACT_SECURE_SYMLINKS = 0x0100
EXTRACT_SECURE_NODOTDOT = 0x0200
EXTRACT_NO_AUTODIR = 0x0400
EXTRACT_NO_OVERWRITE_NEWER = 0x0800
EXTRACT_SPARSE = 0x1000
EXTRACT_MAC_METADATA = 0x2000
EXTRACT_NO_HFS_COMPRESSION = 0x4000
EXTRACT_HFS_COMPRESSION_FORCED = 0x8000
EXTRACT_SECURE_NOABSOLUTEPATHS = 0x10000
EXTRACT_CLEAR_NOCHANGE_FFLAGS = 0x20000

PREVENT_ESCAPE = (
    EXTRACT_SECURE_NOABSOLUTEPATHS |
    EXTRACT_SECURE_NODOTDOT |
    EXTRACT_SECURE_SYMLINKS
)


class BorrowApproval:
    """Records which members of an archive may be borrowed (extracted).

    A report service is only allowed to borrow regular files that have
    been explicitly registered, so `extract_entries` skips every member
    the approval doesn't cover. Iterating the archive still shows the
    full inventory, including links and members displaying the same
    name. Each registration is bound to the selected member and its
    file type rather than to its pathname, so identically-named members
    are approved independently of each other.
    """

    def __init__(self, entries=()):
        self._members = {}
        for entry in entries:
            self.register(entry)

    def register(self, entry):
        """Mark the given archive member as approved for borrowing.

        Only regular files can be borrowed; trying to register anything
        else (e.g. a link kept for inventory) raises `ValueError`.
        """
        if not entry.isreg:
            raise ValueError(
                'only regular files can be borrowed, not %r' % entry.pathname
            )
        self._members[entry] = entry.filetype
        return entry

    def allows(self, entry):
        """Check whether the given archive member may be written out."""
        filetype = self._members.get(entry)
        return filetype is not None and filetype == entry.filetype


@contextmanager
def new_archive_write_disk(flags):
    archive_p = write_disk_new()
    write_disk_set_options(archive_p, flags)
    try:
        yield archive_p
    finally:
        write_free(archive_p)


def extract_entries(entries, flags=None, approval=None):
    """Extracts the given archive entries into the current directory.

    If `approval` is a `BorrowApproval`, only the members it approves
    are written out; the other members, including links and members
    displaying the same name as an approved one, stay in the archive.
    To prevent an unfinished borrow from overwriting files that other
    tasks already delivered, the `EXTRACT_NO_OVERWRITE` flag is added
    to `flags`, and a libarchive warning (e.g. caused by a pre-existing
    file) is raised as an `ArchiveError` so the borrow can be retried.
    """
    if flags is None:
        if os.getcwd() == '/':
            # If the current directory is the root, then trying to prevent
            # escaping is probably undesirable.
            flags = 0
        else:
            flags = PREVENT_ESCAPE
    if approval is not None:
        flags |= EXTRACT_NO_OVERWRITE
    buff, size, offset = c_void_p(), c_size_t(), c_longlong()
    buff_p, size_p, offset_p = byref(buff), byref(size), byref(offset)
    with new_archive_write_disk(flags) as write_p:
        for entry in entries:
            if approval is not None and not approval.allows(entry):
                continue
            r = write_header(write_p, entry._entry_p)
            if r < 0 and approval is not None:
                raise archive_error(write_p, r)
            read_p = entry._archive_p
            while 1:
                r = read_data_block(read_p, buff_p, size_p, offset_p)
                if r == ARCHIVE_EOF:
                    break
                r = write_data_block(write_p, buff, size, offset)
                if r < 0 and approval is not None:
                    raise archive_error(write_p, r)
            r = write_finish_entry(write_p)
            if r < 0 and approval is not None:
                raise archive_error(write_p, r)


def extract_fd(fd, flags=None, approval=None):
    """Extracts an archive from a file descriptor into the current directory.

    See `extract_entries` for the meaning of `approval`.
    """
    with fd_reader(fd) as archive:
        extract_entries(archive, flags, approval)


def extract_file(filepath, flags=None, approval=None):
    """Extracts an archive from a file into the current directory.

    See `extract_entries` for the meaning of `approval`.
    """
    with file_reader(filepath) as archive:
        extract_entries(archive, flags, approval)


def extract_memory(buffer_, flags=None, approval=None):
    """Extracts an archive from memory into the current directory.

    See `extract_entries` for the meaning of `approval`.
    """
    with memory_reader(buffer_) as archive:
        extract_entries(archive, flags, approval)
