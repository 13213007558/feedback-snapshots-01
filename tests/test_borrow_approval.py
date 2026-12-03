"""Test the borrow approval convention for archive extraction."""

import io
import os
import tarfile

import pytest

import libarchive
from libarchive import memory_reader
from libarchive.exception import ArchiveError
from libarchive.extract import BorrowApproval, extract_entries

from . import in_dir


def build_archive():
    """Two regular files displaying the same name, plus a local link."""
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode='w') as tar:
        for content in (b'first attachment\n', b'second attachment\n'):
            info = tarfile.TarInfo('report.txt')
            info.size = len(content)
            tar.addfile(info, io.BytesIO(content))
        link = tarfile.TarInfo('audit-link')
        link.type = tarfile.SYMTYPE
        link.linkname = 'report.txt'
        tar.addfile(link)
    return buf.getvalue()


def borrow(buf, delivery_dir, select):
    """Run one write-out: the clerk inventories every member, registers
    the selected ones, and the approved borrows are extracted.
    """
    approval = BorrowApproval()
    seen = []

    def clerk(entries):
        counts = {}
        for entry in entries:
            counts[entry.pathname] = counts.get(entry.pathname, 0) + 1
            seen.append(entry)
            if select(entry, counts[entry.pathname]):
                approval.register(entry)
            yield entry

    with in_dir(delivery_dir):
        with memory_reader(buf) as archive:
            extract_entries(clerk(archive), approval=approval)
    return approval, seen


def first_attachment(entry, occurrence):
    return entry.pathname == 'report.txt' and occurrence == 1


def second_attachment(entry, occurrence):
    return entry.pathname == 'report.txt' and occurrence == 2


def test_only_registered_regular_files_are_borrowed(tmpdir):
    buf = build_archive()
    old_file = tmpdir.join('previous.txt')
    old_file.write_binary(b'left by another task\n')

    # The clerk still sees the link and both duplicate names, but only
    # the first attachment is registered for borrowing.
    approval, seen = borrow(buf, tmpdir.strpath, first_attachment)
    assert [e.pathname for e in seen] == [
        'report.txt', 'report.txt', 'audit-link',
    ]
    assert [e.issym for e in seen] == [False, False, True]

    # The approval is bound to the selected member and its type.
    assert approval.allows(seen[0])
    assert not approval.allows(seen[1])
    assert not approval.allows(seen[2])
    with pytest.raises(ValueError):
        approval.register(seen[2])

    # The first attachment was delivered; the link was not written out.
    delivered = tmpdir.join('report.txt')
    assert delivered.read_binary() == b'first attachment\n'
    assert not os.path.lexists(str(tmpdir.join('audit-link')))
    assert old_file.read_binary() == b'left by another task\n'

    # Another write-out, for the second same-named attachment, fails as
    # planned: the file delivered by the first borrow and the file left
    # by another task must not be overwritten.
    with pytest.raises(ArchiveError):
        borrow(buf, tmpdir.strpath, second_attachment)
    assert delivered.read_binary() == b'first attachment\n'
    assert old_file.read_binary() == b'left by another task\n'

    # The failed borrow left a retryable state: it fails again without
    # side effects, and succeeds once the obstruction is removed.
    with pytest.raises(ArchiveError):
        borrow(buf, tmpdir.strpath, second_attachment)
    assert delivered.read_binary() == b'first attachment\n'
    delivered.remove()
    borrow(buf, tmpdir.strpath, second_attachment)
    assert delivered.read_binary() == b'second attachment\n'
    assert old_file.read_binary() == b'left by another task\n'


def test_extract_memory_with_empty_approval_writes_nothing(tmpdir):
    buf = build_archive()
    with in_dir(tmpdir.strpath):
        libarchive.extract_memory(buf, approval=BorrowApproval())
    assert tmpdir.listdir() == []
