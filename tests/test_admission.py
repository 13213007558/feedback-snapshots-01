#
# This file is part of gunicorn released under the MIT license.
# See the NOTICE for more information.

"""Live admission capacity shared by the arbiter and its workers."""

import os

import pytest

from gunicorn.admission import Admission


def test_standing_value_applies_until_overridden():
    admission = Admission.create()
    assert admission.limit(100) == 100
    assert admission.temporary() is False


def test_set_and_reset():
    admission = Admission.create()
    admission.set(7)
    assert admission.limit(100) == 7
    assert admission.temporary() is True
    admission.reset()
    assert admission.limit(100) == 100
    assert admission.temporary() is False


def test_limit_must_be_positive():
    admission = Admission.create()
    with pytest.raises(ValueError):
        admission.set(0)


def test_unknown_layout_is_refused():
    import mmap
    mapping = mmap.mmap(-1, 4096)
    with pytest.raises(ValueError):
        Admission(mapping)


def test_a_forked_child_reads_a_change_made_later():
    """Workers are forked before the control socket can change the limit."""
    admission = Admission.create()
    read_end, write_end = os.pipe()
    pid = os.fork()
    if pid == 0:
        os.close(write_end)
        os.read(read_end, 1)
        os._exit(0 if admission.limit(9) == 5 else 1)

    os.close(read_end)
    admission.set(5)
    os.write(write_end, b"1")
    os.close(write_end)
    _, status = os.waitpid(pid, 0)
    assert os.waitstatus_to_exitcode(status) == 0
