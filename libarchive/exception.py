
class ArchiveError(Exception):

    def __init__(self, msg, errno=None, retcode=None, archive_p=None):
        self.msg = msg
        self.errno = errno
        self.retcode = retcode
        self.archive_p = archive_p

    def __str__(self):
        p = '%s (errno=%s, retcode=%s, archive_p=%s)'
        return p % (self.msg, self.errno, self.retcode, self.archive_p)


class SparseError(ArchiveError):
    """Base class for errors raised by the offset-faithful block reader."""


class SparseOffsetError(SparseError):
    """A data block was reported at an unexpected logical offset.

    This means the offsets returned by libarchive are not monotonic, overlap,
    or fall outside the entry's declared size, so holes could no longer be
    told apart from real data.
    """

    def __init__(self, msg, expected=None, offset=None, size=None):
        super().__init__(msg)
        self.expected = expected
        self.offset = offset
        self.size = size


class SparseBudgetError(SparseError):
    """Materializing a hole would exceed the caller-provided byte budget."""

    def __init__(self, msg, requested=None, budget=None, remaining=None,
                 offset=None):
        super().__init__(msg)
        self.requested = requested
        self.budget = budget
        self.remaining = remaining
        self.offset = offset
