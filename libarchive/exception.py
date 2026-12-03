
class ArchiveError(Exception):

    def __init__(self, msg, errno=None, retcode=None, archive_p=None):
        self.msg = msg
        self.errno = errno
        self.retcode = retcode
        self.archive_p = archive_p

    def __str__(self):
        p = '%s (errno=%s, retcode=%s, archive_p=%s)'
        return p % (self.msg, self.errno, self.retcode, self.archive_p)


class BudgetExceeded(ArchiveError):
    """Raised when an archive would write more bytes than its budget allows.

    The budget is checked against the real archive output, so format overhead
    and the bytes emitted when the writer is closed are counted together with
    the file contents.

    Attributes:
        budget (int): the total byte budget that was enforced
        bytes_written (int): bytes already handed to the target when the
                             overflowing output block was rejected
        phase (str): 'body' if the limit was hit while an entry's content was
                     being written, or 'closing' if it was hit while the final
                     archive packet was being emitted
        target_closed (bool): whether the underlying target was closed
        reopenable (bool): whether a fresh archive can be opened on the target
    """

    def __init__(self, budget, bytes_written, phase, target_closed=False,
                 reopenable=False, archive_p=None):
        self.budget = budget
        self.bytes_written = bytes_written
        self.phase = phase
        self.target_closed = target_closed
        self.reopenable = reopenable
        super().__init__(
            'archive output budget of %d bytes exceeded after %d bytes '
            'during %s' % (budget, bytes_written, phase),
            retcode=-30, archive_p=archive_p,
        )
