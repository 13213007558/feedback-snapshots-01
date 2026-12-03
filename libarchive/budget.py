from .exception import BudgetExceeded


class ByteBudget:
    """A shared byte budget for an archive's real output.

    A single instance is meant to back one archive writer regardless of how
    entries are fed to it (whole ``bytes`` or chunk by chunk). Every output
    block libarchive emits, including format headers, padding and the packet
    written when the writer is closed, goes through :meth:`charge`, so the
    accounting always matches the bytes actually delivered to the target.

    Args:
        limit (int): maximum number of bytes the archive may write
    """

    __slots__ = ('limit', 'written', 'phase', 'exceeded')

    def __init__(self, limit):
        if limit < 0:
            raise ValueError('budget limit must be non-negative')
        self.limit = limit
        self.written = 0
        self.phase = 'body'
        self.exceeded = False

    def charge(self, length):
        """Account for one output block, rejecting it if the budget is full.

        The whole block is rejected atomically: nothing is counted or handed
        to the target when it does not fit.

        Raises:
            BudgetExceeded: if accepting the block would pass the limit
        """
        if self.written + length > self.limit:
            self.exceeded = True
            raise BudgetExceeded(
                budget=self.limit,
                bytes_written=self.written,
                phase=self.phase,
            )
        self.written += length

    def begin_closing(self):
        """Mark that the archive is now emitting its final packet."""
        self.phase = 'closing'
