Added the ``rollover_guard`` parameter and the :class:`~anyio.RolloverRejected`
exception to :class:`~anyio.SpooledTemporaryFile` so callers can approve or refuse
each rollover to disk; a refused or failed rollover now leaves the buffered contents
in memory instead of corrupting the file
