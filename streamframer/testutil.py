"""Transport doubles that emulate short reads for tests and benchmarks."""


class PartialStream:
    """In-memory stream that releases at most ``block`` bytes per ``read``.

    It behaves like a socket that may return fewer bytes than requested,
    including splitting a frame across arbitrarily many reads.  ``read(0)``
    style non-blocking behaviour is modelled by ``feed()`` so a corpus can be
    delivered one fragment at a time.
    """

    def __init__(self, data=b"", block=1):
        self._data = bytearray(data)
        self._pos = 0
        self.block = block

    def feed(self, data):
        self._data.extend(data)

    def read(self, count=-1):
        if self._pos >= len(self._data):
            return b""
        if count is None or count < 0:
            limit = len(self._data) - self._pos
        else:
            limit = min(count, len(self._data) - self._pos)
        limit = min(limit, self.block)
        start = self._pos
        self._pos += limit
        return bytes(self._data[start:self._pos])


class PacingStream:
    """Stream whose read size can be changed on the fly (benchmark helper)."""

    def __init__(self, data, block_schedule):
        self._data = bytes(data)
        self._pos = 0
        self._schedule = list(block_schedule)
        self._call = 0

    def read(self, count=-1):
        if self._pos >= len(self._data):
            return b""
        block = self._schedule[min(self._call, len(self._schedule) - 1)]
        self._call += 1
        limit = min(count, block, len(self._data) - self._pos)
        start = self._pos
        self._pos += limit
        return self._data[start:self._pos]


class BlockableStream:
    """Socket-like transport that blocks until more data is fed.

    ``read`` returns at most ``block`` buffered bytes per call.  When nothing
    is buffered it raises :class:`BlockingIOError` (the socket equivalent of
    "no data right now, keep waiting"); it only reports real end of stream
    after ``close_eof()`` is called.  This lets a test drive the reader one
    fragment at a time and observe genuine ``WAIT`` dispositions.
    """

    def __init__(self, block=1):
        self._data = bytearray()
        self._pos = 0
        self.block = block
        self._eof = False

    def feed(self, data):
        self._data.extend(data)

    def close_eof(self):
        self._eof = True

    def read(self, count=-1):
        if self._pos >= len(self._data):
            if self._eof:
                return b""
            raise BlockingIOError("no bytes available yet")
        if count is None or count < 0:
            limit = len(self._data) - self._pos
        else:
            limit = min(count, len(self._data) - self._pos)
        limit = min(limit, self.block)
        start = self._pos
        self._pos += limit
        return bytes(self._data[start:self._pos])
