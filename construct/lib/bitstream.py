from io import BlockingIOError
from time import sleep
from sys import maxsize


class RestreamedBytesIO(object):
    """
    Transcoding stream used by :class:`construct.core.Restreamed` and therefore by
    :class:`construct.core.Bitwise` / :class:`construct.core.Bytewise`.

    The inner construct works in *decoded* units (for ``Bitwise`` every physical
    byte is decoded into eight ``0``/``1`` bit bytes), while the wrapped stream is
    byte oriented.  The two units must agree on the same physical input at the
    segment boundary.

    The read side keeps only a small ``rbuffer`` of decoded but undelivered bytes.
    Physical reads are sized to whole decoder units and are batched only for the
    units the current request needs, so the outer cursor never advances past the
    end of the transcoded segment: the surplus bits of a final partial byte are
    exactly the implicit boundary padding.  A short read at EOF returns the bytes
    already decoded (possibly shorter than requested) so that
    :func:`construct.core.stream_read` can raise a precise ``StreamError`` with the
    expected/found counts instead of a raw exception or a mis-parsed neighbour
    record.

    ``close()`` finalizes the boundary: a read-side surplus is discarded (it is
    padding already consumed from the outer stream) and a write-side partial
    encoder group is zero-padded up to ``encoderunit`` and flushed, so legal
    non-byte-aligned bit widths still produce a deterministic byte stream and
    round-trip.
    """

    def __init__(self, substream, decoder, decoderunit, encoder, encoderunit):
        self.substream = substream
        self.encoder = encoder
        self.encoderunit = encoderunit
        self.decoder = decoder
        self.decoderunit = decoderunit
        self.rbuffer = b""
        self.wbuffer = b""
        self.sincereadwritten = 0
        self._decoded_unit_len = None

    def _decoded_unit_size(self):
        # Number of decoded bytes produced by one decoder unit.  The supported
        # decoders (bytes2bits -> 8, bits2bytes -> 1, ident -> 1) are fixed; the
        # probe only lets the fill loop batch whole units without over-reading.
        if self._decoded_unit_len is None:
            try:
                self._decoded_unit_len = len(self.decoder(b"\x00" * self.decoderunit))
            except Exception:
                self._decoded_unit_len = self.decoderunit
        return self._decoded_unit_len or 1

    def _decode(self, data):
        if self.decoderunit <= 1:
            return self.decoder(data)
        unit = self.decoderunit
        complete = len(data) - (len(data) % unit)
        return b"".join(self.decoder(data[i:i + unit]) for i in range(0, complete, unit))

    def read(self, count=None):
        if count is None:
            return self._read_until_eof()

        if count < 0:
            raise ValueError("count cannot be negative")
        return self._read_count(count)

    def _read_until_eof(self):
        chunks = []
        total = 0
        if self.rbuffer:
            chunks.append(self.rbuffer)
            total += len(self.rbuffer)
            self.rbuffer = b""
        while True:
            data = self.substream.read(self.decoderunit)
            if data is None or len(data) == 0:
                break
            decoded = self._decode(data)
            if decoded:
                chunks.append(decoded)
                total += len(decoded)
        data = b"".join(chunks)
        self.sincereadwritten += total
        return data

    def _read_count(self, count):
        while len(self.rbuffer) < count:
            need = count - len(self.rbuffer)
            unit_out = self._decoded_unit_size()
            units_needed = (need + unit_out - 1) // unit_out
            wanted = self.decoderunit * max(1, units_needed)
            chunk = self.substream.read(wanted)
            if chunk is None or len(chunk) == 0:
                break
            decoded = self._decode(chunk)
            if decoded:
                self.rbuffer += decoded
            if len(chunk) < wanted:
                # EOF or a handle that returns short reads.  Return the decoded
                # prefix below; the caller's exact-read loop / stream_read turns
                # a persistent shortage into a precise incomplete error.
                break

        if len(self.rbuffer) >= count:
            data, self.rbuffer = self.rbuffer[:count], self.rbuffer[count:]
            self.sincereadwritten += count
            return data

        data, self.rbuffer = self.rbuffer, b""
        self.sincereadwritten += len(data)
        return data

    def write(self, data):
        self.wbuffer += data
        datalen = len(data)
        while len(self.wbuffer) >= self.encoderunit:
            data, self.wbuffer = self.wbuffer[:self.encoderunit], self.wbuffer[self.encoderunit:]
            self.substream.write(self.encoder(data))
        self.sincereadwritten += datalen
        return datalen

    def close(self):
        if len(self.rbuffer):
            # Undelivered decoded bytes are the padding tail of the segment's
            # final partial physical byte; the outer cursor already sits at the
            # byte boundary, so the surplus is simply released.
            self.rbuffer = b""
        if len(self.wbuffer):
            # Flush the last partial encoder group as zero-padded units so that
            # non-aligned bit totals are emitted as complete physical bytes.
            remainder = len(self.wbuffer) % self.encoderunit
            if remainder:
                self.wbuffer += b"\x00" * (self.encoderunit - remainder)
            while len(self.wbuffer) >= self.encoderunit:
                data, self.wbuffer = self.wbuffer[:self.encoderunit], self.wbuffer[self.encoderunit:]
                self.substream.write(self.encoder(data))

    def seek(self, at, whence=0):
        if whence == 0 and at == self.sincereadwritten:
            pass
        else:
            raise IOError

    def seekable(self):
        return False

    def tell(self):
        """WARNING: tell is correct only on read-only and write-only instances."""
        return self.sincereadwritten

    def tellable(self):
        return True


class RebufferedBytesIO(object):

    def __init__(self, substream, tailcutoff=None):
        self.substream = substream
        self.offset = 0
        self.rwbuffer = b""
        self.moved = 0
        self.tailcutoff = tailcutoff

    def read(self, count=None):
        if count is None:
            raise ValueError("count must be integer, reading until EOF not supported")
        startsat = self.offset
        endsat = startsat + count
        if startsat < self.moved:
            raise IOError("could not read because tail was cut off")
        while self.moved + len(self.rwbuffer) < endsat:
            try:
                newdata = self.substream.read(128*1024)
            except BlockingIOError:
                newdata = None
            if not newdata:
                sleep(0)
                continue
            self.rwbuffer += newdata
        data = self.rwbuffer[startsat-self.moved:endsat-self.moved]
        self.offset += count
        if self.tailcutoff is not None and self.moved < self.offset - self.tailcutoff:
            removed = self.offset - self.tailcutoff - self.moved
            self.moved += removed
            self.rwbuffer = self.rwbuffer[removed:]
        if len(data) < count:
            raise IOError("could not read enough bytes, something went wrong")
        return data

    def write(self, data):
        startsat = self.offset
        endsat = startsat + len(data)
        while self.moved + len(self.rwbuffer) < startsat:
            newdata = self.substream.read(128*1024)
            self.rwbuffer += newdata
            if not newdata:
                sleep(0)
        self.rwbuffer = self.rwbuffer[:startsat-self.moved] + data + self.rwbuffer[endsat-self.moved:]
        self.offset = endsat
        if self.tailcutoff is not None and self.moved < self.offset - self.tailcutoff:
            removed = self.offset - self.tailcutoff - self.moved
            self.moved += removed
            self.rwbuffer = self.rwbuffer[removed:]
        return len(data)

    def seek(self, at, whence=0):
        if whence == 0:
            self.offset = at
            return self.offset
        elif whence == 1:
            self.offset += at
            return self.offset
        else:
            raise ValueError("this class seeks only with whence: 0 and 1 (excluded 2)")

    def seekable(self):
        return True

    def tell(self):
        return self.offset

    def tellable(self):
        return True

    def cachedfrom(self):
        return self.moved

    def cachedto(self):
        return self.moved + len(self.rwbuffer)
