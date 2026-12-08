"""Bounded, version-aware streaming record reader.

The design rule that makes short reads safe:

    A record is only ever handed to a format parser once *every* byte the
    declared frame needs is already buffered.  Format selection happens from
    the shared version prefix, never from which parser happens to terminate
    first.

Consequently a half-arrived V2 frame stays a V2 frame that the reader keeps
waiting on; it can never be misread as a complete legacy V1 record.  Parsing
runs on a private, length-bounded in-memory stream so a failed attempt cannot
consume or rewind the real transport, and retrying a record never grows the
reader's resident buffer.
"""

import io

import construct

from .disposition import Disposition, Reason, Status
from .events import Journal
from .protocol import (
    HEADER_SIZE,
    MAGIC,
    MAX_PAYLOAD,
    V2_FIXED_OVERHEAD,
    VERSION_V1,
    VERSION_V2,
    v2_body,
)

# Smallest legal body length for each supported version.
_MIN_BODY = {VERSION_V1: 1, VERSION_V2: V2_FIXED_OVERHEAD}


class AddressingStream:
    """Stream wrapper that journals every seek/tell addressing operation."""

    def __init__(self, data, journal, base_offset):
        self._stream = io.BytesIO(data)
        self._journal = journal
        self._base = base_offset

    def read(self, count=-1):
        return self._stream.read(count)

    def tell(self):
        pos = self._stream.tell()
        self._journal.record_tell(self._base + pos)
        return pos

    def seek(self, offset, whence=io.SEEK_SET):
        whence_name = {io.SEEK_SET: "SET", io.SEEK_CUR: "CUR",
                       io.SEEK_END: "END"}.get(whence, str(whence))
        result = self._stream.seek(offset, whence)
        self._journal.record_seek(self._base + result, whence_name,
                                  self._base + result)
        return result

    def getvalue(self):
        return self._stream.getvalue()


class RecordReader:
    """Read whole validated records from a binary stream incrementally."""

    def __init__(self, stream, *, max_payload=MAX_PAYLOAD, chunk_size=4096,
                 journal=None):
        self._stream = stream
        self._max_payload = max_payload
        self._chunk_size = chunk_size
        self.journal = journal or Journal()
        # Bytes not yet consumed.  ``_consumed`` is the absolute stream offset
        # of the first buffered byte, so every record can be addressed by its
        # true position in the transport.
        self._buffer = bytearray()
        self._consumed = 0
        self._eof = False

    @property
    def buffered(self):
        return len(self._buffer)

    @property
    def stream_offset(self):
        return self._consumed

    def _fill(self):
        """Pull one bounded chunk from the transport; return bytes added.

        Raises :class:`BlockingIOError` unchanged so the poll loop can turn a
        "nothing ready yet" socket into a WAIT rather than an end of stream.
        """

        if self._eof:
            return 0
        chunk = self._stream.read(self._chunk_size)
        if chunk is None:  # non-blocking socket with nothing ready
            raise BlockingIOError("transport has no bytes ready")
        if len(chunk) == 0:
            self._eof = True
            return 0
        self._buffer.extend(chunk)
        self.journal.record_read(self._consumed + len(self._buffer)
                                 - len(chunk), len(chunk))
        return len(chunk)

    def _discard(self, count):
        del self._buffer[:count]
        self._consumed += count

    def _need_more(self, need, record_offset, version):
        """Try to fill the buffer; return a Disposition if no full record yet.

        Returns ``None`` when new bytes were added and the caller should loop,
        a ``WAIT`` when the transport simply has nothing ready, and a rejected
        ``INCOMPLETE_AT_EOF`` when the transport truly ended mid-record.
        """

        try:
            added = self._fill()
        except BlockingIOError:
            self.journal.record_wait(self._consumed, len(self._buffer), need,
                                     record_offset)
            return Disposition(Status.WAIT, record_offset=record_offset,
                               version=version, size=need,
                               detail="transport has no bytes ready yet")
        if added:
            return None
        if self._eof:
            # Empty buffer at end of stream is a clean stop; buffered bytes
            # mean a record was cut off before its frame completed.
            if not self._buffer:
                return Disposition(Status.WAIT, detail="clean end of stream")
            return self._incomplete_eof()
        self.journal.record_wait(self._consumed, len(self._buffer), need,
                                 record_offset)
        return Disposition(Status.WAIT, record_offset=record_offset,
                           version=version, size=need,
                           detail="record still arriving")

    def poll(self):
        """Return the next :class:`Disposition`, reading more bytes as needed.

        Repeatedly call this; a ``WAIT`` result means call again after the
        transport may have more data.  A ``REJECTED`` result already advanced
        past the bad record (or single bad prefix byte), so the next call
        inspects the following record.
        """

        while True:
            if len(self._buffer) < HEADER_SIZE:
                if not self._buffer and self._eof:
                    return Disposition(Status.WAIT,
                                       detail="clean end of stream")
                pending = self._need_more(HEADER_SIZE, self._consumed, None)
                if pending is not None:
                    return pending
                continue

            record_offset = self._consumed
            prefix = self._buffer
            if prefix[0] != MAGIC[0] or prefix[1] != MAGIC[1]:
                bad_magic = Disposition(Status.REJECTED,
                                        record_offset=record_offset,
                                        reason=Reason.BAD_MAGIC,
                                        detail="frame does not start with MAGIC")
                # No trustworthy length: resync a single byte at a time.
                self.journal.record_reject(record_offset, None, 1,
                                           Reason.BAD_MAGIC.value)
                self._discard(1)
                return bad_magic

            version = prefix[2]
            body_length = (prefix[3] << 8) | prefix[4]
            total = HEADER_SIZE + body_length
            minimum = _MIN_BODY.get(version)

            # Fast path: a supported, in-range frame already fully buffered.
            # The common V1 case is decoded inline without any method dispatch.
            if (minimum is not None and body_length >= minimum
                    and body_length - minimum <= self._max_payload
                    and len(prefix) >= total):
                if version == VERSION_V1:
                    kind_index = HEADER_SIZE
                    value = {
                        "version": VERSION_V1,
                        "record_offset": record_offset,
                        "kind": prefix[kind_index],
                        "payload": bytes(
                            prefix[kind_index + 1:HEADER_SIZE + body_length]),
                    }
                    del prefix[:total]
                    self._consumed += total
                    self.journal.record_deliver(record_offset, version, total)
                    return Disposition(Status.DELIVERED,
                                       record_offset=record_offset,
                                       version=version, size=total,
                                       value=value)
                disposition = self._parse_record(
                    total, version, body_length, record_offset)
                self._discard(total)
                return disposition

            # Slow paths: invalid header/length/cap or a frame still arriving.
            if minimum is None or body_length < minimum:
                invalid = self._header_level_error(version, body_length,
                                                   record_offset)
                # Skip the declared frame in full so the stream stays aligned.
                if len(self._buffer) < total:
                    pending = self._need_more(total, record_offset, version)
                    if pending is not None:
                        return pending
                    continue
                self._discard(total)
                return invalid

            if body_length - minimum > self._max_payload:
                # A length that exceeds the cap cannot be trusted as a frame
                # boundary, so never buffer up to it.  Reject the header and
                # resync a single byte, the same policy as a bad magic.
                invalid = self._cap_error(version, body_length,
                                          record_offset)
                self.journal.record_reject(record_offset, version, 1,
                                           invalid.reason.value)
                self._discard(1)
                return invalid

            pending = self._need_more(total, record_offset, version)
            if pending is not None:
                return pending
            continue

    def _minimum_body(self, version):
        return _MIN_BODY.get(version)

    def _header_level_error(self, version, body_length, record_offset):
        minimum = self._minimum_body(version)
        if minimum is None:
            return Disposition(Status.REJECTED,
                               record_offset=record_offset, version=version,
                               reason=Reason.UNKNOWN_VERSION,
                               detail=f"version {version} is not supported")
        if body_length < minimum:
            return Disposition(Status.REJECTED,
                               record_offset=record_offset, version=version,
                               reason=Reason.LENGTH_TOO_SMALL,
                               detail=(f"body length {body_length} < minimum "
                                       f"{minimum} for version {version}"))
        return None

    def _cap_error(self, version, body_length, record_offset):
        minimum = self._minimum_body(version)
        payload_length = body_length - minimum
        if payload_length > self._max_payload:
            return Disposition(Status.REJECTED,
                               record_offset=record_offset, version=version,
                               reason=Reason.PAYLOAD_TOO_LARGE,
                               detail=(f"payload {payload_length} exceeds "
                                       f"{self._max_payload}"))
        return None

    def _parse_record(self, total, version, body_length, record_offset):
        # Only V2 reaches this method (V1 is decoded inline on the hot path).
        # V2 needs a real stream because the Pointer re-reads the kind, which
        # seeks/tells; route it through the journaling wrapper.  The view is
        # released before returning so the caller may resize the buffer.
        frame = memoryview(self._buffer)[:total]
        body = frame[HEADER_SIZE:]
        sub = AddressingStream(bytes(body), self.journal,
                               record_offset + HEADER_SIZE)
        try:
            parsed = v2_body.parse_stream(sub, body_length=body_length)
        except construct.ChecksumError as exc:
            frame.release()
            return self._reject(record_offset, version, total,
                                Reason.CRC_MISMATCH, exc)
        except construct.ConstructError as exc:
            frame.release()
            return self._reject(record_offset, version, total,
                                Reason.V2_STRUCTURE, exc)
        frame.release()

        value = {
            "version": version,
            "record_offset": record_offset,
            "kind": parsed.kind,
            "payload": bytes(parsed.payload),
            "seq": parsed.seq,
            "crc": parsed.crc,
        }
        self.journal.record_deliver(record_offset, version, total)
        return Disposition(Status.DELIVERED, record_offset=record_offset,
                           version=version, size=total, value=value)

    def _reject(self, record_offset, version, size, reason, exc):
        self.journal.record_reject(record_offset, version, size,
                                   reason.value)
        return Disposition(Status.REJECTED, record_offset=record_offset,
                           version=version, size=size, reason=reason,
                           detail=str(exc))

    def _incomplete_eof(self):
        record_offset = self._consumed
        have = len(self._buffer)
        reason = Reason.INCOMPLETE_AT_EOF
        self.journal.record_eof(record_offset, record_offset,
                                f"{reason.value}: {have} buffered byte(s) "
                                f"never form a complete record")
        disposition = Disposition(Status.REJECTED,
                                  record_offset=record_offset,
                                  size=have, reason=reason,
                                  detail="transport ended mid-record")
        self._discard(have)
        return disposition
