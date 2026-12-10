# Copyright (C) 2006  Joe Wreschnig
#
# This program is free software; you can redistribute it and/or modify
# it under the terms of the GNU General Public License as published by
# the Free Software Foundation; either version 2 of the License, or
# (at your option) any later version.

"""Read and write Ogg bitstreams and pages.

This module reads and writes a subset of the Ogg bitstream format
version 0. It does *not* read or write Ogg Vorbis files! For that,
you should use mutagen.oggvorbis.

This implementation is based on the RFC 3533 standard found at
http://www.xiph.org/ogg/doc/rfc3533.txt.
"""

import struct
import sys
import zlib
from io import BytesIO
from typing import Type

from mutagen import FileType
from mutagen._util import cdata, resize_bytes, MutagenError, loadfile, \
    seek_end, bchr, reraise
from mutagen._file import StreamInfo
from mutagen._tags import Tags


class error(MutagenError):
    """Ogg stream parsing errors."""

    pass


_SYNC = b"OggS"
_SYNC_SIZE = len(_SYNC)
_RESYNC_CHUNK = 65536


class OggDamage(object):
    """A damaged or truncated Ogg page region in a physical carrier.

    Damage records are non-fatal events produced by :func:`iter_pages`
    and collected by :class:`OggCarrier`. A page whose header can still
    be read is attributed to its logical stream serial; pages whose
    header is gone are recorded with ``serial=None`` and the exact
    offset where parsing failed.

    Attributes:
        offset (int): byte offset where the damaged page/header started
        serial (int or None): logical stream serial from the page header
        sequence (int or None): page sequence number from the header
        reason (str): short description of the failure
        resume_offset (int or None): offset where scanning resumed
        declared_size (int or None): page size declared by header/lacing
    """

    __slots__ = ("offset", "serial", "sequence", "reason",
                 "resume_offset", "declared_size")

    def __init__(self, offset, reason, serial=None, sequence=None,
                 resume_offset=None, declared_size=None):
        self.offset = offset
        self.serial = serial
        self.sequence = sequence
        self.reason = reason
        self.resume_offset = resume_offset
        self.declared_size = declared_size

    def __repr__(self):
        return ("<OggDamage offset=0x%x serial=%r sequence=%r reason=%r "
                "resume_offset=%r>" % (
                    self.offset, self.serial, self.sequence,
                    self.reason, self.resume_offset))

    def __str__(self):
        if self.serial is None:
            who = "unattributed region"
        else:
            who = "serial 0x%08x" % (self.serial & 0xffffffff)
        sequence = "" if self.sequence is None else " page %d" % \
            self.sequence
        return "damaged Ogg page at offset 0x%x (%s%s): %s" % (
            self.offset, who, sequence, self.reason)


def _find_sync(fileobj, start):
    """Return the absolute offset of the next ``OggS`` marker at/after start.

    The carrier is scanned in fixed-size chunks with a small overlap so
    a sync word crossing a chunk boundary is still found and a large
    file is never read into memory as a whole. Returns ``None`` if no
    sync marker exists.
    """

    fileobj.seek(start)
    carry = b""
    chunk_start = start
    while True:
        chunk = fileobj.read(_RESYNC_CHUNK)
        if not chunk:
            return None
        data = carry + chunk
        index = data.find(_SYNC)
        if index != -1:
            return chunk_start - len(carry) + index
        carry = data[-(_SYNC_SIZE - 1):]
        chunk_start += len(chunk)


def _header_identity(fileobj, offset):
    """Best-effort extraction of (serial, sequence, segments) at offset."""

    try:
        fileobj.seek(offset)
        header = fileobj.read(27)
        if len(header) == 27 and header[:_SYNC_SIZE] == _SYNC:
            fields = struct.unpack("<4sBBqIIiB", header)
            return fields[4], fields[5], fields[7]
    except (OSError, struct.error):
        pass
    return None, None, None


class OggPage(object):
    """A single Ogg page (not necessarily a single encoded packet).

    A page is a header of 26 bytes, followed by the length of the
    data, followed by the data.

    The constructor is given a file-like object pointing to the start
    of an Ogg page. After the constructor is finished it is pointing
    to the start of the next page.

    Attributes:
        version (`int`): stream structure version (currently always 0)
        position (`int`): absolute stream position (default -1)
        serial (`int`): logical stream serial number (default 0)
        sequence (`int`): page sequence number within logical stream
            (default 0)
        offset (`int` or `None`): offset this page was read from (default None)
        complete (`bool`): if the last packet on this page is complete
            (default True)
        packets (list[bytes]): list of raw packet data (default [])

    Note that if 'complete' is false, the next page's 'continued'
    property must be true (so set both when constructing pages).

    If a file-like object is supplied to the constructor, the above
    attributes will be filled in based on it.
    """

    version = 0
    __type_flags = 0
    position = 0
    serial = 0
    sequence = 0
    offset = None
    complete = True

    def __init__(self, fileobj=None):
        """Raises error, IOError, EOFError"""

        self.packets = []

        if fileobj is None:
            return

        self.offset = fileobj.tell()

        header = fileobj.read(27)

        # If there is not enough data to make up the header...
        # we might be looking at trailing null bytes on the file.
        if len(header) < 27 and all(byte == 0 for byte in header):
            raise EOFError

        if len(header) == 0:
            raise EOFError

        try:
            (oggs, self.version, self.__type_flags,
             self.position, self.serial, self.sequence,
             crc, segments) = struct.unpack("<4sBBqIIiB", header)
        except struct.error:
            raise error("unable to read full header; got %r" % header)

        if oggs != b"OggS":
            raise error("read %r, expected %r, at 0x%x" % (
                oggs, b"OggS", fileobj.tell() - 27))

        if self.version != 0:
            raise error("version %r unsupported" % self.version)

        total = 0
        lacings = []
        lacing_bytes = fileobj.read(segments)
        if len(lacing_bytes) != segments:
            raise error("unable to read %r lacing bytes" % segments)
        for c in bytearray(lacing_bytes):
            total += c
            if c < 255:
                lacings.append(total)
                total = 0
        if total:
            lacings.append(total)
            self.complete = False

        self.packets = [fileobj.read(l) for l in lacings]
        if [len(p) for p in self.packets] != lacings:
            raise error("unable to read full data")

    def __eq__(self, other):
        """Two Ogg pages are the same if they write the same data."""
        try:
            return (self.write() == other.write())
        except AttributeError:
            return False

    __hash__ = object.__hash__

    def __repr__(self):
        attrs = ['version', 'position', 'serial', 'sequence', 'offset',
                 'complete', 'continued', 'first', 'last']
        values = ["%s=%r" % (attr, getattr(self, attr)) for attr in attrs]
        return "<%s %s, %d bytes in %d packets>" % (
            type(self).__name__, " ".join(values), sum(map(len, self.packets)),
            len(self.packets))

    def write(self):
        """Return a string encoding of the page header and data.

        A ValueError is raised if the data is too big to fit in a
        single page.
        """

        data = [
            struct.pack("<4sBBqIIi", b"OggS", self.version, self.__type_flags,
                        self.position, self.serial, self.sequence, 0)
        ]

        lacing_data = []
        for datum in self.packets:
            quot, rem = divmod(len(datum), 255)
            lacing_data.append(b"\xff" * quot + bchr(rem))
        lacing_data = b"".join(lacing_data)
        if not self.complete and lacing_data.endswith(b"\x00"):
            lacing_data = lacing_data[:-1]
        data.append(bchr(len(lacing_data)))
        data.append(lacing_data)
        data.extend(self.packets)
        data = b"".join(data)

        # Python's CRC is swapped relative to Ogg's needs.
        # crc32 returns uint prior to py2.6 on some platforms, so force uint
        crc = (~zlib.crc32(data.translate(cdata.bitswap), -1)) & 0xffffffff
        # Although we're using to_uint_be, this actually makes the CRC
        # a proper le integer, since Python's CRC is byteswapped.
        crc = cdata.to_uint_be(crc).translate(cdata.bitswap)
        data = data[:22] + crc + data[26:]
        return data

    @property
    def size(self) -> int:
        """Total frame size."""

        size = 27  # Initial header size
        for datum in self.packets:
            quot, rem = divmod(len(datum), 255)
            size += quot + 1
        if not self.complete and rem == 0:
            # Packet contains a multiple of 255 bytes and is not
            # terminated, so we don't have a \x00 at the end.
            size -= 1
        size += sum(map(len, self.packets))
        return size

    def __set_flag(self, bit, val):
        mask = 1 << bit
        if val:
            self.__type_flags |= mask
        else:
            self.__type_flags &= ~mask

    continued = property(
        lambda self: cdata.test_bit(self.__type_flags, 0),
        lambda self, v: self.__set_flag(0, v),
        doc="The first packet is continued from the previous page.")

    first = property(
        lambda self: cdata.test_bit(self.__type_flags, 1),
        lambda self, v: self.__set_flag(1, v),
        doc="This is the first page of a logical bitstream.")

    last = property(
        lambda self: cdata.test_bit(self.__type_flags, 2),
        lambda self, v: self.__set_flag(2, v),
        doc="This is the last page of a logical bitstream.")

    @staticmethod
    def renumber(fileobj, serial, start):
        """Renumber pages belonging to a specified logical stream.

        fileobj must be opened with mode r+b or w+b.

        Starting at page number 'start', renumber all pages belonging
        to logical stream 'serial'. Other pages will be ignored.

        fileobj must point to the start of a valid Ogg page; any
        occurring after it and part of the specified logical stream
        will be numbered. No adjustment will be made to the data in
        the pages nor the granule position; only the page number, and
        so also the CRC.

        If an error occurs (e.g. non-Ogg data is found), fileobj will
        be left pointing to the place in the stream the error occurred,
        but the invalid data will be left intact (since this function
        does not change the total file size).
        """

        number = start
        while True:
            try:
                page = OggPage(fileobj)
            except EOFError:
                break
            else:
                if page.serial != serial:
                    # Wrong stream, skip this page.
                    continue
                # Changing the number can't change the page size,
                # so seeking back based on the current size is safe.
                fileobj.seek(-page.size, 1)
            page.sequence = number
            fileobj.write(page.write())
            fileobj.seek(page.offset + page.size, 0)
            number += 1

    @staticmethod
    def to_packets(pages, strict=False):
        """Construct a list of packet data from a list of Ogg pages.

        If strict is true, the first page must start a new packet,
        and the last page must end the last packet.
        """

        serial = pages[0].serial
        sequence = pages[0].sequence
        packets = []

        if strict:
            if pages[0].continued:
                raise ValueError("first packet is continued")
            if not pages[-1].complete:
                raise ValueError("last packet does not complete")
        elif pages and pages[0].continued:
            packets.append([b""])

        for page in pages:
            if serial != page.serial:
                raise ValueError("invalid serial number in %r" % page)
            elif sequence != page.sequence:
                raise ValueError("bad sequence number in %r" % page)
            else:
                sequence += 1

            if page.packets:
                if page.continued:
                    packets[-1].append(page.packets[0])
                else:
                    packets.append([page.packets[0]])
                packets.extend([p] for p in page.packets[1:])

        return [b"".join(p) for p in packets]

    @classmethod
    def _from_packets_try_preserve(cls, packets, old_pages):
        """Like from_packets but in case the size and number of the packets
        is the same as in the given pages the layout of the pages will
        be copied (the page size and number will match).

        If the packets don't match this behaves like::

            OggPage.from_packets(packets, sequence=old_pages[0].sequence)
        """

        old_packets = cls.to_packets(old_pages)

        if [len(p) for p in packets] != [len(p) for p in old_packets]:
            # doesn't match, fall back
            return cls.from_packets(packets, old_pages[0].sequence)

        new_data = b"".join(packets)
        new_pages = []
        for old in old_pages:
            new = OggPage()
            new.sequence = old.sequence
            new.complete = old.complete
            new.continued = old.continued
            new.position = old.position
            for p in old.packets:
                data, new_data = new_data[:len(p)], new_data[len(p):]
                new.packets.append(data)
            new_pages.append(new)
        assert not new_data

        return new_pages

    @staticmethod
    def from_packets(packets, sequence=0, default_size=4096,
                     wiggle_room=2048):
        """Construct a list of Ogg pages from a list of packet data.

        The algorithm will generate pages of approximately
        default_size in size (rounded down to the nearest multiple of
        255). However, it will also allow pages to increase to
        approximately default_size + wiggle_room if allowing the
        wiggle room would finish a packet (only one packet will be
        finished in this way per page; if the next packet would fit
        into the wiggle room, it still starts on a new page).

        This method reduces packet fragmentation when packet sizes are
        slightly larger than the default page size, while still
        ensuring most pages are of the average size.

        Pages are numbered started at 'sequence'; other information is
        uninitialized.
        """

        chunk_size = (default_size // 255) * 255

        pages = []

        page = OggPage()
        page.sequence = sequence

        for packet in packets:
            page.packets.append(b"")
            while packet:
                data, packet = packet[:chunk_size], packet[chunk_size:]
                if page.size < default_size and len(page.packets) < 255:
                    page.packets[-1] += data
                else:
                    # If we've put any packet data into this page yet,
                    # we need to mark it incomplete. However, we can
                    # also have just started this packet on an already
                    # full page, in which case, just start the new
                    # page with this packet.
                    if page.packets[-1]:
                        page.complete = False
                        if len(page.packets) == 1:
                            page.position = -1
                    else:
                        page.packets.pop(-1)
                    pages.append(page)
                    page = OggPage()
                    page.continued = not pages[-1].complete
                    page.sequence = pages[-1].sequence + 1
                    page.packets.append(data)

                if len(packet) < wiggle_room:
                    page.packets[-1] += packet
                    packet = b""

        if page.packets:
            pages.append(page)

        return pages

    @classmethod
    def replace(cls, fileobj, old_pages, new_pages):
        """Replace old_pages with new_pages within fileobj.

        old_pages must have come from reading fileobj originally.
        new_pages are assumed to have the 'same' data as old_pages,
        and so the serial and sequence numbers will be copied, as will
        the flags for the first and last pages.

        fileobj will be resized and pages renumbered as necessary. As
        such, it must be opened r+b or w+b.
        """

        if not len(old_pages) or not len(new_pages):
            raise ValueError("empty pages list not allowed")

        # Number the new pages starting from the first old page.
        first = old_pages[0].sequence
        for page, seq in zip(new_pages,
                             range(first, first + len(new_pages))):
            page.sequence = seq
            page.serial = old_pages[0].serial

        new_pages[0].first = old_pages[0].first
        new_pages[0].last = old_pages[0].last
        new_pages[0].continued = old_pages[0].continued

        new_pages[-1].first = old_pages[-1].first
        new_pages[-1].last = old_pages[-1].last
        new_pages[-1].complete = old_pages[-1].complete
        if not new_pages[-1].complete and len(new_pages[-1].packets) == 1:
            new_pages[-1].position = -1

        new_data = [cls.write(p) for p in new_pages]

        # Add dummy data or merge the remaining data together so multiple
        # new pages replace an old one
        pages_diff = len(old_pages) - len(new_data)
        if pages_diff > 0:
            new_data.extend([b""] * pages_diff)
        elif pages_diff < 0:
            new_data[pages_diff - 1:] = [b"".join(new_data[pages_diff - 1:])]

        # Replace pages one by one. If the sizes match no resize happens.
        offset_adjust = 0
        new_data_end = None
        assert len(old_pages) == len(new_data)
        for old_page, data in zip(old_pages, new_data):
            offset = old_page.offset + offset_adjust
            data_size = len(data)
            resize_bytes(fileobj, old_page.size, data_size, offset)
            fileobj.seek(offset, 0)
            fileobj.write(data)
            new_data_end = offset + data_size
            offset_adjust += (data_size - old_page.size)

        # Finally, if there's any discrepancy in length, we need to
        # renumber the pages for the logical stream.
        if len(old_pages) != len(new_pages):
            fileobj.seek(new_data_end, 0)
            serial = new_pages[-1].serial
            sequence = new_pages[-1].sequence + 1
            cls.renumber(fileobj, serial, sequence)

    @staticmethod
    def find_last(fileobj, serial, finishing=False):
        """Find the last page of the stream 'serial'.

        If the file is not multiplexed this function is fast. If it is,
        it must read the whole the stream.

        This finds the last page in the actual file object, or the last
        page in the stream (with eos set), whichever comes first.

        If finishing is True it returns the last page which contains a packet
        finishing on it. If there exist pages but none with finishing packets
        returns None.

        Returns None in case no page with the serial exists.
        Raises error in case this isn't a valid ogg stream.
        Raises IOError.
        """

        # For non-muxed streams, look at the last page.
        seek_end(fileobj, 256 * 256)

        data = fileobj.read()
        try:
            index = data.rindex(b"OggS")
        except ValueError:
            raise error("unable to find final Ogg header")
        bytesobj = BytesIO(data[index:])

        def is_valid(page):
            return not finishing or page.position != -1

        best_page = None
        try:
            page = OggPage(bytesobj)
        except error:
            pass
        else:
            if page.serial == serial and is_valid(page):
                if page.last:
                    return page
                else:
                    best_page = page
            else:
                best_page = None

        # The stream is muxed, so use the slow way. The resilient page
        # walk skips damaged page regions and resynchronizes, so a bad
        # page of another serial (or of this one) cannot hide the last
        # valid page of the requested stream.
        fileobj.seek(0)
        best_page = None
        for event in iter_pages(fileobj):
            if isinstance(event, OggDamage):
                continue
            page = event
            if page.serial == serial:
                if is_valid(page):
                    best_page = page
                if page.last:
                    break
        return best_page


def iter_pages(fileobj):
    """Iterate over every page of a physical Ogg carrier.

    Yields :class:`OggPage` objects for pages that parse completely and
    :class:`OggDamage` records for page regions that are truncated,
    corrupt or out of framing. A damaged page is attributed to its
    logical stream serial whenever its header is readable, and the
    walk then resynchronizes at the next ``OggS`` marker.

    Unlike a plain ``OggPage(fileobj)`` loop this never stops the whole
    carrier because one logical stream has a bad last page or reaches
    its end: pages of other interleaved logical streams are still
    reached. The scan is streaming (only one page is held at a time),
    so its memory use stays bounded regardless of carrier size.

    A consumer that only wants valid pages can filter with
    ``isinstance(event, OggPage)``.
    """

    # ``cursor`` tracks the offset of the next page header so the hot
    # path does not need an extra tell() per page; the file object is
    # always positioned at ``cursor`` at the top of the loop.
    cursor = fileobj.tell()

    while True:
        start = cursor

        try:
            page = OggPage(fileobj)
        except EOFError:
            # Clean end of file, possibly after zero padding.
            return
        except error as exc:
            serial, sequence, _segments = _header_identity(fileobj, start)
            if serial is None:
                # A run of NUL bytes is conventional padding (for
                # example preallocated recording space), not a damaged
                # page: skip it and resync at the next marker.
                fileobj.seek(start)
                prefix = fileobj.read(27)
                if prefix and all(byte == 0 for byte in prefix):
                    resume = _find_sync(fileobj, start + len(prefix))
                    if resume is None:
                        return
                    fileobj.seek(resume)
                    cursor = resume
                    continue
            damage = OggDamage(
                start, str(exc), serial=serial, sequence=sequence)
            resume = _find_sync(fileobj, start + _SYNC_SIZE)
            damage.resume_offset = resume
            yield damage
            if resume is None:
                return
            fileobj.seek(resume)
            cursor = resume
            continue

        # OggPage consumes exactly the wire length declared by the
        # header/lacing and leaves the file object at the next page
        # boundary. Peek at the next sync word by reading four bytes
        # and moving back by exactly the amount read; this keeps the
        # common healthy path down to a single extra read/seek pair.
        # A mismatch means this page is truncated and its declared
        # length ran into following bytes (a common result of cutting
        # one stream's last page out of an interleaved carrier).
        probe = fileobj.read(_SYNC_SIZE)
        if probe:
            fileobj.seek(-len(probe), 1)
        cursor = page.offset + page.size

        if probe == _SYNC or len(probe) == 0:
            yield page
            continue

        if len(probe) < _SYNC_SIZE and (
                _SYNC.startswith(probe) or not probe.strip(b"\x00")):
            # A partial sync or NUL padding at EOF; the next loop
            # iteration handles the truncated header / clean padding.
            yield page
            continue

        end = fileobj.tell()
        resume = _find_sync(fileobj, start + _SYNC_SIZE)
        if resume is not None and resume < end:
            # A sync marker occurs inside the parsed page's declared
            # span: the parsed page swallowed the real next page. It is
            # the damaged page itself; attribute it to its header serial
            # and resume at the inner sync so the following stream's
            # pages are not lost.
            damage = OggDamage(
                start,
                "page length overruns the next OggS boundary; the page "
                "is truncated or corrupt",
                serial=page.serial, sequence=page.sequence,
                resume_offset=resume, declared_size=end - start)
            yield damage
            fileobj.seek(resume)
            cursor = resume
            continue

        # The parsed page is well formed; the bytes between its end and
        # the next sync (or EOF) are a damaged/garbage region.
        yield page
        if resume is None:
            yield OggDamage(
                end, "trailing data is not a valid Ogg page")
            return
        yield OggDamage(
            end, "invalid Ogg page framing; resynchronized at next OggS",
            resume_offset=resume)
        fileobj.seek(resume)
        cursor = resume


class OggStreamRecord(StreamInfo):
    """Summary information for one logical stream in an Ogg carrier.

    Attributes:
        kind (str or None): container/codec family detected from the
            identification packet, e.g. ``"vorbis"``, ``"oggflac"``,
            ``"opus"``, ``"speex"`` or ``"theora"``
        serial (int): logical stream serial number
        sample_rate (int): sample rate in Hz when known
        channels (int): channel count when known
        length (float): length in seconds when derivable
        bitrate (int): nominal bitrate in bits per second when known
    """

    length = 0.0
    channels = 0
    bitrate = 0
    sample_rate = 0

    def __init__(self, kind, serial, sample_rate=0, channels=0,
                 length=0.0, bitrate=0):
        self.kind = kind
        self.serial = serial
        self.sample_rate = sample_rate
        self.channels = channels
        self.length = length
        self.bitrate = bitrate

    def pprint(self):
        kind = self.kind or "ogg"
        parts = [u"Ogg %s stream serial 0x%08x" % (
            kind, self.serial & 0xffffffff)]
        if self.length:
            parts.append(u"%.2f seconds" % self.length)
        if self.sample_rate:
            parts.append(u"%d Hz" % self.sample_rate)
        if self.channels:
            parts.append(u"%d channel(s)" % self.channels)
        if self.bitrate:
            parts.append(u"%d bps" % self.bitrate)
        return u", ".join(parts)


class OggLogicalStream(object):
    """One logical Ogg bitstream (identified by its serial) in a carrier.

    The record keeps every successfully parsed page belonging to the
    serial (so packet data and tags can be reassembled), a summary of
    its framing state and the damage records attributed to it. Results
    are keyed by serial and therefore independent of the physical page
    order or the order in which streams are inspected.

    Attributes:
        serial (int): logical stream serial
        pages (list[OggPage]): valid pages of this serial in physical order
        damages (list[OggDamage]): damage records attributed to this serial
        tags: parsed Vorbis-style comment dict (with gain tags) or None
        info (OggStreamRecord or None): stream summary when identifiable
        kind (str or None): detected stream family
        bos (bool): a BOS (first) page was seen
        eos (bool): an EOS (last) page was seen on a valid page
        complete (bool): the stream looks complete (EOS and no attributed
            damage or sequence gap)
        page_count (int): number of valid pages
        sequence_gaps (int): number of sequence discontinuities among pages
        max_position (int): largest non--1 granule position seen
        first_offset (int or None): offset of the first valid page
        last_offset (int or None): offset of the last valid page
        metadata_error (str or None): error while parsing header/tags
    """

    def __init__(self, serial):
        self.serial = serial
        self.pages = []
        self.damages = []
        self.tags = None
        self.info = None
        self.kind = None
        self.bos = False
        self.eos = False
        self.complete = False
        self.page_count = 0
        self.sequence_gaps = 0
        self.sequence_start = None
        self.max_position = -1
        self.first_offset = None
        self.last_offset = None
        self.metadata_error = None
        self._next_sequence = None

    def __iter__(self):
        return iter(self.pages)

    def packets(self, strict=False):
        """Return the reassembled packets of this stream's valid pages."""

        return OggPage.to_packets(self.pages, strict=strict)

    def pprint(self):
        lines = [self.info.pprint() if self.info is not None
                 else u"Ogg stream serial 0x%08x" % (self.serial & 0xffffffff)]
        if self.tags is not None:
            tag_text = self.tags.pprint()
            if tag_text:
                lines.append(tag_text)
        for damage in self.damages:
            lines.append(u"! " + str(damage))
        return u"\n".join(lines)


def _collect_comment_pages(pages):
    """Collect the header/comment page group after the identification page.

    Mirrors the completion rule used by the Ogg Vorbis/FLAC/Opus/Speex
    tag readers: keep serial pages until one is complete or carries
    multiple packets.
    """

    group = []
    for page in pages[1:]:
        group.append(page)
        if page.complete or len(page.packets) > 1:
            break
    return group


def _parse_stream_metadata(stream):
    """Best-effort parsing of identification and comment packets.

    Metadata lives in the first pages of each logical stream, before any
    tail damage, so a truncated last page never prevents tag recovery.
    Failures are recorded on the stream instead of aborting the carrier.
    """

    pages = stream.pages
    if not pages or not pages[0].packets:
        return

    first_packet = pages[0].packets[0]

    try:
        if first_packet.startswith(b"\x01vorbis") and len(first_packet) >= 28:
            stream.kind = "vorbis"
            channels, sample_rate, _max_br, nominal_br, _min_br = \
                struct.unpack("<BI3i", first_packet[11:28])
            rate = sample_rate or 0
            length = (stream.max_position / float(rate)) if rate and \
                stream.max_position >= 0 else 0.0
            stream.info = OggStreamRecord(
                "Vorbis", stream.serial, sample_rate, channels, length,
                max(0, nominal_br))
            comment_pages = _collect_comment_pages(pages)
            if comment_pages:
                data = OggPage.to_packets(comment_pages)[0]
                if data.startswith(b"\x03vorbis"):
                    from mutagen._vorbis import VCommentDict
                    stream.tags = VCommentDict(data[7:])

        elif first_packet.startswith(b"\x7FFLAC") and len(first_packet) >= 17:
            stream.kind = "oggflac"
            major, minor, _header_len, flac_marker = struct.unpack(
                ">BBH4s", first_packet[5:13])
            sample_rate = channels = total_samples = 0
            if flac_marker == b"fLaC" and (major, minor) == (1, 0):
                try:
                    from mutagen.flac import StreamInfo as FLACStreamInfo
                    flac_info = FLACStreamInfo(BytesIO(first_packet[17:]))
                    sample_rate = flac_info.sample_rate
                    channels = flac_info.channels
                    total_samples = flac_info.total_samples
                except Exception:
                    pass
            if total_samples:
                length = total_samples / float(sample_rate) if sample_rate else 0.0
            elif sample_rate and stream.max_position >= 0:
                length = stream.max_position / float(sample_rate)
            else:
                length = 0.0
            stream.info = OggStreamRecord(
                "Ogg FLAC", stream.serial, sample_rate, channels, length)
            comment_pages = _collect_comment_pages(pages)
            if comment_pages:
                data = OggPage.to_packets(comment_pages)[0]
                if len(data) > 4:
                    from mutagen._vorbis import VCommentDict
                    stream.tags = VCommentDict(
                        BytesIO(data[4:]), framing=False)

        elif first_packet.startswith(b"OpusHead") and len(first_packet) >= 19:
            stream.kind = "opus"
            version, channels, pre_skip, sample_rate, _gain, _map = \
                struct.unpack("<BBHIhB", first_packet[8:19])
            rate = 48000
            if stream.max_position >= pre_skip:
                length = (stream.max_position - pre_skip) / float(rate)
            else:
                length = 0.0
            stream.info = OggStreamRecord(
                "Opus", stream.serial, sample_rate or rate, channels, length)
            for index, page in enumerate(pages[1:], start=1):
                if page.packets and page.packets[0].startswith(b"OpusTags"):
                    group = [page]
                    for later in pages[index + 1:]:
                        group.append(later)
                        if later.complete or len(later.packets) > 1:
                            break
                    data = OggPage.to_packets(group)[0]
                    from mutagen._vorbis import VCommentDict
                    stream.tags = VCommentDict(data[8:], framing=False)
                    break

        elif first_packet.startswith(b"Speex   "):
            stream.kind = "speex"
            sample_rate = cdata.uint_le(first_packet[36:40])
            channels = cdata.uint_le(first_packet[48:52])
            length = (stream.max_position / float(sample_rate)) \
                if sample_rate and stream.max_position >= 0 else 0.0
            stream.info = OggStreamRecord(
                "Speex", stream.serial, sample_rate, channels, length)
            comment_pages = _collect_comment_pages(pages)
            if comment_pages:
                data = OggPage.to_packets(comment_pages)[0]
                from mutagen._vorbis import VCommentDict
                stream.tags = VCommentDict(data, framing=False)

        elif first_packet.startswith(b"\x80theora"):
            stream.kind = "theora"
            stream.info = OggStreamRecord("Theora", stream.serial)
            comment_pages = _collect_comment_pages(pages)
            if comment_pages:
                data = OggPage.to_packets(comment_pages)[0]
                if data.startswith(b"\x81theora"):
                    from mutagen._vorbis import VCommentDict
                    stream.tags = VCommentDict(data[7:], framing=False)
    except (MutagenError, ValueError, struct.error, IndexError) as exc:
        stream.metadata_error = str(exc)
        stream.tags = None

    stream.complete = bool(
        stream.eos and not stream.damages and stream.sequence_gaps == 0)


class OggCarrier(object):
    """All logical streams multiplexed in one physical Ogg carrier.

    Scan a file path or binary file object once. Pages are grouped by
    serial into :class:`OggLogicalStream` records; every unreadable
    page region becomes an :class:`OggDamage` with attribution and the
    scan continues to the physical end. The result for each serial is
    independent of interleaving order and of the order streams are
    looked up.

    Args:
        filething: a file path, path-like object, or binary file object
            positioned at the start of the carrier
    """

    def __init__(self, filething):
        if hasattr(filething, "read"):
            self._fileobj = filething
            self._owns_fileobj = False
        else:
            self._fileobj = open(filething, "rb")
            self._owns_fileobj = True

        self.streams = {}
        self.damages = []
        try:
            self._scan()
        finally:
            if self._owns_fileobj:
                self._fileobj.close()

    def _get_stream(self, serial):
        stream = self.streams.get(serial)
        if stream is None:
            stream = OggLogicalStream(serial)
            self.streams[serial] = stream
        return stream

    def _scan(self):
        for event in iter_pages(self._fileobj):
            if isinstance(event, OggDamage):
                self.damages.append(event)
                if event.serial is not None:
                    self._get_stream(event.serial).damages.append(event)
                continue

            page = event
            stream = self._get_stream(page.serial)
            stream.pages.append(page)
            stream.page_count += 1

            if stream.first_offset is None:
                stream.first_offset = page.offset
                stream.sequence_start = page.sequence
            stream.last_offset = page.offset

            if stream._next_sequence is None:
                stream._next_sequence = page.sequence + 1
            elif page.sequence != stream._next_sequence:
                stream.sequence_gaps += 1
                stream._next_sequence = page.sequence + 1
            else:
                stream._next_sequence += 1

            if page.first:
                stream.bos = True
            if page.last:
                stream.eos = True
            if page.position != -1 and page.position > stream.max_position:
                stream.max_position = page.position

        for stream in self.streams.values():
            _parse_stream_metadata(stream)

    @property
    def serials(self):
        """Serial numbers in order of first page appearance."""

        return list(self.streams.keys())

    def get(self, serial):
        """Return the :class:`OggLogicalStream` for ``serial`` or None."""

        return self.streams.get(serial)

    def __getitem__(self, serial):
        return self.streams[serial]

    def __contains__(self, serial):
        return serial in self.streams

    def __iter__(self):
        return iter(self.streams.values())

    def __len__(self):
        return len(self.streams)

    def pprint(self):
        blocks = []
        for stream in self.streams.values():
            blocks.append(stream.pprint())
        for damage in self.damages:
            if damage.serial is None:
                blocks.append(u"! " + str(damage))
        return u"\n\n".join(blocks)


class OggFileType(FileType):
    """OggFileType(filething)

    An generic Ogg file.

    Arguments:
        filething (filething)
    """

    _Info: Type[StreamInfo]
    _Tags: Type[Tags]
    _Error: Type[error]
    _mimes = ["application/ogg", "application/x-ogg"]

    @loadfile()
    def load(self, filething, serial=None):
        """load(filething)

        Load file information from a filename.

        Args:
            filething (filething)
            serial (int or None): when given, select the logical stream
                with this serial number in a multiplexed carrier instead
                of the first stream of this format

        Raises:
            mutagen.MutagenError
        """

        fileobj = filething.fileobj

        try:
            info_kwargs = {}
            if serial is not None:
                info_kwargs["serial"] = serial
            self.info = self._Info(fileobj, **info_kwargs)
            self.tags = self._Tags(fileobj, self.info)
            self.info._post_tags(fileobj)
        except (error, IOError) as e:
            reraise(self._Error, e, sys.exc_info()[2])
        except EOFError:
            raise self._Error("no appropriate stream found")

    @loadfile(writable=True)
    def delete(self, filething=None):
        """delete(filething=None)

        Remove tags from a file.

        If no filename is given, the one most recently loaded is used.

        Args:
            filething (filething)
        Raises:
            mutagen.MutagenError
        """

        fileobj = filething.fileobj

        self.tags.clear()
        # TODO: we should delegate the deletion to the subclass and not through
        # _inject.
        try:
            try:
                self.tags._inject(fileobj, lambda x: 0)
            except error as e:
                reraise(self._Error, e, sys.exc_info()[2])
            except EOFError:
                raise self._Error("no appropriate stream found")
        except IOError as e:
            reraise(self._Error, e, sys.exc_info()[2])

    def add_tags(self):
        raise self._Error

    @loadfile(writable=True)
    def save(self, filething=None, padding=None):
        """save(filething=None, padding=None)

        Save a tag to a file.

        If no filename is given, the one most recently loaded is used.

        Args:
            filething (filething)
            padding (:obj:`mutagen.PaddingFunction`)
        Raises:
            mutagen.MutagenError
        """

        try:
            self.tags._inject(filething.fileobj, padding)
        except (IOError, error) as e:
            reraise(self._Error, e, sys.exc_info()[2])
        except EOFError:
            raise self._Error("no appropriate stream found")
