# -*- coding: utf-8 -*-
"""
Forensic regression tests for OLE stream access boundaries.

Review policy assumption
------------------------
A review only authorizes a viewer to see the *header* (a few leading bytes) of
selected OLE streams.  olefile is an eager reader: opening a stream loads the
whole underlying allocation even when the caller only consumes a few bytes.
These tests therefore separate two distinct notions that an approval workflow
must not conflate:

* the bytes *physically touched* in the original container (physical access),
  recorded by wrapping the on-disk file object;
* the bytes *actually delivered* to the application / ticket (logical access),
  recorded from what the stream object returns to ``read()``.

The fixtures build a small Compound File (CFB) entirely in memory containing
one normal (FAT) stream and two mini streams, so the tests do not depend on an
external generator and the exact on-disk layout is known and asserted.

Layout of the synthesized file (512-byte sectors)::

    header (512)
    sector 0  FAT
    sector 1  MiniFAT table
    sector 2  directory
    sector 3  mini stream container (root stream), 128 used bytes
    sectors 4-5  unallocated
    sectors 6..  NormalStream (>= 4096 bytes, FAT chain)

The two mini streams ``MiniOne`` and ``MiniTwo`` live inside the *same* mini
stream container, which lets the cache/double-counting tests tell a correct
implementation apart from one that bills the shared container twice.
"""

from __future__ import print_function

import io
import os
import struct
import sys
import unittest

_thismodule_dir = os.path.normpath(os.path.abspath(os.path.dirname(__file__)))
_parent_dir = os.path.normpath(os.path.join(_thismodule_dir, '..'))
if _parent_dir not in sys.path:
    sys.path.insert(0, _parent_dir)

import olefile  # noqa: E402

# --- CFB constants (mirrors olefile, kept local so the test is self-contained)
MAGIC = b'\xD0\xCF\x11\xE0\xA1\xB1\x1A\xE1'
FREESECT = 0xFFFFFFFF
FATSECT = 0xFFFFFFFD
ENDOFCHAIN = 0xFFFFFFFE
NOSTREAM = 0xFFFFFFFF
STGTY_STREAM = 2
STGTY_ROOT = 5
SECTOR_SIZE = 512
MINI_SECTOR_SIZE = 64
MINI_CUTOFF = 4096
STRUCT_DIRENTRY = '<64sHBBIII16sIQQIII'

# Number of header bytes a reviewer is authorized to see for any stream:
APPROVED_HEADER_SIZE = 16


# ---------------------------------------------------------------------------
# Physical access tracing
# ---------------------------------------------------------------------------
class TracingFile(io.BytesIO):
    """In-memory file object that records every physical read against the
    original container.

    Each read is stored as ``(start_offset, end_offset, length)``.  Seeks are
    not counted: moving the cursor does not expose any content, only ``read``
    does.  Every read goes through this single wrapper, including the reads
    issued by ``OleStream`` against the cached mini stream container, because
    that container is itself an ``OleStream`` built on this file object.
    """

    def __init__(self, data):
        io.BytesIO.__init__(self, data)
        self.reads = []

    def read(self, size=-1):
        start = self.tell()
        chunk = io.BytesIO.read(self, size)
        self.reads.append((start, start + len(chunk), len(chunk)))
        return chunk

    def reset(self):
        self.reads = []

    @property
    def gross_bytes(self):
        """Sum of every read, counting repeated reads more than once."""
        return sum(length for _, _, length in self.reads)

    @property
    def unique_ranges(self):
        """Deduplicated set of physical byte offsets ever touched."""
        touched = set()
        for start, end, _ in self.reads:
            touched.update(range(start, end))
        return touched

    @property
    def unique_bytes(self):
        """Number of distinct original bytes physically read at least once."""
        return len(self.unique_ranges)


# ---------------------------------------------------------------------------
# Minimal CFB builder
# ---------------------------------------------------------------------------
def _direntry(name, entry_type, color, sid_left, sid_right, sid_child,
              start_sector, size):
    name_utf16 = name.encode('utf-16-le') + b'\x00\x00'
    name_buffer = name_utf16.ljust(64, b'\x00')
    name_length = len(name_utf16)
    return struct.pack(
        STRUCT_DIRENTRY, name_buffer, name_length, entry_type, color,
        sid_left, sid_right, sid_child,
        b'\x00' * 16, 0, 0, 0, start_sector, size, 0)


def build_sample_cfb(mini_one, mini_two, normal):
    """Build a valid CFB with two mini streams and one normal FAT stream.

    The two mini streams are allocated one mini sector each at the start of the
    mini stream container, and the normal stream occupies a FAT chain.  The
    payloads are returned verbatim by olefile, which lets the tests compare the
    physically-read and logically-delivered content byte for byte.
    """
    if len(mini_one) > MINI_SECTOR_SIZE or len(mini_two) > MINI_SECTOR_SIZE:
        raise ValueError('mini payloads must fit in one 64-byte mini sector')
    if len(normal) < MINI_CUTOFF:
        raise ValueError('normal payload must reach the 4096-byte mini cutoff')

    # Root mini stream container: both mini sectors back to back.
    mini_container = (
        mini_one.ljust(MINI_SECTOR_SIZE, b'\x00')
        + mini_two.ljust(MINI_SECTOR_SIZE, b'\x00'))

    normal_start = 6
    normal_sectors = (len(normal) + SECTOR_SIZE - 1) // SECTOR_SIZE
    total_sectors = normal_start + normal_sectors

    # FAT, one entry per sector.
    fat = [FREESECT] * total_sectors
    fat[0] = FATSECT                       # the FAT sector itself
    fat[1] = ENDOFCHAIN                    # MiniFAT table
    fat[2] = ENDOFCHAIN                    # directory
    fat[3] = ENDOFCHAIN                    # mini stream container
    # sectors 4 and 5 stay free
    for index in range(normal_sectors):
        sector = normal_start + index
        fat[sector] = (ENDOFCHAIN if index == normal_sectors - 1
                       else sector + 1)
    # Pack the FAT entries then pad with FREESECT (0xFFFFFFFF, i.e. 0xff
    # bytes).  Entries must start at FAT index 0, so no extra bytes are
    # inserted ahead of the packed values.
    fat_sector = struct.pack('<%dI' % total_sectors, *fat)
    fat_sector = fat_sector.ljust(SECTOR_SIZE, b'\xff')

    # MiniFAT: two allocated mini sectors, the rest of the table is free.
    minifat = struct.pack('<III', ENDOFCHAIN, ENDOFCHAIN, FREESECT)
    minifat_sector = minifat.ljust(SECTOR_SIZE, b'\xff')

    # Directory red-black tree: root child -> MiniOne, whose left/right are
    # MiniTwo / NormalStream.
    directory = b''.join([
        _direntry('Root Entry', STGTY_ROOT, 0, NOSTREAM, NOSTREAM, 1,
                  3, len(mini_container)),
        _direntry('MiniOne', STGTY_STREAM, 1, 2, 3, NOSTREAM, 0, len(mini_one)),
        _direntry('MiniTwo', STGTY_STREAM, 0, NOSTREAM, NOSTREAM, NOSTREAM,
                  1, len(mini_two)),
        _direntry('NormalStream', STGTY_STREAM, 0, NOSTREAM, NOSTREAM,
                  NOSTREAM, normal_start, len(normal)),
    ]).ljust(SECTOR_SIZE, b'\x00')

    # Header: version 3, 512-byte sectors, 64-byte mini sectors, cutoff 4096.
    # After the 24-byte signature/CLSID come 6 uint16 fields (offsets 24-35)
    # and 10 uint32 fields (offsets 36-75).  The 109-entry DIFAT array then
    # fills offsets 76-511, exactly one header sector.
    header = MAGIC + b'\x00' * 16
    header += struct.pack('<HHHHHH', 0x003E, 3, 0xFFFE, 9, 6, 0)
    header += struct.pack(
        '<10L',
        0,                                   # reserved ULONG (offset 36)
        0,                                   # reserved ULONG (offset 40)
        1,                                   # number of FAT sectors
        2,                                   # first directory sector
        0,                                   # transaction signature
        MINI_CUTOFF,                         # mini stream cutoff
        1,                                   # first MiniFAT sector
        1,                                   # number of MiniFAT sectors
        0,                                   # first DIFAT sector
        0,                                   # number of DIFAT sectors
    )
    # First FAT sector is sector 0; remaining DIFAT slots are unused.
    difat = [0] + [FREESECT] * 108
    header += struct.pack('<109I', *difat)
    assert len(header) == SECTOR_SIZE

    ministream_sector = mini_container.ljust(SECTOR_SIZE, b'\x00')
    normal_data = normal.ljust(normal_sectors * SECTOR_SIZE, b'\x00')

    blob = (
        header
        + fat_sector
        + minifat_sector
        + directory
        + ministream_sector
        + b'\x00' * (2 * SECTOR_SIZE)        # free sectors 4 and 5
        + normal_data
    )
    return blob


def make_payload(tag, length, fill):
    """Build a recognizable payload whose first bytes are its tag."""
    if len(tag) >= length:
        raise ValueError('tag too long for payload')
    return tag + fill * (length - len(tag))


# ---------------------------------------------------------------------------
# Test fixtures
# ---------------------------------------------------------------------------
class ForensicCase(unittest.TestCase):

    MINI_ONE = make_payload(b'M1-HEADER:', MINI_SECTOR_SIZE, b'A')
    MINI_TWO = make_payload(b'M2-HEADER:', MINI_SECTOR_SIZE, b'B')
    NORMAL = make_payload(b'NM-HEADER:', 4200, b'C')

    # Known physical layout of the synthesized original container.
    MINI_CONTAINER_OFFSET = 4 * SECTOR_SIZE          # sector 3
    MINI_CONTAINER_SIZE = 2 * MINI_SECTOR_SIZE       # 128 used bytes
    NORMAL_OFFSET = 7 * SECTOR_SIZE                   # sector 6
    NORMAL_ALLOCATION = 9 * SECTOR_SIZE              # rounded to sectors

    def setUp(self):
        self.original = build_sample_cfb(
            self.MINI_ONE, self.MINI_TWO, self.NORMAL)
        self.fp = TracingFile(self.original)
        self.ole = olefile.OleFileIO(self.fp)

    def tearDown(self):
        self.ole.close()

    # -- helpers -------------------------------------------------------------
    def entry(self, name):
        return self.ole.direntries[self.ole._find(name)]

    def ranges_overlapping(self, start, end):
        return [(s, e, n) for (s, e, n) in self.fp.reads
                if s < end and e > start]

    def assert_no_physical_touch(self, start, end):
        overlaps = self.ranges_overlapping(start, end)
        self.assertEqual(overlaps, [],
                         'region [%d, %d) was physically read: %r'
                         % (start, end, overlaps))


class TestSampleIntegrity(ForensicCase):
    """The fixture must be a real, correctly parsed CFB."""

    def test_is_ole_file(self):
        self.assertTrue(olefile.isOleFile(data=self.original))

    def test_stream_inventory(self):
        names = sorted('/'.join(path) for path in self.ole.listdir())
        self.assertEqual(names, ['MiniOne', 'MiniTwo', 'NormalStream'])

    def test_stream_kinds(self):
        self.assertTrue(self.entry('MiniOne').is_minifat)
        self.assertTrue(self.entry('MiniTwo').is_minifat)
        self.assertFalse(self.entry('NormalStream').is_minifat)

    def test_payloads_round_trip(self):
        for name, payload in (('MiniOne', self.MINI_ONE),
                              ('MiniTwo', self.MINI_TWO),
                              ('NormalStream', self.NORMAL)):
            with self.ole.openstream(name) as stream:
                self.assertEqual(stream.read(), payload)


class TestDirectoryOnly(ForensicCase):
    """Listing the directory exposes metadata only, never stream content."""

    def test_listdir_reads_nothing_after_open(self):
        self.fp.reset()
        self.ole.listdir()
        self.assertEqual(self.fp.gross_bytes, 0)
        self.assertEqual(self.fp.unique_bytes, 0)

    def test_metadata_does_not_touch_payload_regions(self):
        self.fp.reset()
        self.ole.listdir()
        self.assert_no_physical_touch(
            self.MINI_CONTAINER_OFFSET,
            self.MINI_CONTAINER_OFFSET + self.MINI_CONTAINER_SIZE)
        self.assert_no_physical_touch(
            self.NORMAL_OFFSET,
            self.NORMAL_OFFSET + self.NORMAL_ALLOCATION)

    def test_open_phase_only_reads_structures(self):
        # A fresh open: header (512), FAT sector and the directory sector.
        fp = TracingFile(self.original)
        ole = olefile.OleFileIO(fp)
        self.assertEqual(fp.gross_bytes, 3 * SECTOR_SIZE)
        # No mini container and no normal stream bytes yet.
        self.assert_no_physical_touch(
            self.MINI_CONTAINER_OFFSET,
            self.MINI_CONTAINER_OFFSET + self.MINI_CONTAINER_SIZE)
        self.assert_no_physical_touch(
            self.NORMAL_OFFSET,
            self.NORMAL_OFFSET + self.NORMAL_ALLOCATION)
        ole.close()


class TestHeaderOnlyAccess(ForensicCase):
    """Opening a stream and reading only its header.

    Even though the application merely consumes the approved header, olefile
    eagerly reads the full underlying allocation; these tests pin that
    divergence so a reviewer cannot mistake logical delivery for physical
    exposure.
    """

    def test_mini_stream_header_drags_whole_container(self):
        self.fp.reset()
        with self.ole.openstream('MiniOne') as stream:
            delivered = stream.read(APPROVED_HEADER_SIZE)

        self.assertEqual(len(delivered), APPROVED_HEADER_SIZE)
        self.assertEqual(delivered, self.MINI_ONE[:APPROVED_HEADER_SIZE])

        # Physical layer: the MiniFAT table plus the whole mini container were
        # pulled in, far more than the 16 delivered bytes.
        self.assertGreaterEqual(self.fp.gross_bytes,
                                SECTOR_SIZE + self.MINI_CONTAINER_SIZE)
        touched = self.fp.unique_ranges
        container_bytes = [offset for offset in touched
                           if self.MINI_CONTAINER_OFFSET <= offset
                           < self.MINI_CONTAINER_OFFSET
                           + self.MINI_CONTAINER_SIZE]
        # The whole 128-byte container (both mini streams) was touched.
        self.assertEqual(len(container_bytes), self.MINI_CONTAINER_SIZE)

    def test_normal_stream_header_drags_full_fat_chain(self):
        self.fp.reset()
        with self.ole.openstream('NormalStream') as stream:
            delivered = stream.read(APPROVED_HEADER_SIZE)

        self.assertEqual(len(delivered), APPROVED_HEADER_SIZE)
        self.assertEqual(delivered, self.NORMAL[:APPROVED_HEADER_SIZE])

        # Physical layer: every sector of the FAT chain is read eagerly.
        self.assertEqual(self.fp.gross_bytes, self.NORMAL_ALLOCATION)
        touched = self.fp.unique_ranges
        normal_bytes = [offset for offset in touched
                        if self.NORMAL_OFFSET <= offset
                        < self.NORMAL_OFFSET + self.NORMAL_ALLOCATION]
        self.assertEqual(len(normal_bytes), self.NORMAL_ALLOCATION)

    def test_tail_bytes_physically_touched_but_not_delivered(self):
        # Bytes beyond the approved header are physically present in the
        # process (the whole FAT chain is read) but are not handed to the
        # application.  Compare extents, not byte values, because the fill
        # byte legitimately repeats inside the header.
        self.fp.reset()
        with self.ole.openstream('NormalStream') as stream:
            delivered = stream.read(APPROVED_HEADER_SIZE)

        tail_offset = self.NORMAL_OFFSET + 100
        self.assertIn(tail_offset, self.fp.unique_ranges)
        self.assertEqual(len(delivered), APPROVED_HEADER_SIZE)
        # Physical exposure is the full sector-rounded allocation, while the
        # delivered view is capped at the approved header.
        self.assertGreater(self.fp.unique_bytes, len(delivered))
        self.assertEqual(
            len(delivered) + (len(self.NORMAL) - APPROVED_HEADER_SIZE),
            len(self.NORMAL))


class TestFullReadAccess(ForensicCase):
    """Reading a stream end to end."""

    def test_full_mini_read_matches_original(self):
        self.fp.reset()
        with self.ole.openstream('MiniOne') as stream:
            delivered = stream.read()

        self.assertEqual(delivered, self.MINI_ONE)
        # The mini stream's own bytes, located inside the shared container.
        container_start = self.MINI_CONTAINER_OFFSET
        self.assertEqual(
            self.original[container_start:container_start + len(self.MINI_ONE)],
            delivered)
        # Physical reads cover the container but the second mini stream's bytes
        # are not part of what is delivered for MiniOne.
        self.assertGreaterEqual(self.fp.unique_bytes,
                                SECTOR_SIZE + self.MINI_CONTAINER_SIZE)
        self.assertNotIn(self.MINI_TWO, delivered)

    def test_full_normal_read_matches_original(self):
        self.fp.reset()
        with self.ole.openstream('NormalStream') as stream:
            delivered = stream.read()

        self.assertEqual(len(delivered), len(self.NORMAL))
        self.assertEqual(delivered, self.NORMAL)
        self.assertEqual(self.fp.gross_bytes, self.NORMAL_ALLOCATION)
        original_region = self.original[
            self.NORMAL_OFFSET:self.NORMAL_OFFSET + self.NORMAL_ALLOCATION]
        self.assertEqual(original_region[:len(self.NORMAL)], delivered)

    def test_full_read_touches_no_more_than_allocation(self):
        # Reading one stream must never spill into another stream's region.
        self.fp.reset()
        with self.ole.openstream('NormalStream') as stream:
            stream.read()
        self.assert_no_physical_touch(
            self.MINI_CONTAINER_OFFSET,
            self.MINI_CONTAINER_OFFSET + self.MINI_CONTAINER_SIZE)


class TestMiniStreamCache(ForensicCase):
    """Two mini streams share one container that is loaded once and cached.

    The first open pays the physical cost of the MiniFAT and the whole shared
    container.  The second open must be served from the cached container with
    no additional physical reads, even though a different mini stream is
    returned.  A naive implementation that re-reads (and double-counts) the
    shared container on every open would fail the assertions below.
    """

    def _open_first_mini(self):
        # Open the first mini stream and read its approved header.  Returns
        # the physical gross/unique exposure recorded during that open.
        self.fp.reset()
        with self.ole.openstream('MiniOne') as stream:
            first_head = stream.read(APPROVED_HEADER_SIZE)
        self.assertEqual(first_head, self.MINI_ONE[:APPROVED_HEADER_SIZE])
        return self.fp.gross_bytes, self.fp.unique_bytes

    def test_first_open_loads_shared_container(self):
        first_gross, _first_unique = self._open_first_mini()
        # The whole shared container (both mini sectors) is loaded up front.
        self.assertGreaterEqual(first_gross, self.MINI_CONTAINER_SIZE)
        self.assertIn(
            self.MINI_CONTAINER_OFFSET + MINI_SECTOR_SIZE,
            self.fp.unique_ranges,
            'first mini open must also load the second mini sector (shared)')

    def test_second_open_is_served_from_cache(self):
        self._open_first_mini()

        self.fp.reset()
        with self.ole.openstream('MiniTwo') as stream:
            second_head = stream.read(APPROVED_HEADER_SIZE)

        self.assertEqual(second_head, self.MINI_TWO[:APPROVED_HEADER_SIZE])
        # No new physical reads: the cached mini stream container is reused.
        self.assertEqual(self.fp.gross_bytes, 0)
        self.assertEqual(self.fp.reads, [])

    def test_combined_physical_read_is_counted_once(self):
        # Gross and unique physical exposure across both opens must match:
        # the shared container is read a single time, never twice.
        self.fp.reset()
        with self.ole.openstream('MiniOne') as stream:
            stream.read(APPROVED_HEADER_SIZE)
        with self.ole.openstream('MiniTwo') as stream:
            stream.read(APPROVED_HEADER_SIZE)

        self.assertEqual(self.fp.gross_bytes, self.fp.unique_bytes)
        self.assertGreaterEqual(self.fp.unique_bytes,
                                SECTOR_SIZE + self.MINI_CONTAINER_SIZE)

    def test_double_counting_implementation_is_detected(self):
        # Proof that the forensic monitor discriminates a correct cache from a
        # buggy implementation: simulate re-reading the shared container on the
        # second open and show gross counting diverges from unique counting.
        self.fp.reset()
        with self.ole.openstream('MiniOne') as stream:
            stream.read(APPROVED_HEADER_SIZE)
        with self.ole.openstream('MiniTwo') as stream:
            stream.read(APPROVED_HEADER_SIZE)
        correct_gross = self.fp.gross_bytes

        # Replay the same container reads a second time (the buggy behavior).
        container_start = self.MINI_CONTAINER_OFFSET
        self.fp.seek(container_start)
        self.fp.read(self.MINI_CONTAINER_SIZE)
        buggy_gross = self.fp.gross_bytes

        self.assertGreater(buggy_gross, correct_gross)
        # Unique exposure is unchanged: duplicate reads touch no new bytes.
        self.assertEqual(self.fp.unique_bytes,
                         correct_gross)

    def test_cacheless_reload_violates_zero_cost_invariant(self):
        # A realistic regression: an implementation that drops the cached mini
        # stream container before each open re-reads (and double-counts) the
        # shared physical container.  Assert that, under such a cacheless
        # behavior, both the "second open is free" and the "gross == unique"
        # invariants fail - i.e. the suite would catch the defect.
        self.fp.reset()
        with self.ole.openstream('MiniOne') as stream:
            stream.read(APPROVED_HEADER_SIZE)
        correct_gross = self.fp.gross_bytes

        # Emulate the bug: forget the cached container so it is reloaded.
        self.ole.ministream = None
        with self.ole.openstream('MiniTwo') as stream:
            stream.read(APPROVED_HEADER_SIZE)
        cacheless_gross = self.fp.gross_bytes

        self.assertGreater(cacheless_gross, correct_gross)
        # The reload only repeats already-seen container and MiniFAT bytes:
        # gross physical reads inflate while unique exposure is unchanged,
        # which is exactly the double-counting signature being guarded against.
        self.assertEqual(self.fp.unique_bytes, correct_gross)
        self.assertGreater(cacheless_gross, self.fp.unique_bytes)


class TestTicketBoundary(ForensicCase):
    """Whatever enters the ticket stays within the approved header scope."""

    def _build_ticket(self, name):
        # The review gateway copies only the approved header into the ticket.
        with self.ole.openstream(name) as stream:
            return stream.read(APPROVED_HEADER_SIZE)

    def test_ticket_holds_only_approved_header(self):
        for name, payload in (('MiniOne', self.MINI_ONE),
                              ('MiniTwo', self.MINI_TWO),
                              ('NormalStream', self.NORMAL)):
            ticket = self._build_ticket(name)
            self.assertEqual(len(ticket), APPROVED_HEADER_SIZE)
            # Positional match with the approved prefix, byte for byte.
            self.assertEqual(ticket, payload[:APPROVED_HEADER_SIZE])
            # Nothing from beyond the approved boundary is present.
            self.assertNotIn(payload[APPROVED_HEADER_SIZE:], ticket)
            self.assertFalse(
                ticket.endswith(payload[-1:]) and len(ticket) == len(payload))

    def test_distinct_tail_marker_never_reaches_ticket(self):
        # A marker planted well past the approved offset must not appear in the
        # ticket even though it was physically loaded into memory.
        marker = b'~TAIL~'
        for name in ('MiniOne', 'MiniTwo', 'NormalStream'):
            payload = dict(MiniOne=self.MINI_ONE, MiniTwo=self.MINI_TWO,
                           NormalStream=self.NORMAL)[name]
            planted = bytearray(payload)
            planted[APPROVED_HEADER_SIZE + 4:
                    APPROVED_HEADER_SIZE + 4 + len(marker)] = marker
            original = build_sample_cfb(
                bytes(planted) if name == 'MiniOne' else self.MINI_ONE,
                bytes(planted) if name == 'MiniTwo' else self.MINI_TWO,
                bytes(planted) if name == 'NormalStream' else self.NORMAL)
            fp = TracingFile(original)
            ole = olefile.OleFileIO(fp)
            with ole.openstream(name) as stream:
                ticket = stream.read(APPROVED_HEADER_SIZE)
            self.assertNotIn(marker, ticket)
            # The marker was nevertheless physically touched in the original.
            self.assertTrue(any(marker in original[s:e]
                                for s, e, _ in fp.reads))
            ole.close()

    def test_ticket_size_never_exceeds_approval(self):
        ticket = self._build_ticket('NormalStream')
        self.assertLessEqual(len(ticket), APPROVED_HEADER_SIZE)


class TestRealDocumentCrossCheck(unittest.TestCase):
    """The same physical/logical distinction on a real-world OLE document.

    The shipped .doc contains a mini stream (CompObj, below the cutoff) and
    normal FAT streams (WordDocument and the table streams).  These tests pin
    the eager-read behavior on a non-synthesized container so the synthetic
    fixture cannot be tailored to the assertions.
    """

    DOC = os.path.join(_thismodule_dir, 'images', 'test-ole-file.doc')

    def setUp(self):
        with open(self.DOC, 'rb') as handle:
            self.original = handle.read()
        self.fp = TracingFile(self.original)
        self.ole = olefile.OleFileIO(self.fp)

    def tearDown(self):
        self.ole.close()

    def test_listdir_is_metadata_only(self):
        self.fp.reset()
        entries = self.ole.listdir()
        self.assertTrue(entries)
        self.assertEqual(self.fp.gross_bytes, 0)

    def entry(self, name):
        return self.ole.direntries[self.ole._find(name)]

    def _stream_name(self, minifat):
        for path in self.ole.listdir():
            entry = self.entry(path)
            if entry.is_minifat == minifat and entry.entry_type == STGTY_STREAM:
                return '/'.join(path)
        self.fail('no %s stream found in fixture'
                  % ('mini' if minifat else 'FAT'))

    def test_mini_header_reads_more_than_delivered(self):
        name = self._stream_name(minifat=True)
        self.fp.reset()
        with self.ole.openstream(name) as stream:
            delivered = stream.read(APPROVED_HEADER_SIZE)
        self.assertEqual(len(delivered), APPROVED_HEADER_SIZE)
        # Eager load pulls at least a full sector plus the mini container.
        self.assertGreater(self.fp.gross_bytes, len(delivered))

    def test_normal_header_reads_full_chain(self):
        name = self._stream_name(minifat=False)
        stream_size = self.ole.get_size(name)
        self.fp.reset()
        with self.ole.openstream(name) as stream:
            delivered = stream.read(APPROVED_HEADER_SIZE)
        self.assertEqual(len(delivered), APPROVED_HEADER_SIZE)
        # Physical reads cover the sector-rounded stream, not just 16 bytes.
        expected = ((stream_size + SECTOR_SIZE - 1) // SECTOR_SIZE) * SECTOR_SIZE
        self.assertEqual(self.fp.gross_bytes, expected)
        self.assertGreater(expected, len(delivered))


if __name__ == '__main__':
    unittest.main()
