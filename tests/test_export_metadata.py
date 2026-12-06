"""
Tests for the read-only, authorized metadata export
(:meth:`olefile.OleFileIO.export_metadata`).

The repository does not ship a compound-file writer, so this module contains a
small, self-contained OLE2/CFB generator. It builds property streams with:

- a standard SummaryInformation set and a named user-defined set sharing a
  property name,
- text encoded with different code pages in the two sets,
- a vector (VT_VECTOR) property,
- an unsupported binary type,
- and a deliberately truncated vector that fails to parse.
"""

from __future__ import print_function
import io
import os
import sys
import json
import struct
import unittest

_thismodule_dir = os.path.normpath(os.path.abspath(os.path.dirname(__file__)))
_parent_dir = os.path.normpath(os.path.join(_thismodule_dir, '..'))
if _parent_dir not in sys.path:
    sys.path.insert(0, _parent_dir)

import olefile
from olefile import olefile as olefile_mod


# --- low level little-endian helpers ----------------------------------------

def u16(value):
    return struct.pack('<H', value)


def u32(value):
    return struct.pack('<I', value)


def i32(value):
    return struct.pack('<i', value)


# VT_* constants used while building property values
VT_I2 = olefile_mod.VT_I2
VT_I4 = olefile_mod.VT_I4
VT_LPSTR = olefile_mod.VT_LPSTR
VT_LPWSTR = olefile_mod.VT_LPWSTR
VT_BLOB = olefile_mod.VT_BLOB
VT_VARIANT = olefile_mod.VT_VARIANT
VT_VECTOR = olefile_mod.VT_VECTOR

ENDOFCHAIN = olefile_mod.ENDOFCHAIN
FREESECT = olefile_mod.FREESECT
STGTY_ROOT = olefile_mod.STGTY_ROOT
STGTY_STREAM = olefile_mod.STGTY_STREAM

GUID_SUMMARY = olefile_mod.FMTID_SUMMARYINFORMATION_GUID
GUID_DOCSUM = olefile_mod.FMTID_DOCSUMMARYINFORMATION_GUID
GUID_USERDEFINED = olefile_mod.FMTID_USERDEFINED_PROPERTIES_GUID


# --- property set section builders ------------------------------------------

def lpstr(text, codepage):
    raw = text.encode(codepage) + b'\x00'
    return u32(VT_LPSTR) + u32(len(raw)) + raw


def lpwstr(text):
    raw = text.encode('utf-16-le')
    # UnicodeString: uint32 char count (without null) then the bytes
    return u32(VT_LPWSTR) + u32(len(text)) + raw


def vector_lpstr(texts, codepage):
    parts = [u32(VT_VECTOR | VT_LPSTR), u32(len(texts))]
    for text in texts:
        raw = text.encode(codepage) + b'\x00'
        parts.append(u32(len(raw)) + raw)
    return b''.join(parts)


def blob(raw):
    return u32(VT_BLOB) + u32(len(raw)) + raw


def build_section(fmtid_guid, entries, dictionary=None, codepage=1252):
    """
    Build one property set section.

    Section layout (offsets are relative to the start of the section, which
    begins with the Size field):

        Size (4), NumProperties (4), then NumProperties * (Id, Offset) pairs,
        then the optional name dictionary (property id 0), then values.

    :param entries: list of (property_id, value_bytes) where value_bytes
        starts with the VT type.
    :param dictionary: optional mapping of property_id -> name (user-defined).
    :returns: tuple (fmtid_guid, section bytes including the Size field).
    """
    entries = sorted(entries, key=lambda item: item[0])
    num_props = len(entries)
    table_size = 8 * num_props

    # The optional name dictionary uses property id 0 and sits after the
    # identifier/offset table. It starts with an entry count.
    dict_bytes = b''
    if dictionary:
        dict_parts = [u32(len(dictionary))]
        for prop_id, name in sorted(dictionary.items()):
            name_raw = name.encode('utf-8') + b'\x00'
            dict_parts.append(u32(prop_id) + u32(len(name_raw)) + name_raw)
        dict_bytes = b''.join(dict_parts)

    # Offsets are absolute within the section. The header (Size + NumProps)
    # occupies 8 bytes, then the table, then the optional dictionary.
    if dictionary:
        values_start = 8 + table_size + len(dict_bytes)
    else:
        values_start = 8 + table_size
    table = b''
    values = b''
    cursor = values_start
    for prop_id, value_bytes in entries:
        table += u32(prop_id) + u32(cursor)
        values += value_bytes
        cursor += len(value_bytes)
    body = u32(num_props) + table
    if dictionary:
        body += dict_bytes
    body += values
    # Size covers the Size field itself and the whole body that follows.
    section = u32(4 + len(body)) + body
    return fmtid_guid, section


def build_property_stream(sections):
    """
    Wrap one or more (fmtid_guid, section_bytes) tuples into a PropertySet
    stream (header + section directory + section bodies).
    """
    num_sections = len(sections)
    header_size = 28
    directory_size = 20 * num_sections
    first_section_offset = header_size + directory_size
    header = bytearray(28)
    header[0:2] = u16(0x0001)          # version
    header[2:4] = u16(0x0001)          # originating OS (1 = Windows)
    header[24:28] = u32(num_sections)
    out = bytes(header)
    cursor = first_section_offset
    bodies = b''
    for fmtid_guid, section in sections:
        out += fmtid_guid + u32(cursor)
        bodies += section
        cursor += len(section)
    return out + bodies

# --- minimal CFB (OLE2 compound binary) writer -------------------------------


def _dir_entry(name, entry_type, color, left, right, child, start, size):
    name_utf16 = name.encode('utf-16-le') + b'\x00\x00'
    name_buf = name_utf16[:64].ljust(64, b'\x00')
    name_len = min(len(name_utf16), 64)
    return struct.pack(
        '<64sHBBIII16sIQQIII',
        name_buf, name_len, entry_type, color,
        left, right, child,
        b'\x00' * 16, 0, 0, 0,
        start, size & 0xFFFFFFFF, (size >> 32) & 0xFFFFFFFF)


def build_cfb(streams):
    """
    Build a version-3 (512-byte sectors) CFB file from a name -> bytes mapping.
    Small streams go through the mini stream / mini FAT.
    """
    sector_size = 512
    mini_sector_size = 64
    cutoff = 4096

    # Split mini vs normal streams.
    mini_streams = {name: data for name, data in streams.items()
                    if len(data) < cutoff}
    big_streams = {name: data for name, data in streams.items()
                   if len(data) >= cutoff}

    # ---- mini stream + mini FAT -------------------------------------------
    mini_stream = b''
    minifat = []
    mini_allocations = {}  # name -> first mini sector
    for name, data in mini_streams.items():
        if not data:
            mini_allocations[name] = olefile_mod.ENDOFCHAIN
            continue
        first_mini = len(mini_stream) // mini_sector_size
        mini_allocations[name] = first_mini
        padded = data + b'\x00' * (
            (-len(data)) % mini_sector_size)
        count = len(padded) // mini_sector_size
        mini_stream += padded
        for index in range(count):
            minifat.append(
                ENDOFCHAIN if index == count - 1 else first_mini + index + 1)
    # pad mini stream to a full sector boundary
    mini_stream_padded = mini_stream + b'\x00' * (
        (-len(mini_stream)) % sector_size)
    mini_stream_sectors = len(mini_stream_padded) // sector_size
    # mini FAT entries padded to a full sector's worth of entries
    minifat_bytes = b''.join(u32(v) for v in minifat)
    minifat_bytes += b'\x00' * ((-len(minifat_bytes)) % sector_size)
    minifat_sectors = len(minifat_bytes) // sector_size if minifat_bytes else 0

    # ---- big stream sectors ------------------------------------------------
    big_sector_data = []
    big_allocations = {}
    for name, data in big_streams.items():
        if not data:
            big_allocations[name] = ENDOFCHAIN
            continue
        padded = data + b'\x00' * ((-len(data)) % sector_size)
        first = None
        for offset in range(0, len(padded), sector_size):
            sector_index_placeholder = len(big_sector_data)
            if first is None:
                first = sector_index_placeholder
            big_sector_data.append(padded[offset:offset + sector_size])
        big_allocations[name] = first

    # ---- directory entries -------------------------------------------------
    # SID 0 = root, then streams. Build a simple right-leaning red/black tree
    # rooted at the first stream, every node reached through right links.
    stream_names = sorted(streams.keys())
    entries = []
    # root entry, filled in later with mini stream location/size
    entries.append(b'ROOT-PLACEHOLDER')
    for name in stream_names:
        if name in mini_streams:
            start = mini_allocations.get(name, ENDOFCHAIN)
        else:
            start = big_allocations.get(name, ENDOFCHAIN)
        entries.append((name, start, len(streams[name])))

    dir_entry_records = [None]  # root slot
    for index, (name, start, size) in enumerate(entries[1:]):
        sid = index + 1
        left = olefile_mod.NOSTREAM
        right = sid + 1 if sid < len(stream_names) else olefile_mod.NOSTREAM
        dir_entry_records.append(
            _dir_entry(name, STGTY_STREAM, 1, left, right,
                       olefile_mod.NOSTREAM, start, size))
    root_child = 1 if stream_names else olefile_mod.NOSTREAM

    # ---- decide FAT sector layout ------------------------------------------
    # Sectors (in order after header):
    #   mini FAT sectors, mini stream sectors, big sectors, directory, FAT
    mini_fat_start = 0
    mini_stream_start = mini_fat_start + minifat_sectors
    big_start = mini_stream_start + mini_stream_sectors
    dir_start = big_start + len(big_sector_data)
    dir_bytes_count = (len(entries) * 128)
    dir_sector_count = (dir_bytes_count + sector_size - 1) // sector_size
    fat_start = dir_start + dir_sector_count
    total_non_fat_sectors = fat_start
    fat_sector_count = 1
    while (total_non_fat_sectors + fat_sector_count) > fat_sector_count * 128:
        fat_sector_count += 1
    total_sectors = total_non_fat_sectors + fat_sector_count

    # ---- build the FAT -----------------------------------------------------
    fat = [FREESECT] * (fat_sector_count * 128)

    def mark_chain(first, count):
        for index in range(count):
            fat[first + index] = (
                ENDOFCHAIN if index == count - 1 else first + index + 1)

    if minifat_sectors:
        mark_chain(mini_fat_start, minifat_sectors)
    if mini_stream_sectors:
        mark_chain(mini_stream_start, mini_stream_sectors)
    # mark big stream chains from their first-sector allocations
    for name, first in big_allocations.items():
        if first is None or first == ENDOFCHAIN:
            continue
        count = (len(big_streams[name]) + sector_size - 1) // sector_size
        mark_chain(first, count)
    mark_chain(dir_start, dir_sector_count)
    for index in range(fat_sector_count):
        fat[fat_start + index] = olefile_mod.FATSECT

    # ---- directory bytes with completed root entry ------------------------
    root_mini_start = (mini_stream_start if mini_stream_sectors
                       else ENDOFCHAIN)
    root_entry = _dir_entry(
        'Root Entry', STGTY_ROOT, 0,
        olefile_mod.NOSTREAM, olefile_mod.NOSTREAM, root_child,
        root_mini_start, len(mini_stream))
    dir_records = [root_entry] + dir_entry_records[1:]
    directory_bytes = b''.join(dir_records)
    directory_bytes += b'\x00' * (
        dir_sector_count * sector_size - len(directory_bytes))

    # ---- assemble sector payloads ------------------------------------------
    payload_sectors = []
    payload_sectors.append(minifat_bytes)            # mini FAT sectors
    payload_sectors.append(mini_stream_padded)       # mini stream sectors
    payload_sectors.extend(big_sector_data)          # big stream sectors
    payload_sectors.append(directory_bytes)          # directory sectors
    # split already-sector-sized blobs
    sectors_out = []
    for blob in payload_sectors:
        for offset in range(0, len(blob), sector_size):
            sectors_out.append(blob[offset:offset + sector_size])
    fat_blob = b''.join(u32(v) for v in fat)
    for offset in range(0, len(fat_blob), sector_size):
        sectors_out.append(fat_blob[offset:offset + sector_size])

    # ---- header ------------------------------------------------------------
    header = bytearray(sector_size)
    header[0:8] = olefile_mod.MAGIC
    header[24:26] = u16(0x003E)      # minor version
    header[26:28] = u16(0x0003)      # major version 3 -> 512b sectors
    header[28:30] = u16(0xFFFE)      # byte order
    header[30:32] = u16(0x0009)      # sector shift 9
    header[32:34] = u16(0x0006)      # mini sector shift 6
    header[40:44] = u32(0)           # number of directory sectors (v3 = 0)
    header[44:48] = u32(fat_sector_count)
    header[48:52] = u32(dir_start)
    header[56:60] = u32(cutoff)
    header[60:64] = u32(mini_fat_start if minifat_sectors
                        else olefile_mod.ENDOFCHAIN)
    header[64:68] = u32(minifat_sectors)
    header[68:72] = u32(olefile_mod.ENDOFCHAIN)  # first DIFAT
    header[72:76] = u32(0)                        # DIFAT count
    # first 109 DIFAT entries
    for index in range(fat_sector_count):
        struct.pack_into('<I', header, 76 + index * 4, fat_start + index)
    for index in range(fat_sector_count, 109):
        struct.pack_into('<I', header, 76 + index * 4,
                         olefile_mod.FREESECT)
    return bytes(header) + b''.join(sectors_out)


def make_test_file():
    """
    Build the OLE file used by the export tests.
    """
    # Standard SummaryInformation, code page 1252.
    summary_entries = [
        (1, u32(VT_I2) + u16(1252) + u16(0)),       # CodePage
        (2, lpstr('R\xe9sum\xe9 Title', 'cp1252')), # Title, accented text
        (4, lpstr('Standard Author', 'cp1252')),    # Author
        (14, u32(VT_I4) + i32(7)),                   # num pages
    ]
    summary_fmtid, summary_section = build_section(
        GUID_SUMMARY, summary_entries, codepage=1252)
    summary_stream = build_property_stream(
        [(summary_fmtid, summary_section)])

    # DocumentSummaryInformation: standard section + user-defined section.
    docsum_entries = [
        (1, u32(VT_I2) + u16(1252) + u16(0)),
        (15, u32(VT_I4) + i32(42)),                  # company is docsum id 15
    ]
    docsum_fmtid, docsum_section = build_section(
        GUID_DOCSUM, docsum_entries)

    # User-defined set, code page 936 (GBK), with a name dictionary.
    gbk = 'cp936'
    custom_dictionary = {
        2: 'Title',          # same name as standard title
        3: 'Tags',           # vector of LPSTR
        4: 'Snapshot',       # unsupported VT_BLOB
        5: 'BrokenVector',   # truncated vector -> parse error
        6: 'ChineseNote',    # GBK text
        7: 'Count',          # plain integer
        8: 'UnicodeTitle',   # VT_LPWSTR, independent of the code page
    }
    broken_vector = (u32(VT_VECTOR | VT_LPSTR) + u32(5)
                     + u32(4) + b'abc\x00')        # claims 5, contains 1
    custom_entries = [
        (1, u32(VT_I2) + u16(936) + u16(0)),
        (2, lpstr('内部标题', gbk)),
        (3, vector_lpstr(['一', '二', '三'], gbk)),
        (4, blob(b'\x00\x01\x02\x03SECRET-BYTES')),
        (5, broken_vector),
        (6, lpstr('中文备注', gbk)),
        (7, u32(VT_I4) + i32(123)),
        (8, lpwstr('Unicode 标题')),
    ]
    user_fmtid, user_section = build_section(
        GUID_USERDEFINED, custom_entries,
        dictionary=custom_dictionary, codepage=936)
    docsum_stream = build_property_stream(
        [(docsum_fmtid, docsum_section),
         (user_fmtid, user_section)])

    return build_cfb({
        '\x05SummaryInformation': summary_stream,
        '\x05DocumentSummaryInformation': docsum_stream,
    })


class ExportMetadataTest(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        cls.data = make_test_file()
        cls.ole = olefile.OleFileIO(io.BytesIO(cls.data))

    @classmethod
    def tearDownClass(cls):
        cls.ole.close()

    def test_file_is_valid_ole(self):
        self.assertTrue(olefile.isOleFile(data=self.data))
        self.assertTrue(
            self.ole.exists('\x05SummaryInformation'))
        self.assertTrue(
            self.ole.exists('\x05DocumentSummaryInformation'))

    def test_only_authorized_standard_properties_exported(self):
        manifest = self.ole.export_metadata(
            standard_properties=['title', 'author'])
        names = [(e.source, e.name) for e in manifest]
        self.assertEqual(names, [
            (olefile.SOURCE_STANDARD, 'title'),
            (olefile.SOURCE_STANDARD, 'author'),
        ])
        title = manifest[0]
        self.assertEqual(title.status, olefile.EXPORT_OK)
        self.assertEqual(title.value, 'R\xe9sum\xe9 Title')
        self.assertEqual(title.property_type, VT_LPSTR)
        # an unauthorized standard property must not appear at all
        self.assertIsNone(manifest.get(
            olefile.SOURCE_STANDARD, 'num_pages'))

    def test_no_selection_exports_nothing(self):
        self.assertEqual(len(self.ole.export_metadata()), 0)
        self.assertEqual(
            len(self.ole.export_metadata(standard_properties=[])), 0)

    def test_same_name_kept_separate_by_source(self):
        manifest = self.ole.export_metadata(
            standard_properties=['title'],
            user_defined_properties=['Title'])
        self.assertEqual(len(manifest), 2)
        std_title = manifest.get(olefile.SOURCE_STANDARD, 'title')
        custom_title = manifest.get(
            olefile.SOURCE_USER_DEFINED, 'Title')
        self.assertIsNotNone(std_title)
        self.assertIsNotNone(custom_title)
        self.assertEqual(std_title.source, olefile.SOURCE_STANDARD)
        self.assertEqual(custom_title.source, olefile.SOURCE_USER_DEFINED)
        # different code pages: cp1252 vs GBK
        self.assertEqual(std_title.value, 'R\xe9sum\xe9 Title')
        self.assertEqual(custom_title.value, '内部标题')

    def test_different_code_pages_decode_text(self):
        manifest = self.ole.export_metadata(
            user_defined_properties=['ChineseNote'])
        note = manifest[0]
        self.assertEqual(note.status, olefile.EXPORT_OK)
        self.assertEqual(note.value, '中文备注')

    def test_unicode_lpwstr_does_not_use_code_page(self):
        manifest = self.ole.export_metadata(
            user_defined_properties=['UnicodeTitle'])
        title = manifest[0]
        self.assertEqual(title.status, olefile.EXPORT_OK)
        self.assertEqual(title.property_type, VT_LPWSTR)
        self.assertEqual(title.value, 'Unicode 标题')
        self.assertIsInstance(title.value, str)

    def test_vector_property_exported_as_list(self):
        manifest = self.ole.export_metadata(
            user_defined_properties=['Tags'])
        tags = manifest[0]
        self.assertEqual(tags.status, olefile.EXPORT_OK)
        self.assertEqual(tags.property_type, VT_VECTOR | VT_LPSTR)
        self.assertEqual(tags.value, ['一', '二', '三'])

    def test_standard_variant_vector_keeps_element_types(self):
        # heading_pairs (docsum id 12) is a VT_VECTOR|VT_VARIANT whose
        # elements carry their own type.
        variant_vector = (
            u32(VT_VECTOR | VT_VARIANT) + u32(2)
            + u32(VT_LPSTR) + u32(6) + b'Parts\x00'
            + u32(VT_I4) + u32(3))
        entries = [
            (1, u32(VT_I2) + u16(1252) + u16(0)),
            (12, variant_vector),
        ]
        fmtid, section = build_section(GUID_DOCSUM, entries)
        stream = build_property_stream([(fmtid, section)])
        data = build_cfb({'\x05DocumentSummaryInformation': stream})
        ole = olefile.OleFileIO(io.BytesIO(data))
        try:
            manifest = ole.export_metadata(
                standard_properties=['heading_pairs'])
        finally:
            ole.close()
        heading_pairs = manifest[0]
        self.assertEqual(heading_pairs.status, olefile.EXPORT_OK)
        self.assertEqual(heading_pairs.property_type,
                         VT_VECTOR | VT_VARIANT)
        self.assertEqual(heading_pairs.value, ['Parts', 3])

    def test_variant_vector_with_blob_element_is_unsupported(self):
        # One non-exportable element type makes the whole named entry
        # unsupported, with no raw bytes exposed.
        variant_vector = (
            u32(VT_VECTOR | VT_VARIANT) + u32(2)
            + u32(VT_I4) + u32(1)
            + u32(VT_BLOB) + u32(5) + b'HIDDEN')
        entries = [
            (1, u32(VT_I2) + u16(1252) + u16(0)),
            (12, variant_vector),
        ]
        fmtid, section = build_section(GUID_DOCSUM, entries)
        stream = build_property_stream([(fmtid, section)])
        data = build_cfb({'\x05DocumentSummaryInformation': stream})
        ole = olefile.OleFileIO(io.BytesIO(data))
        try:
            manifest = ole.export_metadata(
                standard_properties=['heading_pairs'])
        finally:
            ole.close()
        heading_pairs = manifest[0]
        self.assertEqual(heading_pairs.status,
                         olefile.EXPORT_UNSUPPORTED_TYPE)
        self.assertIsNone(heading_pairs.value)
        self.assertNotIn('HIDDEN', manifest.to_json())

    def test_unsupported_type_exposes_status_only(self):
        manifest = self.ole.export_metadata(
            user_defined_properties=['Snapshot'])
        snapshot = manifest[0]
        self.assertEqual(snapshot.status,
                         olefile.EXPORT_UNSUPPORTED_TYPE)
        self.assertIsNone(snapshot.value)
        self.assertEqual(snapshot.property_type, VT_BLOB)
        # the internal bytes must never reach the manifest or its JSON form
        encoded = manifest.to_json()
        self.assertNotIn('SECRET-BYTES', encoded)
        self.assertNotIn('SECRET', encoded)

    def test_broken_property_is_parse_error_without_leak(self):
        manifest = self.ole.export_metadata(
            user_defined_properties=['BrokenVector'])
        broken = manifest[0]
        self.assertEqual(broken.status, olefile.EXPORT_PARSE_ERROR)
        self.assertIsNone(broken.value)
        encoded = manifest.to_json()
        self.assertNotIn('abc', encoded)

    def test_standard_survives_custom_failure(self):
        manifest = self.ole.export_metadata(
            standard_properties=['title', 'num_pages'],
            user_defined_properties=['BrokenVector', 'Snapshot'])
        std_title = manifest.get(olefile.SOURCE_STANDARD, 'title')
        std_pages = manifest.get(olefile.SOURCE_STANDARD, 'num_pages')
        broken = manifest.get(
            olefile.SOURCE_USER_DEFINED, 'BrokenVector')
        self.assertEqual(std_title.status, olefile.EXPORT_OK)
        self.assertEqual(std_title.value, 'R\xe9sum\xe9 Title')
        self.assertEqual(std_pages.status, olefile.EXPORT_OK)
        self.assertEqual(std_pages.value, 7)
        self.assertEqual(broken.status, olefile.EXPORT_PARSE_ERROR)

    def test_missing_named_property_is_not_present(self):
        manifest = self.ole.export_metadata(
            standard_properties=['subject'],          # not in file
            user_defined_properties=['DoesNotExist'])
        statuses = {(e.source, e.name): e.status for e in manifest}
        self.assertEqual(
            statuses[(olefile.SOURCE_STANDARD, 'subject')],
            olefile.EXPORT_NOT_PRESENT)
        self.assertEqual(
            statuses[(olefile.SOURCE_USER_DEFINED, 'DoesNotExist')],
            olefile.EXPORT_NOT_PRESENT)
        for entry in manifest:
            self.assertIsNone(entry.value)

    def test_manifest_is_read_only_and_serializable(self):
        manifest = self.ole.export_metadata(
            standard_properties=['title'],
            user_defined_properties=['Count', 'Tags'])
        with self.assertRaises(TypeError):
            manifest[0] = None
        payload = json.loads(manifest.to_json(ensure_ascii=False))
        self.assertEqual(len(payload), len(manifest))
        self.assertEqual(
            [item['name'] for item in payload],
            ['title', 'Count', 'Tags'])
        count = manifest.get(olefile.SOURCE_USER_DEFINED, 'Count')
        self.assertEqual(count.value, 123)
        # to_list mirrors the entries
        self.assertEqual(manifest.to_list()[0]['name'], 'title')

    def test_original_apis_still_available(self):
        # get_metadata and the low-level readers remain usable for verifying
        # the original, undecoded bytes.
        metadata = self.ole.get_metadata()
        self.assertEqual(metadata.title, b'R\xe9sum\xe9 Title')
        raw_props = self.ole.getproperties('\x05SummaryInformation')
        self.assertEqual(raw_props[2], b'R\xe9sum\xe9 Title')
        user_defined = self.ole.get_userdefined_properties(
            '\x05DocumentSummaryInformation')
        names = [item['property_name'] for item in user_defined]
        self.assertIn('Title', names)


if __name__ == '__main__':
    unittest.main()
