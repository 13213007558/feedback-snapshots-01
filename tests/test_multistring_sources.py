#!/usr/bin/python
# -*- coding: utf-8 -*-
"""Acceptance tests for REG_MULTI_SZ source-range reports.

The canonical fixture is built by ``tests/multistring_fixture.py`` and also
committed as ``testing/reg_samples/multistring_sources/acceptance-multistring.hive``.
It arranges:

* ``SurrogateSplit`` - an element containing ``😀`` (surrogate pair) split
  across the boundary of two large-data (``db``/DBIndirect) segments, with
  cell headers and ``PAD!`` padding after the list terminator excluded from
  content;
* ``InlineEmpty`` - an inline ``0x80000004`` value of four zero bytes,
  encoding one valid empty element plus the list terminator;
* ``CellPadded`` - one ordinary data cell with a normal element, a valid
  empty element, the list terminator and trailing padding.

These tests assert that the reported original fragments reassemble the exact
element encodings and that empty elements, list termination and incomplete
source ranges are distinguished. The legacy ``VKRecord.data()`` return shape
is asserted unchanged.
"""
import io
import json
import os
import sys
import struct
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from Registry import Registry
from Registry.RegistryParse import (
    MULTI_STRING_STORAGE_INLINE,
    MULTI_STRING_STORAGE_CELL,
    MULTI_STRING_STORAGE_LARGE_DATA,
    MULTI_STRING_EMPTY_ELEMENT,
    MULTI_STRING_TRUNCATED_ELEMENT,
)
import multistring_fixture as fixture

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
COMMITTED_HIVE = os.path.join(
    REPO_ROOT, 'testing', 'reg_samples', 'multistring_sources',
    'acceptance-multistring.hive')

SURROGATE_ENCODING = "😀".encode("utf-16-le") + b"\x00\x00"  # 3dd800de0000


def open_built_hive():
    return Registry.Registry(io.BytesIO(fixture.build_acceptance_hive()))


def open_committed_hive():
    return Registry.Registry(COMMITTED_HIVE)


def values_by_name(reg):
    return {value.name(): value for value in reg.root().values()}


class TestMultiStringFixtureConsistency(unittest.TestCase):
    def test_committed_hive_matches_builder(self):
        with open(COMMITTED_HIVE, 'rb') as handle:
            committed = handle.read()
        self.assertEqual(committed, fixture.build_acceptance_hive())

    def test_legacy_data_shape_is_unchanged(self):
        values = values_by_name(open_built_hive())

        split = values['SurrogateSplit'].value()
        self.assertIsInstance(split, list)
        self.assertTrue(all(isinstance(item, str) for item in split))
        self.assertEqual(len(split), 5)
        self.assertEqual(split[0], "A" * fixture.FILLER_CHAR_COUNT)
        self.assertEqual(split[1], "😀")
        self.assertEqual(split[2], "TAIL")
        # The historical split still appends the terminator artifacts.
        self.assertEqual(split[3], "")

        self.assertEqual(values['InlineEmpty'].value(), [""])
        cell = values['CellPadded'].value()
        self.assertEqual(cell[0], "X")
        self.assertEqual(cell[1], "")

    def test_high_level_wrapper_matches_vk_report(self):
        value = values_by_name(open_committed_hive())['SurrogateSplit']
        report = value.multistring_source_report()
        self.assertEqual(report, value._vkrecord.multistring_source_report())


class TestSegmentedSurrogateElement(unittest.TestCase):
    def setUp(self):
        self.hive_bytes = fixture.build_acceptance_hive()
        self.reg = Registry.Registry(io.BytesIO(self.hive_bytes))
        self.value = values_by_name(self.reg)['SurrogateSplit']
        self.report = self.value.multistring_source_report()

    def test_storage_and_completeness(self):
        report = self.report
        self.assertEqual(report.storage, MULTI_STRING_STORAGE_LARGE_DATA)
        self.assertEqual(report.value_offset, fixture.VK_SPLIT_CELL + 4)
        self.assertEqual(report.length_field, fixture.SPLIT_DECLARED_LENGTH)
        self.assertEqual(report.declared_length, 0x3FF8)
        self.assertEqual(report.available_length, 0x3FF8)
        self.assertTrue(report.source_complete)
        self.assertTrue(report.grammar_complete)
        self.assertTrue(report.complete)
        self.assertEqual(report.issues, ())
        self.assertEqual(len(report.fragments), 2)
        self.assertEqual(len(report.segments), 2)

    def test_fragments_match_segment_cells_without_headers(self):
        f0, f1 = self.report.fragments
        self.assertEqual((f0.start, f0.end),
                         (fixture.SEGMENT_ONE_CELL + 4,
                          fixture.SEGMENT_ONE_CELL + 4 + 0x3FD8))
        self.assertEqual((f1.start, f1.end),
                         (fixture.SEGMENT_TWO_CELL + 4,
                          fixture.SEGMENT_TWO_CELL + 4 + 0x20))
        self.assertEqual(f0.segment, 0)
        self.assertEqual(f1.segment, 1)
        # Segment cell headers are the four bytes before each payload.
        self.assertEqual(self.report.segments[0].header.start,
                         fixture.SEGMENT_ONE_CELL)
        self.assertEqual(self.report.segments[0].header.end,
                         fixture.SEGMENT_ONE_CELL + 4)
        self.assertEqual(self.report.segments[1].header.start,
                         fixture.SEGMENT_TWO_CELL)

    def test_reassembled_fragment_stream_equals_parser_raw_data(self):
        reconstructed = b"".join(
            self.hive_bytes[f.start:f.end] for f in self.report.fragments)
        self.assertEqual(reconstructed, fixture.SPLIT_STREAM)
        self.assertEqual(reconstructed, self.value.raw_data())

    def test_surrogate_element_spans_two_segments_and_reassembles(self):
        # Elements: [0] long A filler, [1] 😀, [2] TAIL.
        surrogate = self.report.elements[1]
        self.assertEqual(surrogate.index, 1)
        self.assertEqual(surrogate.text, "😀")
        self.assertEqual(surrogate.kind, "element")
        self.assertTrue(surrogate.complete)
        self.assertEqual(len(surrogate.content_ranges), 2)
        high, low = surrogate.content_ranges
        self.assertEqual((high.start, high.end), (0x51DA, 0x51DC))
        self.assertEqual(high.segment, 0)
        self.assertEqual(self.hive_bytes[high.start:high.end], b"\x3d\xd8")
        self.assertEqual((low.start, low.end), (0x51E4, 0x51E6))
        self.assertEqual(low.segment, 1)
        self.assertEqual(self.hive_bytes[low.start:low.end], b"\x00\xde")
        self.assertEqual(len(surrogate.terminator_ranges), 1)
        term = surrogate.terminator_ranges[0]
        self.assertEqual((term.start, term.end), (0x51E6, 0x51E8))
        self.assertEqual(self.hive_bytes[term.start:term.end], b"\x00\x00")

        # Re-cutting the original at every listed element range reproduces
        # the exact on-disk encoding of the element.
        reassembled = b"".join(
            self.hive_bytes[r.start:r.end] for r in surrogate.ranges)
        self.assertEqual(reassembled, SURROGATE_ENCODING)
        self.assertEqual(surrogate.encoding, SURROGATE_ENCODING)

    def test_cell_headers_and_post_terminator_padding_are_not_content(self):
        header_spans = {(s.header.start, s.header.end) for s in self.report.segments}
        for element in self.report.elements:
            for rng in element.ranges:
                self.assertNotIn((rng.start, rng.end), header_spans)
                self.assertNotIn(rng.start, {h[0] for h in header_spans})
        # List terminator sits at 0x51F2..0x51F4; the PAD! run follows it.
        self.assertEqual(len(self.report.list_terminator_ranges), 1)
        lt = self.report.list_terminator_range
        self.assertEqual((lt.start, lt.end), (0x51F2, 0x51F4))
        self.assertEqual(self.hive_bytes[lt.start:lt.end], b"\x00\x00")
        self.assertEqual(len(self.report.padding_ranges), 1)
        padding = self.report.padding_ranges[0]
        self.assertEqual((padding.start, padding.end), (0x51F4, 0x5204))
        self.assertEqual(self.hive_bytes[padding.start:padding.end], fixture.PADDING)
        content_ends = [r.end for e in self.report.elements for r in e.ranges]
        self.assertLessEqual(max(content_ends), lt.start)

    def test_report_is_json_serializable_and_renderable(self):
        payload = self.report.to_dict()
        encoded = json.dumps(payload, ensure_ascii=False)
        decoded = json.loads(encoded)
        self.assertEqual(decoded["storage"], "large_data")
        self.assertEqual(decoded["elements"][1]["text"], "😀")
        self.assertEqual(decoded["elements"][1]["encoding_hex"],
                         SURROGATE_ENCODING.hex())
        text = self.report.render()
        self.assertIn("element[1] element text='😀'", text)
        self.assertIn("[0x51da,0x51dc)", text)
        self.assertIn("list terminator [0x51f2,0x51f4)", text)


class TestInlineEmptyValue(unittest.TestCase):
    def setUp(self):
        self.hive_bytes = fixture.build_acceptance_hive()
        reg = Registry.Registry(io.BytesIO(self.hive_bytes))
        self.value = values_by_name(reg)['InlineEmpty']
        self.report = self.value.multistring_source_report()

    def test_inline_storage_and_field_offset(self):
        report = self.report
        self.assertEqual(report.storage, MULTI_STRING_STORAGE_INLINE)
        self.assertEqual(report.length_field, 0x80000004)
        self.assertEqual(report.declared_length, 4)
        self.assertTrue(report.complete)
        self.assertEqual(len(report.fragments), 1)
        fragment = report.fragments[0]
        self.assertEqual((fragment.start, fragment.end), (0x10BC, 0x10C0))
        self.assertEqual(self.hive_bytes[0x10BC:0x10C0], b"\x00\x00\x00\x00")

    def test_valid_empty_element_distinct_from_list_terminator(self):
        report = self.report
        self.assertEqual(len(report.elements), 1)
        empty = report.elements[0]
        self.assertEqual(empty.kind, MULTI_STRING_EMPTY_ELEMENT)
        self.assertTrue(empty.is_empty)
        self.assertEqual(empty.text, "")
        self.assertEqual(empty.content_ranges, ())
        self.assertEqual(len(empty.terminator_ranges), 1)
        term = empty.terminator_ranges[0]
        self.assertEqual((term.start, term.end), (0x10BC, 0x10BE))
        self.assertEqual(term.read(self.hive_bytes), b"\x00\x00")
        self.assertEqual(len(report.list_terminator_ranges), 1)
        list_term = report.list_terminator_range
        self.assertEqual((list_term.start, list_term.end), (0x10BE, 0x10C0))
        self.assertEqual(list_term.read(self.hive_bytes), b"\x00\x00")
        # The two adjacent spans together are the whole inline field.
        self.assertEqual(
            term.read(self.hive_bytes) + list_term.read(self.hive_bytes),
            fixture.INLINE_STREAM)
        self.assertEqual(report.empty_elements, (empty,))


class TestSingleCellValue(unittest.TestCase):
    def setUp(self):
        self.hive_bytes = fixture.build_acceptance_hive()
        reg = Registry.Registry(io.BytesIO(self.hive_bytes))
        self.value = values_by_name(reg)['CellPadded']
        self.report = self.value.multistring_source_report()

    def test_cell_storage_empty_element_and_padding(self):
        report = self.report
        self.assertEqual(report.storage, MULTI_STRING_STORAGE_CELL)
        self.assertTrue(report.complete)
        self.assertEqual([e.text for e in report.elements], ["X", ""])
        self.assertEqual(report.elements[0].kind, "element")
        self.assertEqual(report.elements[1].kind, MULTI_STRING_EMPTY_ELEMENT)
        self.assertEqual(report.elements[1].terminator_ranges[0].start, 0x5230)
        list_term = report.list_terminator_range
        self.assertEqual((list_term.start, list_term.end), (0x5232, 0x5234))
        padding = report.padding_ranges[0]
        self.assertEqual((padding.start, padding.end), (0x5234, 0x5238))
        self.assertEqual(padding.read(self.hive_bytes), b"PAD!")
        segment = report.segments[0]
        self.assertEqual(segment.header.start, fixture.CELL_VALUE_CELL)
        self.assertEqual(segment.content.start, fixture.CELL_VALUE_CELL + 4)
        # Cell slack after the 12 declared payload bytes is also recorded.
        self.assertIsNotNone(segment.slack)
        self.assertEqual(segment.slack.start, 0x5238)


class TestIncompleteSourceRanges(unittest.TestCase):
    def test_truncated_segment_is_flagged_with_truncated_element(self):
        hive = fixture.build_acceptance_hive()
        # Cut inside segment two, right after the surrogate element and into
        # the TAIL element: the declared 0x3FF8 bytes are no longer available.
        truncated = hive[:0x51F0]
        reg = Registry.Registry(io.BytesIO(truncated))
        value = values_by_name(reg)['SurrogateSplit']
        report = value.multistring_source_report()

        self.assertFalse(report.complete)
        self.assertFalse(report.source_complete)
        self.assertFalse(report.grammar_complete)
        self.assertNotEqual(report.issues, ())
        self.assertLess(report.available_length, report.declared_length)
        truncated_elements = report.truncated_elements
        self.assertEqual(len(truncated_elements), 1)
        self.assertEqual(truncated_elements[0].kind, MULTI_STRING_TRUNCATED_ELEMENT)
        self.assertEqual(truncated_elements[0].text, "TAIL")
        self.assertFalse(truncated_elements[0].complete)
        self.assertEqual(report.list_terminator_ranges, ())
        # The already-complete surrogate element remains fully resolvable.
        surrogate = report.elements[1]
        self.assertEqual(surrogate.text, "😀")
        self.assertTrue(surrogate.complete)
        self.assertEqual(surrogate.encoding, SURROGATE_ENCODING)

    def test_segment_pointer_outside_file_is_reported_not_raised(self):
        hive = bytearray(fixture.build_acceptance_hive())
        # Point the second DB indirect entry at a hive-relative offset far
        # beyond the image.
        struct.pack_into("<I", hive, 0x1118, 0xFFFFF)
        reg = Registry.Registry(io.BytesIO(bytes(hive)))
        value = values_by_name(reg)['SurrogateSplit']
        report = value.multistring_source_report()
        self.assertFalse(report.complete)
        self.assertFalse(report.source_complete)
        self.assertTrue(any("segment" in issue for issue in report.issues))
        # The first segment and its surrogate high half remain evidence.
        self.assertEqual(report.fragments[0].segment, 0)


class TestRealFixtureRegression(unittest.TestCase):
    def test_unicode_sample_reports_are_complete_and_byte_exact(self):
        path = os.path.join(REPO_ROOT, 'tests', 'reg_samples', 'UNICODE_TESTS')
        reg = Registry.Registry(path)
        checked = 0
        stack = [reg.root()]
        while stack:
            key = stack.pop()
            for value in key.values():
                if value.value_type() != Registry.RegMultiSZ:
                    continue
                report = value.multistring_source_report()
                self.assertTrue(report.complete, (value.name(), report.issues))
                reconstructed = b"".join(
                    value._vkrecord._buf[f.start:f.end] for f in report.fragments)
                self.assertEqual(reconstructed, value.raw_data())
                checked += 1
            stack.extend(key.subkeys())
        self.assertGreaterEqual(checked, 6)


if __name__ == '__main__':
    unittest.main(verbosity=2)
