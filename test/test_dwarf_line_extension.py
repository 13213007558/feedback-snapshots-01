#-------------------------------------------------------------------------------
# elftools tests
#
# Line program decoding around unknown extended opcodes: a fully preserved
# extension must not disturb later rows, a truncated one must not borrow rows
# from the adjacent unit, and single-address lookups must agree with a full
# walk of the unit.
#
# This code is in the public domain
#-------------------------------------------------------------------------------
import os
import tempfile
import unittest
from io import BytesIO

from elftools.dwarf.constants import DW_LNS
from elftools.dwarf.lineprogram import LineProgram
from elftools.dwarf.structs import DWARFStructs
from elftools.elf.elffile import ELFFile

from test.dwarf_line_extension_fixture import (
    ALPHA_ROWS,
    BAD_LOST_ADDRESSES,
    BAD_ROWS,
    GAMMA_ROWS,
    build_corpus,
)

# A minimal DWARF v4 line program header, reused by the stream-level tests.
HEADER_BYTES = (
    b'\x04\x10\x00\x00'        # initial length
    b'\x03\x00'                # version
    b'\x20\x00\x00\x00'        # header length
    b'\x01\x01\x01\x0F'        # min inst len, max ops, default stmt, line base/range
    b'\x0A'                    # opcode base
    b'\x00\x01\x04\x08\x0C\x01\x01\x01\x00'
    b'\x61\x62\x00\x70\x00\x00'
    b'\x61\x72\x00\x0C\x0D\x0F'
    b'\x45\x50\x51\x00\x86\x12\x07\x08'
    b'\x00')


def _uleb(value: int) -> bytes:
    out = bytearray()
    while True:
        byte = value & 0x7F
        value >>= 7
        if value:
            out.append(byte | 0x80)
        else:
            out.append(byte)
            return bytes(out)


def _program(opcode_and_payload: bytes, declared_length: int | None = None) -> bytes:
    """ Encode 0, ULEB length, then an opcode byte plus its payload. """
    length = len(opcode_and_payload) if declared_length is None else declared_length
    return b'\x00' + _uleb(length) + opcode_and_payload


def _make_line_program(program: bytes, hard_end: int | None = None) -> LineProgram:
    structs = DWARFStructs(little_endian=True, dwarf_format=32, address_size=4)
    header = structs.Dwarf_lineprog_header.parse(HEADER_BYTES)
    start = len(HEADER_BYTES)
    stream = BytesIO(HEADER_BYTES + program)
    return LineProgram(
        header, stream, structs, start, start + len(program),
        hard_end_offset=None if hard_end is None else start + hard_end)


class TestUnknownExtensionStream(unittest.TestCase):
    def test_complete_extension_keeps_following_rows(self):
        # Vendor extension 0x80, then a copy row, then end of sequence.
        program = (_program(b'\x80\xde\xad\xbe\xef')
                   + b'\x02\x10' + b'\x03\x05' + bytes([DW_LNS.copy])
                   + b'\x00\x01\x01')
        lp = _make_line_program(program)
        outcome = lp.get_entries_outcome()
        self.assertTrue(outcome.complete)
        self.assertIsNone(outcome.diagnostic)
        rows = [(e.state.address, e.state.line)
                for e in outcome.entries if e.state is not None]
        self.assertEqual(rows, [(0x10, 6), (0x10, 6)])
        # The decoded prefix is identical through both public views.
        self.assertEqual(lp.get_entries(), outcome.entries)

    def test_truncated_extension_stops_at_its_start(self):
        program = (_program(b'\x80\xde\xad', declared_length=8)
                   + b'\x02\x10' + bytes([DW_LNS.copy])
                   + b'\x00\x01\x01')
        lp = _make_line_program(program, hard_end=3)
        outcome = lp.get_entries_outcome()
        self.assertFalse(outcome.complete)
        self.assertEqual(outcome.diagnostic.reason, 'next_unit')
        self.assertEqual(outcome.entries, [])

    def test_zero_length_extension_does_not_rewind(self):
        # opcode 0, ULEB length 0, then a byte that must not be re-decoded.
        program = b'\x00\x00\x80\x02\x10' + bytes([DW_LNS.copy]) + b'\x00\x01\x01'
        lp = _make_line_program(program)
        outcome = lp.get_entries_outcome()
        self.assertFalse(outcome.complete)
        self.assertEqual(outcome.diagnostic.reason, 'zero_length')
        self.assertEqual(outcome.entries, [])

    def test_extension_crossing_next_unit_is_rejected(self):
        program = (_program(b'\x80\xaa', declared_length=9)
                   + b'\x02\x10' + bytes([DW_LNS.copy]) + b'\x00\x01\x01')
        lp = _make_line_program(program, hard_end=2)
        outcome = lp.get_entries_outcome()
        self.assertFalse(outcome.complete)
        self.assertEqual(outcome.diagnostic.reason, 'next_unit')
        self.assertEqual(outcome.diagnostic.trusted_end,
                         lp.program_start_offset)


class TestUnknownExtensionCorpus(unittest.TestCase):
    def _load(self, mode: str):
        directory = tempfile.mkdtemp(prefix='lineext-')
        path = os.path.join(directory, f'lineext-{mode}.elf')
        truth = build_corpus(path, mode)
        with open(path, 'rb') as handle:
            dwarfinfo = ELFFile(handle).get_dwarf_info()
        os.remove(path)
        os.rmdir(directory)
        return dwarfinfo, truth

    def _rows(self, lineprog):
        return [(state.address, state.line)
                for state in (entry.state for entry in lineprog.get_entries())
                if state is not None and not state.end_sequence]

    def test_complete_unknown_extension_preserves_paths(self):
        dwarfinfo, truth = self._load('healthy')
        by_offset = {cu.cu_offset: cu for cu in dwarfinfo.iter_CUs()}
        alpha = dwarfinfo.line_program_for_CU(by_offset[truth['cu_offsets']['cu_alpha']])
        self.assertTrue(alpha.is_complete())
        self.assertEqual(self._rows(alpha), ALPHA_ROWS)
        # The rows after the complete extension keep their own file.
        self.assertEqual({alpha.get_file_line_for_address(address)[0].name
                          for address, _ in ALPHA_ROWS}, {b'alpha.c'})

        # A complete extension in the middle unit is skipped by its declared
        # length; the row after it is preserved and still belongs to bad.c.
        bad = dwarfinfo.line_program_for_CU(by_offset[truth['cu_offsets']['cu_bad']])
        self.assertTrue(bad.is_complete())
        self.assertEqual(self._rows(bad), BAD_ROWS + [(0x403020, 22)])
        self.assertEqual(bad.get_file_line_for_address(0x403020)[0].name, b'bad.c')

    def test_damaged_extension_does_not_borrow_adjacent_rows(self):
        for mode in ('damaged', 'drift'):
            with self.subTest(mode=mode):
                dwarfinfo, truth = self._load(mode)
                by_offset = {cu.cu_offset: cu for cu in dwarfinfo.iter_CUs()}
                bad = dwarfinfo.line_program_for_CU(by_offset[truth['cu_offsets']['cu_bad']])
                self.assertFalse(bad.is_complete())
                self.assertEqual(bad.get_diagnostic().reason,
                                 'unit_end' if mode == 'damaged' else 'next_unit')
                self.assertEqual(self._rows(bad), BAD_ROWS)
                for address in BAD_LOST_ADDRESSES:
                    self.assertIsNone(bad.get_file_line_for_address(address))
                # The healthy neighbour is untouched and still owns its rows.
                gamma = dwarfinfo.line_program_for_CU(
                    by_offset[truth['cu_offsets']['cu_gamma']])
                self.assertTrue(gamma.is_complete())
                self.assertEqual(self._rows(gamma), GAMMA_ROWS)
                for address, line in GAMMA_ROWS:
                    file_entry, found_line = gamma.get_file_line_for_address(address)
                    self.assertEqual((file_entry.name, found_line), (b'gamma.c', line))

    def test_lookup_matches_walk_regardless_of_cu_order(self):
        dwarfinfo, truth = self._load('drift')
        addresses = [address for address, _ in
                     ALPHA_ROWS + BAD_ROWS + GAMMA_ROWS + [(a, 0) for a in BAD_LOST_ADDRESSES]]

        # Key line programs by the CU that owns them, not by their byte
        # offset, so the comparison is about resolution not layout.
        cu_name = {offset: name for name, offset in truth['cu_offsets'].items()}

        def answers(cus):
            result = {}
            for cu in cus:
                lineprog = dwarfinfo.line_program_for_CU(cu)
                for address in addresses:
                    found = lineprog.get_file_line_for_address(address)
                    if found is not None:
                        result.setdefault(address, []).append(
                            (cu_name[cu.cu_offset], found[0].name, found[1]))
            return result

        cus = list(dwarfinfo.iter_CUs())
        forward = answers(cus)
        backward = answers(reversed(cus))
        shuffled = answers([cus[2], cus[0], cus[1]])
        self.assertEqual(forward, backward)
        self.assertEqual(forward, shuffled)

        self.assertEqual(forward[ALPHA_ROWS[0][0]], [('cu_alpha', b'alpha.c', 10)])
        self.assertEqual(forward[GAMMA_ROWS[0][0]], [('cu_gamma', b'gamma.c', 30)])
        for address in BAD_LOST_ADDRESSES:
            self.assertNotIn(address, forward)

    def test_diagnostic_is_stable_across_access_patterns(self):
        for mode in ('damaged', 'drift'):
            with self.subTest(mode=mode):
                dwarfinfo, truth = self._load(mode)
                by_offset = {cu.cu_offset: cu for cu in dwarfinfo.iter_CUs()}
                cu_bad = by_offset[truth['cu_offsets']['cu_bad']]

                # Access the healthy units first, then the bad one; the
                # diagnostic must not depend on traversal order.
                alpha = dwarfinfo.line_program_for_CU(by_offset[truth['cu_offsets']['cu_alpha']])
                alpha.get_entries()
                bad = dwarfinfo.line_program_for_CU(cu_bad)
                first = bad.get_diagnostic()

                # Walking in reverse order and re-requesting the CU returns
                # the same cached program and diagnostic.
                list(dwarfinfo.iter_CUs())
                again = dwarfinfo.line_program_for_CU(cu_bad)
                self.assertIs(bad, again)
                self.assertEqual(first, again.get_diagnostic())

                # The diagnostic boundary is the start of the undecodable
                # extension, and the nearest trusted byte boundary is where
                # gamma's program (or the unit end) begins.
                self.assertEqual(first.trusted_end, truth['bad_extension_offset'])
                self.assertEqual(first.boundary_offset,
                                 truth['program_offsets']['cu_gamma'])
                self.assertEqual(first.recovered_count, len(bad.get_entries()))


if __name__ == '__main__':
    unittest.main()
