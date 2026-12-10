#-------------------------------------------------------------------------------
# Shared synthetic ELF64/DWARF corpus for the range-table drift regression.
#
# Builds a minimal little-endian x86-64 ELF with three compile units:
#   cu_alpha / cu_beta : healthy units, each with two address intervals
#   cu_gamma           : the damaged unit whose table is only half preserved
#
# In 'drift' mode the range section is laid out as
#   gamma's preserved prefix (one complete entry, no terminator)
#   + alpha's complete list (terminated)
#   + beta's complete list (terminated)
# so an unbounded parse of gamma's list reads the adjacent healthy tables --
# the cross-unit interval drift described in the task. Works for both DWARF
# v4 (.debug_ranges, base-address + offset pairs) and DWARF v5
# (.debug_rnglists, DW_RLE_start_end entries).
#
# This code is in the public domain
#-------------------------------------------------------------------------------
from __future__ import annotations

import struct
from typing import Any

ELFCLASS64 = 2
EV_CURRENT = 1
ET_EXEC = 2
EM_X86_64 = 62
SHT_NULL = 0
SHT_PROGBITS = 1
SHT_STRTAB = 3
SHF_ALLOC = 2
SHF_EXECINSTR = 4

DW_TAG_COMPILE_UNIT = 0x11
DW_AT_NAME = 0x03
DW_AT_LOW_PC = 0x11
DW_AT_RANGES = 0x55
DW_AT_PRODUCER = 0x25
DW_FORM_ADDR = 0x01
DW_FORM_STRING = 0x08
DW_FORM_SEC_OFFSET = 0x17

DW_RLE_END_OF_LIST = 0x00
DW_RLE_BASE_ADDRESS = 0x05
DW_RLE_START_END = 0x06

MAX64 = (1 << 64) - 1

ALPHA_INTERVALS = [(0x401000, 0x401200), (0x402000, 0x402200)]
BETA_INTERVALS = [(0x403000, 0x403200), (0x404000, 0x404200)]
GAMMA_INTERVALS = [(0x405000, 0x405200), (0x406000, 0x406200)]
GAMMA_PROVABLE_INTERVALS = [GAMMA_INTERVALS[0]]
GAMMA_BASE = 0x405000


def uleb(value: int) -> bytes:
    out = bytearray()
    while True:
        byte = value & 0x7F
        value >>= 7
        if value:
            out.append(byte | 0x80)
        else:
            out.append(byte)
            return bytes(out)


def p16(value: int) -> bytes:
    return struct.pack('<H', value)


def p32(value: int) -> bytes:
    return struct.pack('<I', value)


def p64(value: int) -> bytes:
    return struct.pack('<Q', value)


def cstr(value: str) -> bytes:
    return value.encode() + b'\x00'


def _v4_lists(mode: str) -> tuple[bytes, dict[str, int | None], int]:
    def full_base_list(intervals: list[tuple[int, int]], base: int) -> bytes:
        data = p64(MAX64) + p64(base)
        for begin, end in intervals:
            data += p64(begin - base) + p64(end - base)
        return data + p64(0) + p64(0)

    alpha_full = full_base_list(ALPHA_INTERVALS, ALPHA_INTERVALS[0][0])
    beta_full = full_base_list(BETA_INTERVALS, BETA_INTERVALS[0][0])
    gamma_full = full_base_list(GAMMA_INTERVALS, GAMMA_BASE)
    # Half of gamma's table survives: the base entry and the first range pair.
    gamma_prefix = p64(MAX64) + p64(GAMMA_BASE) + p64(0) + p64(0x200)

    if mode == 'drift':
        data = gamma_prefix + alpha_full + beta_full
        offsets = {
            'gamma': 0,
            'alpha': len(gamma_prefix),
            'beta': len(gamma_prefix) + len(alpha_full),
        }
        cut = len(gamma_prefix)
    elif mode == 'eof':
        data = gamma_prefix
        offsets = {'gamma': 0, 'alpha': None, 'beta': None}
        cut = len(gamma_prefix)
    elif mode == 'healthy':
        data = alpha_full + beta_full + gamma_full
        offsets = {
            'alpha': 0,
            'beta': len(alpha_full),
            'gamma': len(alpha_full) + len(beta_full),
        }
        cut = None
    else:
        raise ValueError(f'unknown mode {mode!r}')
    return data, offsets, cut


def _v5_lists(mode: str) -> tuple[bytes, dict[str, int | None], int]:
    def full_abs_list(intervals: list[tuple[int, int]]) -> bytes:
        data = b''
        for begin, end in intervals:
            data += bytes([DW_RLE_START_END]) + p64(begin) + p64(end)
        return data + bytes([DW_RLE_END_OF_LIST])

    alpha_full = full_abs_list(ALPHA_INTERVALS)
    beta_full = full_abs_list(BETA_INTERVALS)
    gamma_full = full_abs_list(GAMMA_INTERVALS)
    gamma_prefix = (bytes([DW_RLE_START_END])
                    + p64(GAMMA_INTERVALS[0][0]) + p64(GAMMA_INTERVALS[0][1]))

    if mode == 'drift':
        data = gamma_prefix + alpha_full + beta_full
        offsets = {
            'gamma': 0,
            'alpha': len(gamma_prefix),
            'beta': len(gamma_prefix) + len(alpha_full),
        }
        cut = len(gamma_prefix)
    elif mode == 'eof':
        data = gamma_prefix
        offsets = {'gamma': 0, 'alpha': None, 'beta': None}
        cut = len(gamma_prefix)
    elif mode == 'healthy':
        data = alpha_full + beta_full + gamma_full
        offsets = {
            'alpha': 0,
            'beta': len(alpha_full),
            'gamma': len(alpha_full) + len(beta_full),
        }
        cut = None
    else:
        raise ValueError(f'unknown mode {mode!r}')
    return data, offsets, cut


def build_corpus(path: str, dwarf_version: int, mode: str = 'drift') -> dict[str, Any]:
    """Write the synthetic ELF to ``path`` and return the ground-truth map."""
    if dwarf_version not in (4, 5):
        raise ValueError('dwarf_version must be 4 or 5')

    if dwarf_version == 4:
        ranges_data, range_offsets, cut_boundary = _v4_lists(mode)
        range_section = '.debug_ranges'
    else:
        ranges_data, range_offsets, cut_boundary = _v5_lists(mode)
        range_section = '.debug_rnglists'

    # Abbreviation code 1: compile unit with name / low_pc / ranges / producer.
    abbrev = bytearray()
    abbrev += uleb(1) + uleb(DW_TAG_COMPILE_UNIT) + b'\x00'
    abbrev += uleb(DW_AT_NAME) + uleb(DW_FORM_STRING)
    abbrev += uleb(DW_AT_LOW_PC) + uleb(DW_FORM_ADDR)
    abbrev += uleb(DW_AT_RANGES) + uleb(DW_FORM_SEC_OFFSET)
    abbrev += uleb(DW_AT_PRODUCER) + uleb(DW_FORM_STRING)
    abbrev += b'\x00\x00'
    abbrev += b'\x00'
    abbrev_data = bytes(abbrev)

    def cu_header(name: str, low_pc: int, ranges_offset: int) -> bytes:
        die = uleb(1) + cstr(name) + p64(low_pc) + p32(ranges_offset) + cstr('range-drift-fixture')
        if dwarf_version == 4:
            payload = p16(4) + p32(0) + b'\x08' + die
        else:
            payload = p16(5) + b'\x01' + b'\x08' + p32(0) + die
        return p32(len(payload)) + payload

    info_data = b''
    cu_offsets: dict[str, int] = {}
    for name, base, key in (('cu_alpha', ALPHA_INTERVALS[0][0], 'alpha'),
                            ('cu_beta', BETA_INTERVALS[0][0], 'beta'),
                            ('cu_gamma', GAMMA_BASE, 'gamma')):
        ranges_offset = range_offsets[key]
        if ranges_offset is None:
            continue
        cu_offsets[name] = len(info_data)
        info_data += cu_header(name, base, ranges_offset)

    shstr = bytearray(b'\x00')
    name_offsets: dict[str, int] = {}
    for section_name in ('.text', '.debug_info', '.debug_abbrev',
                         range_section, '.shstrtab'):
        name_offsets[section_name] = len(shstr)
        shstr += cstr(section_name)
    shstr_data = bytes(shstr)

    sections = [
        ('.text', SHT_PROGBITS, SHF_ALLOC | SHF_EXECINSTR, 0x400000, b'\xcc' * 0x1000),
        ('.debug_info', SHT_PROGBITS, 0, 0, info_data),
        ('.debug_abbrev', SHT_PROGBITS, 0, 0, abbrev_data),
        (range_section, SHT_PROGBITS, 0, 0, ranges_data),
        ('.shstrtab', SHT_STRTAB, 0, 0, shstr_data),
    ]

    blob = bytearray(b'\x00' * 64)  # reserve ELF header
    records: list[tuple[int, int, int, int, int, int]] = []
    for section_name, sh_type, flags, addr, data in sections:
        while len(blob) % 8:
            blob.append(0)
        offset = len(blob)
        blob += data
        records.append((name_offsets[section_name], sh_type, flags, addr,
                        offset, len(data)))

    while len(blob) % 8:
        blob.append(0)
    shoff = len(blob)
    shnum = 1 + len(records)
    shstrndx = 1 + [rec[0] for rec in records].index(name_offsets['.shstrtab'])

    ehdr = bytearray(64)
    ehdr[0:16] = b'\x7fELF' + bytes([ELFCLASS64, EV_CURRENT, 1, 0]) + b'\x00' * 8
    struct.pack_into('<HHIQQQIHHHHHH', ehdr, 16,
                     ET_EXEC, EM_X86_64, 1, 0, 0, shoff, 0,
                     64, 0, 0, 64, shnum, shstrndx)
    blob[0:64] = ehdr

    blob += b'\x00' * 64  # NULL section header
    for name_off, sh_type, flags, addr, offset, size in records:
        blob += struct.pack('<IIQQQQIIQQ',
                           name_off, sh_type, flags, addr, offset, size,
                           0, 0, 1, 0)

    with open(path, 'wb') as output:
        output.write(bytes(blob))

    return {
        'path': path,
        'version': dwarf_version,
        'mode': mode,
        'section': range_section,
        'range_offsets': range_offsets,
        'cu_offsets': cu_offsets,
        'alpha_intervals': ALPHA_INTERVALS,
        'beta_intervals': BETA_INTERVALS,
        'gamma_intervals': GAMMA_INTERVALS,
        'gamma_provable_intervals': [GAMMA_INTERVALS[0]],
        'gamma_cut_boundary': cut_boundary,
        'range_section_size': len(ranges_data),
    }
