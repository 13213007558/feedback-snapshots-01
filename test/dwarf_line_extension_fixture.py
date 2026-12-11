#-------------------------------------------------------------------------------
# Shared synthetic ELF/DWARF corpus for line-program extension truncation.
#
# Builds a minimal little-endian x86-64 ELF with three DWARF v4 compile units:
#   cu_alpha : complete unknown vendor extension between two row groups
#   cu_bad   : a vendor extension whose declared extent is not preserved
#   cu_gamma : healthy neighbour whose line program follows cu_bad's bytes
#
# In 'damaged' mode cu_bad's own unit_length stops at the preserved bytes; in
# 'drift' mode the unit_length is additionally inflated to swallow cu_gamma's
# line program, which is what a truncated append can produce. An unbounded
# decoder then borrows gamma's rows for the damaged unit.
#
# This code is in the public domain
#-------------------------------------------------------------------------------
from __future__ import annotations

import struct

ELFCLASS64 = 2
EV_CURRENT = 1
ET_EXEC = 2
EM_X86_64 = 62
SHT_PROGBITS = 1
SHT_STRTAB = 3
SHF_ALLOC = 2
SHF_EXECINSTR = 4

DW_TAG_COMPILE_UNIT = 0x11
DW_AT_NAME = 0x03
DW_AT_STMT_LIST = 0x10
DW_FORM_STRING = 0x08
DW_FORM_SEC_OFFSET = 0x17

DW_LNS_copy = 0x01
DW_LNS_advance_pc = 0x02
DW_LNS_advance_line = 0x03
DW_LNE_end_sequence = 0x01
DW_LNE_set_address = 0x02
DW_LNE_user = 0x80

ALPHA_BASE = 0x401000
BAD_BASE = 0x403000
GAMMA_BASE = 0x405000
ADDRESS_STEP = 0x10

# Expected rows, as (address, line). cu_bad keeps only the pair before the
# truncated extension; the third address would only exist in gamma's bytes.
ALPHA_ROWS = [(0x401000, 10), (0x401010, 11), (0x401020, 12), (0x401030, 13)]
BAD_ROWS = [(0x403000, 20), (0x403010, 21)]
GAMMA_ROWS = [(0x405000, 30), (0x405010, 31)]
BAD_LOST_ADDRESSES = [0x403020, 0x403030]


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


def sleb(value: int) -> bytes:
    out = bytearray()
    while True:
        byte = value & 0x7F
        value >>= 7
        if (value == 0 and not byte & 0x40) or (value == -1 and byte & 0x40):
            out.append(byte)
            return bytes(out)
        out.append(byte | 0x80)


def p16(value: int) -> bytes:
    return struct.pack('<H', value)


def p32(value: int) -> bytes:
    return struct.pack('<I', value)


def p64(value: int) -> bytes:
    return struct.pack('<Q', value)


def cstr(value: str) -> bytes:
    return value.encode() + b'\x00'


STANDARD_OPCODE_LENGTHS = [0, 1, 1, 1, 1, 0, 0, 0, 1, 0, 0, 1]
OPCODE_BASE = len(STANDARD_OPCODE_LENGTHS) + 1


def set_address(address: int) -> bytes:
    return b'\x00' + uleb(1 + 8) + bytes([DW_LNE_set_address]) + p64(address)


def row(target_line: int, address_delta: int = 0, current_line: int = 1) -> bytes:
    """ Emit advance_pc (optionally), advance_line to target_line, copy. """
    out = b''
    if address_delta:
        out += bytes([DW_LNS_advance_pc]) + uleb(address_delta)
    delta = target_line - current_line
    if delta:
        out += bytes([DW_LNS_advance_line]) + sleb(delta)
    return out + bytes([DW_LNS_copy])


END_SEQUENCE = b'\x00' + uleb(1) + bytes([DW_LNE_end_sequence])


def unknown_extension(payload: bytes, declared_length: int | None = None) -> bytes:
    """ A vendor extension: 0, ULEB length, opcode byte, payload.

        The length counts the opcode byte as well, per DWARF 6.2.5.3.
    """
    length = len(payload) + 1 if declared_length is None else declared_length
    return b'\x00' + uleb(length) + bytes([DW_LNE_user]) + payload


def line_unit(filename: str, instructions: bytes, declared_unit_length: int | None = None) -> bytes:
    body = (b'\x01' + b'\x01' + b'\x01' + b'\x01' + b'\x0e'
            + bytes([OPCODE_BASE]) + bytes(STANDARD_OPCODE_LENGTHS)
            + b'\x00'  # no include directories
            + cstr(filename) + uleb(0) + uleb(0) + uleb(0) + b'\x00')
    header = p16(4) + p32(len(body)) + body
    payload = header + instructions
    declared = len(payload) if declared_unit_length is None else declared_unit_length
    return p32(declared) + payload


def _line_unit_overhead(filename: str) -> int:
    """ Bytes before the first instruction of line_unit(filename, ...). """
    return len(line_unit(filename, b''))


def compile_unit(stmt_offset: int, name: str) -> bytes:
    # DWARF v4 CU header: unit_length, version, abbrev_offset, address_size.
    payload = (p16(4) + p32(0) + bytes([8])
               + uleb(1) + p32(stmt_offset) + cstr(name) + b'\x00')
    return p32(len(payload)) + payload


def _abbrev_table() -> bytes:
    out = bytearray()
    out += uleb(1) + uleb(DW_TAG_COMPILE_UNIT) + b'\x00'
    out += uleb(DW_AT_STMT_LIST) + uleb(DW_FORM_SEC_OFFSET)
    out += uleb(DW_AT_NAME) + uleb(DW_FORM_STRING)
    out += b'\x00\x00'
    out += b'\x00'
    return bytes(out)


def _alpha_unit() -> bytes:
    instructions = (set_address(ALPHA_BASE)
                    + row(10)
                    + row(11, ADDRESS_STEP, 10)
                    + unknown_extension(b'\xde\xad\xbe\xef')
                    + row(12, ADDRESS_STEP, 11)
                    + row(13, ADDRESS_STEP, 12)
                    + bytes([DW_LNS_advance_pc]) + uleb(ADDRESS_STEP)
                    + END_SEQUENCE)
    return line_unit('alpha.c', instructions)


def _bad_and_gamma(mode: str) -> tuple[bytes, bytes]:
    bad_prefix = set_address(BAD_BASE) + row(20) + row(21, ADDRESS_STEP, 20)
    # Declared extent of 30 bytes, but only the four payload bytes survive.
    bad_instructions = bad_prefix + unknown_extension(b'\xaa\xbb\xcc\xdd', 30)
    bad_physical = line_unit('bad.c', bad_instructions)
    gamma_instructions = (set_address(GAMMA_BASE) + row(30)
                          + row(31, ADDRESS_STEP, 30)
                          + bytes([DW_LNS_advance_pc]) + uleb(ADDRESS_STEP)
                          + END_SEQUENCE)
    gamma = line_unit('gamma.c', gamma_instructions)
    if mode == 'healthy':
        # A healthy neighbour: gamma follows a unit whose extension is intact.
        bad_whole = line_unit('bad.c', bad_prefix
                              + unknown_extension(b'\xaa\xbb\xcc\xdd')
                              + row(22, ADDRESS_STEP, 21)
                              + bytes([DW_LNS_advance_pc]) + uleb(ADDRESS_STEP)
                              + END_SEQUENCE)
        return bad_whole, gamma
    if mode == 'damaged':
        return bad_physical, gamma
    if mode == 'drift':
        # The truncated unit_length claims gamma's line program bytes too.
        return (line_unit('bad.c', bad_instructions,
                          declared_unit_length=len(bad_physical) + len(gamma)),
                gamma)
    raise ValueError(f'unknown mode {mode!r}')


def _build_elf(path: str, sections: list[tuple[str, int, int, int, bytes]]) -> None:
    names = [b'\x00']
    name_offsets: dict[str, int] = {}
    for name, *_ in sections + [('.shstrtab', 0, 0, 0, b'')]:
        name_offsets[name] = sum(len(item) for item in names)
        names.append(name.encode() + b'\x00')
    shstr = b''.join(names)
    full = sections + [('.shstrtab', SHT_STRTAB, 0, 0, shstr)]

    blob = bytearray(b'\x00' * 64)
    records = []
    for name, sh_type, flags, address, data in full:
        while len(blob) % 8:
            blob.append(0)
        offset = len(blob)
        blob += data
        records.append((name_offsets[name], sh_type, flags, address,
                        offset, len(data)))
    while len(blob) % 8:
        blob.append(0)
    shoff = len(blob)
    shnum = 1 + len(records)
    shstrndx = shnum - 1

    ehdr = bytearray(64)
    ehdr[0:16] = b'\x7fELF' + bytes([ELFCLASS64, EV_CURRENT, 1, 0]) + b'\x00' * 8
    struct.pack_into('<HHIQQQIHHHHHH', ehdr, 16,
                     ET_EXEC, EM_X86_64, 1, 0, 0, shoff, 0,
                     64, 0, 0, 64, shnum, shstrndx)
    blob[0:64] = ehdr

    blob += b'\x00' * 64  # SHT_NULL header
    for name_off, sh_type, flags, address, offset, size in records:
        blob += struct.pack('<IIQQQQIIQQ', name_off, sh_type, flags,
                            address, offset, size, 0, 0, 1, 0)

    with open(path, 'wb') as output:
        output.write(bytes(blob))


def build_corpus(path: str, mode: str = 'damaged') -> dict:
    """ Write the synthetic ELF and return ground-truth offsets and rows. """
    alpha = _alpha_unit()
    bad, gamma = _bad_and_gamma(mode)
    line_data = alpha + bad + gamma

    stmt = {
        'cu_alpha': 0,
        'cu_bad': len(alpha),
        'cu_gamma': len(alpha) + len(bad),
    }
    info_data = b''
    cu_offsets: dict[str, int] = {}
    for name in ('cu_alpha', 'cu_bad', 'cu_gamma'):
        cu_offsets[name] = len(info_data)
        info_data += compile_unit(stmt[name], name)

    sections = [
        ('.text', SHT_PROGBITS, SHF_ALLOC | SHF_EXECINSTR, 0x400000, b'\xcc' * 0x100),
        ('.debug_info', SHT_PROGBITS, 0, 0, info_data),
        ('.debug_abbrev', SHT_PROGBITS, 0, 0, _abbrev_table()),
        ('.debug_line', SHT_PROGBITS, 0, 0, line_data),
    ]
    _build_elf(path, sections)

    return {
        'path': path,
        'mode': mode,
        'cu_offsets': cu_offsets,
        'program_offsets': stmt,
        'alpha_rows': ALPHA_ROWS,
        'bad_rows': BAD_ROWS,
        'gamma_rows': GAMMA_ROWS,
        'bad_lost_addresses': BAD_LOST_ADDRESSES,
        'bad_extension_offset': (len(alpha) + _line_unit_overhead('bad.c')
                                  + len(set_address(BAD_BASE))
                                  + len(row(20)) + len(row(21, ADDRESS_STEP, 20))),
    }
