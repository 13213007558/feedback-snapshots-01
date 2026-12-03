#!/usr/bin/env python3
"""Forensic prototype: trace a cstruct bit field back to concrete source bytes.

It answers one question a reviewer can ask on the original artifact:
"which bytes, and which bits inside them, produced this flag value?"

The same logical record is encoded twice:
  * little-endian on the wire  -> the flag lands in bytes  bc 5a
  * big-endian on the wire     -> the same flag lands in  ab ca
Both decode to flag = 0xABC, but from different original positions.

Run:  .venv/bin/python forensics-bitfield/bitfield_prototype.py
The plain hexdump of the raw bytes is kept unchanged.
"""
from __future__ import annotations

import io

from dissect.cstruct import hexdump
from dissect.cstruct.cstruct import cstruct
from dissect.cstruct.exception import DefinitionError

# Struct under test:
#   flag:12  -> crosses a byte boundary (12 bits, does not fit in one byte)
#   mode:3   -> next bit field, shares the same uint16 storage unit (12+3 = 15 bits)
#   (1 unused bit remains at the tail of the uint16 unit)
#   word     -> first *plain* field; it closes the bit unit and starts at the next
#               unit boundary (offset 2 packed, offset 4 when aligned)
CDEF = """
struct evidence {
    uint16  flag : 12;
    uint16  mode : 3;
    uint32  word;
    uint8   tail;
};
"""

LE_BUF = bytes.fromhex("bc5a040302017e")   # little-endian wire image
BE_BUF = bytes.fromhex("abca010203047e")   # big-endian wire image
EXPECTED = {"flag": 0xABC, "mode": 5, "word": 0x01020304, "tail": 0x7E}
UNIT_BITS = 16
FLAG_BITS, MODE_BITS = 12, 3


def title(text: str) -> None:
    print("\n" + "=" * 78)
    print(text)
    print("=" * 78)


def manual_replay(buf: bytes, endian: str) -> dict:
    """Re-implement BitBuffer semantics by hand, narrating every mask/shift."""
    order = "little" if endian == "<" else "big"
    unit = int.from_bytes(buf[0:2], order)          # whole storage unit read once
    print(f"storage unit (uint16 @0..1) = int.from_bytes({buf[0]:02x} {buf[1]:02x}, {order!r}) = 0x{unit:04x}")

    if endian == "<":
        print("LE rule: consume from the LSB end of the unit")
        flag = unit & ((1 << FLAG_BITS) - 1)        # low 12 bits
        print(f"  flag = unit & 0xfff            = 0x{unit:04x} & 0xfff            = 0x{flag:03x}")
        shifted = unit >> FLAG_BITS
        mode = shifted & ((1 << MODE_BITS) - 1)
        print(f"  unit >>= 12 -> 0x{shifted:x};  mode = result & 0x7         = 0x{mode:x}")
        print("  bit 15 was never consumed -> unused tail padding of the unit")
    else:
        print("BE rule: consume from the MSB end of the unit")
        flag = (unit >> (UNIT_BITS - FLAG_BITS)) & ((1 << FLAG_BITS) - 1)
        print(f"  flag = (unit >> 4) & 0xfff = (0x{unit:04x} >> 4) & 0xfff = 0x{flag:03x}")
        mode = (unit >> (UNIT_BITS - FLAG_BITS - MODE_BITS)) & ((1 << MODE_BITS) - 1)
        print(f"  mode = (unit >> 1) & 0x7                                = 0x{mode:x}")
        print("  bit 0 was never consumed -> unused tail padding of the unit")

    word = int.from_bytes(buf[2:6], order)
    tail = buf[6]
    print(f"plain word @2..5 = 0x{word:08x}    plain tail @6 = 0x{tail:02x}")
    return {"flag": flag, "mode": mode, "word": word, "tail": tail}


def classify_bit(endian: str, byte_index: int, bit_in_byte: int) -> str:
    """Label every physical bit: F flag (valid), M mode (valid), P padding, W/T plain."""
    if byte_index in (2, 3, 4, 5):
        return "W"          # plain uint32, whole bytes
    if byte_index == 6:
        return "T"          # plain uint8
    # bit unit occupies bytes 0..1; map a physical bit to a logical unit position
    if endian == "<":
        logical = byte_index * 8 + bit_in_byte            # LSB = logical 0
    else:
        logical = byte_index * 8 + (7 - bit_in_byte)      # MSB = logical 0
    if logical < FLAG_BITS:
        return "F"
    if logical < FLAG_BITS + MODE_BITS:
        return "M"
    return "P"


def bitmap(buf: bytes, endian: str) -> None:
    """One-page, human-computable bit map with valid bits / padding / plain bytes."""
    legend = {"F": "flag valid bit", "M": "mode valid bit", "P": "unit tail PADDING",
              "W": "plain uint32 byte", "T": "plain uint8 byte"}
    print("offset  hex   bit7 ... bit0        per-bit class (MSB->LSB)")
    for i, byte in enumerate(buf):
        bits = " ".join(str((byte >> b) & 1) for b in range(7, -1, -1))
        classes = " ".join(classify_bit(endian, i, b) for b in range(7, -1, -1))
        print(f"  +{i:<4}  {byte:02x}   {bits}   {classes}")
    print("\nlegend: " + "  ".join(f"{k} = {v}" for k, v in legend.items()))

    # Explicit byte-level provenance of the 12-bit flag, for on-paper cross-check.
    if endian == "<":
        print(f"\nflag 0xABC provenance: low nibble C in byte0(0xbc), hi nibbles AB in byte1(0x5a)")
    else:
        print(f"\nflag 0xABC provenance: hi nibbles AB in byte0(0xab), low nibble C in byte1(0xca) top nibble")


def run_cstruct(buf: bytes, endian: str, *, compiled: bool, align: bool = False):
    cs = cstruct()
    cs.endian = endian
    cs.load(CDEF, compiled=compiled, align=align)
    obj = cs.evidence(buf) if not align else None
    return cs, obj


def main() -> None:
    title("0. Plain hexdump of the two raw artifacts (ordinary dump kept as-is)")
    print("little-endian image:")
    print(hexdump(LE_BUF, output="string", pretty=False, offset=0))
    print("big-endian image:")
    print(hexdump(BE_BUF, output="string", pretty=False, offset=0))

    for endian, buf, tag in (("<", LE_BUF, "LITTLE-ENDIAN"), (">", BE_BUF, "BIG-ENDIAN")):
        title(f"1. {tag} wire image  ({len(buf)} bytes)")
        bitmap(buf, endian)

        title(f"2. {tag}: manual, paper-and-pencil replay (no cstruct)")
        hand = manual_replay(buf, endian)
        assert hand == EXPECTED, hand

        title(f"3. {tag}: cstruct interpreted vs compiled, against the manual replay")
        rows = []
        for compiled in (False, True):
            cs, obj = run_cstruct(buf, endian, compiled=compiled)
            got = {"flag": obj.flag, "mode": obj.mode, "word": obj.word, "tail": obj.tail}
            rows.append((compiled, got, bytes(obj), cs.evidence.__compiled__))
        for compiled, got, rebuilt, flag in rows:
            mode = "compiled  " if compiled else "interpreted"
            same = got == hand == EXPECTED
            print(f"{mode}: values={ {k: hex(v) for k, v in got.items()} }")
            print(f"           matches manual replay={same}  reserializes original={rebuilt == buf}  __compiled__={flag}")

    title("4. Storage unit, endianness and next-plain-field alignment (rules in action)")
    cs_pack, _ = run_cstruct(LE_BUF, "<", compiled=True, align=False)
    cs_align, _ = run_cstruct(LE_BUF, "<", compiled=True, align=True)
    print(f"packed  size = {len(cs_pack.evidence)} bytes;  aligned size = {len(cs_align.evidence)} bytes")
    print("field offsets (None = shares the previous bit unit, no byte of its own):")
    for cs in (cs_pack, cs_align):
        print("  " + ("aligned: " if cs.evidence.__align__ else "packed:  ") +
              ", ".join(f"{f.name}@{f.offset}" for f in cs.evidence.__fields__))
    print("-> the plain uint32 forces the half-used uint16 unit to close: its unused")
    print("   tail bit is padding; with align=True a 2-byte pad pushes word 2 -> 4.")

    title("5. Cross-unit (straddled) fields are rejected, not silently split")
    try:
        cstruct().load("struct bad { uint16 a:12; uint16 b:12; };")
    except DefinitionError as exc:
        print(f"DefinitionError at load time: {exc}")

    title("6. Same evidence from the compiled backend: the exact masks/shifts it executes")
    cs, _ = run_cstruct(LE_BUF, "<", compiled=True)
    interesting = ("._read(", "& 4095", ">>= 12", ">> 4", "& 7", "stream.read(5)")
    for line in cs.evidence._read.__source__.splitlines():
        s = line.strip()
        if any(token in s for token in interesting):
            print("  " + s)
    print("\nThese constants (4095=0xfff, 7=0x7, shifts 12/4/1) are identical to the")
    print("manual replay in section 2 and to BitBuffer, so both backends yield the same bytes.")


if __name__ == "__main__":
    main()
