# /// script
# requires-python = ">=3.10"
# dependencies = ["dissect.cstruct"]
# ///
from __future__ import annotations

from dissect.cstruct import Reader, cstruct, dumpstruct

# One binary evidence record. The union bytes at offset 4 can be read two ways:
#   team A reads them as a single uint32 "value",
#   team B reads them as the {lo, hi} structure "parts".
# The outer struct also has a field named "value"; the field path and offset keep it distinct.
DEFINITION = """
struct evidence {
    uint32 header;
    union {
        uint32                      value;
        struct { uint16 lo; uint16 hi; } parts;
    } shared;
    uint16 value;
};
"""

c = cstruct()
c.load(DEFINITION)

buf = b"\xef\xbe\x00\x00" + b"\x78\x56\x34\x12" + b"\xab\xcd"

# Each team only approves one interpretation of the shared union.
team_a = Reader("team-a", ["shared.value"])
team_b = Reader("team-b", ["shared.parts"])

print("=" * 70)
print("FULL INTERNAL DUMP (both interpretations, all values)")
print("=" * 70)
print(dumpstruct(c.evidence, buf, color=False, output="string"))

for reader in (team_a, team_b):
    print("\n" + "=" * 70)
    print(f"PUBLIC VIEW FOR {reader.name.upper()}")
    print("=" * 70)
    # The same bytes are shown; the rejected union member only keeps its location hints.
    print(dumpstruct(c.evidence, buf, color=False, output="string", reader=reader))
