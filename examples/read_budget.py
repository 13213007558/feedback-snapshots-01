"""Observe how a deliberately low read budget behaves on a minimal nested record.

Run with:  .venv/bin/python examples/read_budget.py

The same structure definition is parsed with both available engines:
  * the interpreted reader (``compiled=False``), which charges one unit per field;
  * the compiled reader (``compiled=True``), which charges a packed block atomically.

For every engine the script records which element was actually completed, where the read stopped, and
whether the same parser can continue from there with a fresh budget.
"""

from __future__ import annotations

import io

from dissect.cstruct import cstruct
from dissect.cstruct.budget import BudgetExceeded, ReadBudget

DEFINITION = """
struct inner {
    uint16 a;
    uint16 b;
};
struct outer {
    uint8  x;
    inner  n;
    uint32 y;
};
"""

# Minimal, well-formed nested record: x=0x2a, inner{a=1, b=2}, y=3
DATA = b"\x2a\x01\x00\x02\x00\x03\x00\x00\x00"
LOW_BUDGET = 2


def observe(compiled: bool) -> None:
    label = "compiled" if compiled else "interpreted"
    cs = cstruct().load(DEFINITION, compiled=compiled)
    print(f"===== {label} engine (outer.__compiled__={cs.outer.__compiled__}) =====")

    full = cs.outer(DATA)
    print(f"unlimited read        : {full}")

    stream = io.BytesIO(DATA)
    try:
        cs.outer.read(stream, budget=ReadBudget(LOW_BUDGET))
    except BudgetExceeded as error:
        partial = error.partial
        print(f"budget={LOW_BUDGET} stopped at   : field={error.field_name!r} offset={error.stream_offset}")
        print(f"budget accounting     : {error.budget}")
        print(
            "partial state         : "
            f"__partial__={partial.__partial__} x={partial.x} "
            f"n(a={partial.n.a}, b={partial.n.b}, partial={getattr(partial.n, '__partial__', False)}) y={partial.y}"
        )
        print(f"stream position       : {stream.tell()} (left at the unread field)")

        resumed = cs.outer.resume_read(partial, stream)
        print(f"resumed with new budget: {resumed}")
        print(f"equals unlimited read : {resumed == full} | bytes round-trip: {bytes(resumed) == DATA}")
    print()


if __name__ == "__main__":
    observe(compiled=False)
    observe(compiled=True)
