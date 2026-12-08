"""PostgreSQL log sequence number helpers.

An LSN is stored and compared as a plain Python integer (the same 64-bit
unsigned value libpq reports) and rendered in the canonical ``hi/lo``
hexadecimal form (for example ``0/16B3748``) used by every PostgreSQL tool.
"""

from __future__ import annotations


def lsn_int(value) -> int:
    """Normalise an LSN given as int, text or :class:`LSN` to an int."""
    if isinstance(value, LSN):
        return value.value
    if isinstance(value, int):
        if value < 0:
            raise ValueError("LSN cannot be negative")
        return value
    if isinstance(value, str):
        text = value.strip()
        if "/" not in text:
            number = int(text, 16) if text else 0
        else:
            high, low = text.split("/", 1)
            number = (int(high, 16) << 32) | int(low, 16)
        if number < 0:
            raise ValueError("LSN cannot be negative")
        return number
    raise TypeError(f"cannot interpret {value!r} as an LSN")


def lsn_str(value) -> str:
    """Render an LSN in PostgreSQL's ``hi/lo`` hexadecimal notation."""
    number = lsn_int(value)
    return f"{number >> 32 & 0xFFFFFFFF:X}/{number & 0xFFFFFFFF:08X}"


class LSN:
    """A comparable, hashable log sequence number."""

    __slots__ = ("value",)

    def __init__(self, value=0):
        self.value = lsn_int(value)

    def __int__(self) -> int:
        return self.value

    def __index__(self) -> int:
        return self.value

    def __eq__(self, other) -> bool:
        try:
            return self.value == lsn_int(other)
        except (TypeError, ValueError):
            return NotImplemented

    def __lt__(self, other) -> bool:
        return self.value < lsn_int(other)

    def __le__(self, other) -> bool:
        return self.value <= lsn_int(other)

    def __gt__(self, other) -> bool:
        return self.value > lsn_int(other)

    def __ge__(self, other) -> bool:
        return self.value >= lsn_int(other)

    def __add__(self, other):
        return LSN(self.value + lsn_int(other))

    def __hash__(self) -> int:
        return hash(self.value)

    def __str__(self) -> str:
        return lsn_str(self.value)

    def __repr__(self) -> str:
        return f"LSN('{lsn_str(self.value)}')"
