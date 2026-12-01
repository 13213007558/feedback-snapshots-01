"""Build-tag lookup and precedence helpers.

The build tag is the optional fifth dash-separated wheel component defined
by PEP 427 (``{name}-{version}-[{build number}-]{python}-{abi}-{plat}``).
``packaging.utils.parse_wheel_filename`` already exposes it as either an
empty tuple (no build tag) or a ``(leading_digits: int, remainder: str)``
pair. This module only makes that information easy to query and compare.
"""

from __future__ import annotations

from dataclasses import dataclass

from .records import FileRecord


@dataclass(frozen=True)
class BuildInfo:
    """Expanded view of a wheel build tag."""

    present: bool
    raw: str | None
    number: int | None
    suffix: str

    def __str__(self) -> str:
        if not self.present:
            return "(no build tag)"
        assert self.raw is not None and self.number is not None
        if self.suffix:
            return f"{self.raw!r} -> number={self.number}, suffix={self.suffix!r}"
        return f"{self.raw!r} -> number={self.number}"


def explain_build(record: FileRecord) -> BuildInfo:
    """Expand a record's build tag for offline review."""
    if record.build_number is None:
        return BuildInfo(present=False, raw=None, number=None, suffix="")
    raw = (
        str(record.build_number) + record.build_suffix
        if record.build_suffix
        else str(record.build_number)
    )
    return BuildInfo(
        present=True,
        raw=raw,
        number=record.build_number,
        suffix=record.build_suffix,
    )


def build_precedence(record: FileRecord) -> tuple[int, int, str]:
    """Sort key for choosing the preferred wheel within one identity.

    PEP 425 orders wheels by build tag only when the tag is present: a wheel
    *with* a build number always outranks one without it, and among present
    tags the leading integer is compared first, then the trailing string.
    """
    info = explain_build(record)
    if not info.present:
        return (0, 0, "")
    assert info.number is not None
    return (1, info.number, info.suffix)
