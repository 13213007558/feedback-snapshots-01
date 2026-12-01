"""Compatibility-tag expansion and offline target matching.

Tag expansion reuses :func:`packaging.tags.parse_tag`, the same routine
:func:`packaging.utils.parse_wheel_filename` calls internally. Compatibility
against a *target interpreter* is computed with the explicit-parameter form
of :mod:`packaging.tags` generators (``cpython_tags`` / ``compatible_tags``)
so the result is deterministic and never silently depends on the machine
running the audit.
"""

from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass

from packaging.tags import (
    Tag,
    compatible_tags,
    cpython_tags,
    parse_tag,
    pure_python_tags,
)

from .records import FileRecord


@dataclass(frozen=True)
class CompatibilityReport:
    """Outcome of matching one wheel's expanded tags against one target."""

    target: str
    supported: bool
    matched_tags: tuple[Tag, ...]
    rank: int | None

    @property
    def best_tag(self) -> Tag | None:
        if self.rank is None or not self.matched_tags:
            return None
        return self.matched_tags[0]


def expand_tags(compressed: str, *, validate_order: bool = False) -> frozenset[Tag]:
    """Expand a compressed tag set string into individual triples.

    Example: ``"py2.py3-none-manylinux_2_17_x86_64.manylinux2014_x86_64"``
    expands to the cartesian product of its dotted components.
    """
    return parse_tag(compressed, validate_order=validate_order)


def cpython_target_tags(
    python_version: tuple[int, int],
    abis: Iterable[str],
    platforms: Iterable[str],
) -> list[Tag]:
    """Deterministic CPython supported-tag list for an explicit target."""
    ordered: list[Tag] = []
    seen: set[Tag] = set()
    generators = (
        cpython_tags(
            python_version=python_version,
            abis=list(abis),
            platforms=list(platforms),
        ),
        compatible_tags(python_version=python_version, platforms=list(platforms)),
    )
    for generator in generators:
        for tag in generator:
            if tag not in seen:
                seen.add(tag)
                ordered.append(tag)
    return ordered


def pure_python_target_tags(python_version: tuple[int, int]) -> list[Tag]:
    """Tags a pure-Python (``py*-none-any``) target accepts."""
    return list(pure_python_tags(python_version=python_version))


def judge_compatibility(
    record: FileRecord,
    target_tags: Iterable[Tag],
    *,
    target_name: str = "target",
) -> CompatibilityReport:
    """Intersect a wheel's claimed tags with a target's supported tags.

    The match uses the target's preference order (best tag first), mirroring
    how an installer such as pip selects a wheel.
    """
    ranked = list(target_tags)
    ranks = {tag: index for index, tag in enumerate(ranked)}
    matched = tuple(sorted(record.tags & ranks.keys(), key=lambda t: ranks[t]))
    if not matched:
        return CompatibilityReport(
            target=target_name, supported=False, matched_tags=(), rank=None
        )
    return CompatibilityReport(
        target=target_name,
        supported=True,
        matched_tags=matched,
        rank=ranks[matched[0]],
    )
