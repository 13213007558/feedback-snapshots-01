#-------------------------------------------------------------------------------
# elftools: dwarf/coverage.py
#
# Function coverage analysis over DWARF address and range data
# (.debug_ranges for DWARF <= 4, .debug_rnglists for DWARF 5, plus
#  DW_AT_low_pc/DW_AT_high_pc on subprograms).
#
# The sequential summary (iter_function_coverage) and the random address
# lookup (CoverageIndex.lookup) resolve ranges through the same safe
# decoder in elftools.dwarf.ranges, so they can never disagree about the
# provable intervals of a damaged unit.
#
# The lookup index stores one compact span per address-bearing DIE (not
# one Python object per interval); exact intervals are re-resolved only
# for the few candidate DIEs at the queried address, keeping incremental
# memory flat for large debug files.
#
# This code is in the public domain
#-------------------------------------------------------------------------------
from __future__ import annotations

from bisect import bisect_right
from dataclasses import dataclass
from typing import TYPE_CHECKING, NamedTuple

from .descriptions import describe_form_class
from .ranges import BaseAddressEntry, RangeEntry

if TYPE_CHECKING:
    from collections.abc import Iterator, Sequence

    from .compileunit import CompileUnit
    from .die import DIE
    from .dwarfinfo import DWARFInfo
    from .ranges import RangeListDiagnostic, RangeLists, RangeListsPair


class CoverageInterval(NamedTuple):
    """A resolved half-open address interval [begin, end)."""
    begin: int
    end: int


@dataclass(frozen=True)
class FunctionCoverage:
    """One address-bearing DIE (a subprogram or a compile unit) and the
    absolute intervals that are provable for it.

    When the backing range list is truncated, ``complete`` is False and
    ``diagnostic`` carries the CU identity and the read boundary;
    ``intervals`` contains only the fully decoded prefix of that unit's
    own table -- never intervals borrowed from another CU.
    """
    cu_offset: int
    cu_name: str | None
    die_offset: int
    tag: str
    name: str | None
    intervals: tuple[CoverageInterval, ...]
    source: str
    complete: bool = True
    diagnostic: RangeListDiagnostic | None = None


class _Span(NamedTuple):
    """Coarse address span of one address-bearing DIE, used only to narrow
    random address queries before exact range resolution."""
    begin: int
    end: int
    cu_offset: int
    die_offset: int


def decode_name(value: object) -> str | None:
    """Decode a DW_AT_name value (bytes from DW_FORM_string or str)."""
    if value is None:
        return None
    if isinstance(value, bytes):
        return value.decode('utf-8', 'replace')
    return str(value)


def resolve_range_entries(
    entries: Sequence[RangeEntry | BaseAddressEntry],
    cu_base: int | None,
) -> tuple[CoverageInterval, ...]:
    """Resolve translated RangeEntry/BaseAddressEntry objects to absolute
    half-open intervals, folding base-address entries exactly like the
    dwarf_range_lists example: each list starts with the CU default base
    (DW_AT_low_pc), and a BaseAddressEntry replaces the base for the
    entries that follow it.
    """
    base = cu_base
    intervals: list[CoverageInterval] = []
    for entry in entries:
        if isinstance(entry, BaseAddressEntry):
            base = entry.base_address
        elif entry.is_absolute:
            intervals.append(CoverageInterval(entry.begin_offset, entry.end_offset))
        elif base is not None:
            intervals.append(CoverageInterval(
                base + entry.begin_offset, base + entry.end_offset))
    return tuple(intervals)


def _die_tag(die: DIE) -> str:
    return die.tag if isinstance(die.tag, str) else ''


def _cu_default_base(top_die: DIE) -> int | None:
    for attr_name in ('DW_AT_low_pc', 'DW_AT_entry_pc'):
        attr = top_die.attributes.get(attr_name)
        if attr is not None:
            return attr.value
    return None


def _cu_name(cu: CompileUnit) -> str | None:
    top_name = cu.get_top_DIE().attributes.get('DW_AT_name')
    return decode_name(top_name.value if top_name is not None else None)


def _coverage_for_die(
    cu: CompileUnit,
    cu_name: str | None,
    cu_base: int | None,
    die: DIE,
    range_lists: RangeLists | RangeListsPair | None,
) -> FunctionCoverage | None:
    name_attr = die.attributes.get('DW_AT_name')
    name = decode_name(name_attr.value if name_attr is not None else None)

    ranges_attr = die.attributes.get('DW_AT_ranges')
    if ranges_attr is not None and range_lists is not None:
        outcome = range_lists.get_range_list_outcome_at_offset(
            ranges_attr.value, cu)
        intervals = resolve_range_entries(outcome.entries, cu_base)
        return FunctionCoverage(
            cu_offset=cu.cu_offset,
            cu_name=cu_name,
            die_offset=die.offset,
            tag=_die_tag(die),
            name=name,
            intervals=intervals,
            source='DW_AT_ranges',
            complete=outcome.complete,
            diagnostic=outcome.diagnostic)

    low_pc_attr = die.attributes.get('DW_AT_low_pc')
    high_pc_attr = die.attributes.get('DW_AT_high_pc')
    if low_pc_attr is not None and high_pc_attr is not None:
        low_pc = low_pc_attr.value
        if describe_form_class(high_pc_attr.form) == 'address':
            high_pc = high_pc_attr.value
        else:
            # DW_AT_high_pc as a constant is an offset from DW_AT_low_pc.
            high_pc = low_pc + high_pc_attr.value
        return FunctionCoverage(
            cu_offset=cu.cu_offset,
            cu_name=cu_name,
            die_offset=die.offset,
            tag=_die_tag(die),
            name=name,
            intervals=(CoverageInterval(low_pc, high_pc),),
            source='DW_AT_low_pc',
            complete=True)
    return None


_ADDRESS_TAGS = ('DW_TAG_subprogram', 'DW_TAG_compile_unit')


def iter_function_coverage(dwarfinfo: DWARFInfo) -> Iterator[FunctionCoverage]:
    """Yield FunctionCoverage records for every compile unit and
    subprogram DIE that carries address/range data, in CU/DIE order.

    This is the streaming sequential summary: it seeks directly to each
    referenced range list and never scans the whole debug section.
    """
    range_lists = dwarfinfo.range_lists()
    for cu in dwarfinfo.iter_CUs():
        cu_name = _cu_name(cu)
        cu_base = _cu_default_base(cu.get_top_DIE())
        for die in cu.iter_DIEs():
            if die.tag not in _ADDRESS_TAGS:
                continue
            record = _coverage_for_die(cu, cu_name, cu_base, die, range_lists)
            if record is not None:
                yield record


class CoverageIndex:
    """Memory-lean random address index backed by a DWARFInfo context.

    Construction performs the same DIE/range walk as the sequential
    summary but retains only one coarse span per address-bearing DIE.
    ``lookup`` narrows candidates with a sorted span catalog plus a
    max-end segment tree and then re-resolves the candidate DIEs through
    the shared safe decoder, so returned records are identical to what
    the sequential summary produces for the same address.
    """

    def __init__(self, dwarfinfo: DWARFInfo) -> None:
        self._dwarfinfo = dwarfinfo
        self._range_lists = dwarfinfo.range_lists()
        spans: list[_Span] = []
        for cu in dwarfinfo.iter_CUs():
            cu_name = _cu_name(cu)
            cu_base = _cu_default_base(cu.get_top_DIE())
            for die in cu.iter_DIEs():
                if die.tag not in _ADDRESS_TAGS:
                    continue
                record = _coverage_for_die(
                    cu, cu_name, cu_base, die, self._range_lists)
                if record is None or not record.intervals:
                    continue
                begin = min(interval.begin for interval in record.intervals)
                end = max(interval.end for interval in record.intervals)
                spans.append(_Span(begin, end, cu.cu_offset, die.offset))
        spans.sort(key=lambda span: (span.begin, span.end))
        self._spans = spans
        self._begins = [span.begin for span in spans]

        size = 1
        while size < len(spans):
            size <<= 1
        self._tree_size = size
        self._max_end = [0] * (2 * size)
        for index, span in enumerate(spans):
            self._max_end[size + index] = span.end
        for node in range(size - 1, 0, -1):
            left = self._max_end[node * 2]
            right = self._max_end[node * 2 + 1]
            self._max_end[node] = left if left >= right else right

    @classmethod
    def build(cls, dwarfinfo: DWARFInfo) -> CoverageIndex:
        return cls(dwarfinfo)

    @property
    def span_count(self) -> int:
        return len(self._spans)

    def _candidate_span_indices(self, address: int) -> list[int]:
        """Indices of spans with begin <= address and end > address."""
        spans = self._spans
        if not spans:
            return []
        prefix_end = bisect_right(self._begins, address)
        if prefix_end == 0:
            return []
        candidates: list[int] = []

        def walk(node: int, lo: int, hi: int) -> None:
            if lo >= prefix_end or self._max_end[node] <= address:
                return
            if hi - lo == 1:
                if lo < len(spans) and spans[lo].end > address:
                    candidates.append(lo)
                return
            mid = (lo + hi) // 2
            walk(node * 2, lo, mid)
            walk(node * 2 + 1, mid, hi)

        walk(1, 0, self._tree_size)
        return candidates

    def lookup(self, address: int) -> list[FunctionCoverage]:
        """Return every coverage record whose provable intervals contain
        ``address`` (begin inclusive, end exclusive), de-duplicated in
        span order. Damaged units only match their own provable prefix;
        stolen neighbor intervals are absent by construction.
        """
        results: list[FunctionCoverage] = []
        seen: set[tuple[int, int]] = set()
        for span_index in self._candidate_span_indices(address):
            span = self._spans[span_index]
            cu = self._dwarfinfo.get_CU_at(span.cu_offset)
            die = cu.get_DIE_from_refaddr(span.die_offset)
            record = _coverage_for_die(
                cu, _cu_name(cu), _cu_default_base(cu.get_top_DIE()),
                die, self._range_lists)
            if record is None:
                continue
            if not any(interval.begin <= address < interval.end
                       for interval in record.intervals):
                continue
            key = (record.cu_offset, record.die_offset)
            if key not in seen:
                seen.add(key)
                results.append(record)
        return results


def coverage_for_address(dwarfinfo: DWARFInfo, address: int) -> list[FunctionCoverage]:
    """Convenience one-shot random address query."""
    return CoverageIndex.build(dwarfinfo).lookup(address)
