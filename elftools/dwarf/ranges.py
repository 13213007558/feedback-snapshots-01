#-------------------------------------------------------------------------------
# elftools: dwarf/ranges.py
#
# DWARF ranges section decoding (.debug_ranges)
#
# Eli Bendersky (eliben@gmail.com)
# This code is in the public domain
#-------------------------------------------------------------------------------
from __future__ import annotations

import os
from typing import IO, TYPE_CHECKING, NamedTuple, NoReturn

from ..common.exceptions import DWARFError, ELFParseError
from ..common.utils import struct_parse
from .dwarf_util import _iter_CUs_in_section

if TYPE_CHECKING:
    from collections.abc import Callable, Iterator

    from ..construct.lib.container import Container
    from .compileunit import CompileUnit
    from .dwarfinfo import DWARFInfo
    from .structs import DWARFStructs


class RangeEntry(NamedTuple):
    entry_offset: int
    entry_length: int
    begin_offset: int
    end_offset: int
    is_absolute: bool


class BaseAddressEntry(NamedTuple):
    entry_offset: int
    base_address: int


class RangeListDiagnostic(NamedTuple):
    """Describes why a range list could not be decoded to its terminator.

    The offsets are relative to the start of the range/rnglists section,
    matching the offsets used by DW_AT_ranges. ``boundary_offset`` is the
    read boundary that stopped decoding (section end, an explicit bound,
    or the start of another CU's referenced table).
    """
    reason: str
    section: str | None
    version: int
    list_offset: int
    boundary_offset: int | None
    cu_offset: int | None
    recovered_count: int
    message: str


class RangeListOutcome(NamedTuple):
    """Result of a bounded range-list decode.

    ``entries`` always contains only the entries that were fully decoded
    before the boundary -- the provable prefix of the requested list.
    ``complete`` is True when the list terminator was reached.
    """
    entries: list[RangeEntry | BaseAddressEntry]
    complete: bool
    diagnostic: RangeListDiagnostic | None


class _Truncation(NamedTuple):
    reason: str
    boundary_offset: int | None
    cu_offset: int | None
    message: str


class RangeListTruncatedError(DWARFError, ELFParseError):
    """A range list ended before its terminator or before its declared bound.

    This is the corruption-safe failure for truncated/half-preserved range
    tables. The parser never crosses the boundary into another compile
    unit's table; ``recovered`` holds the fully decoded prefix entries.
    """

    def __init__(
        self,
        message: str,
        *,
        section: str | None = None,
        version: int | None = None,
        list_offset: int | None = None,
        boundary_offset: int | None = None,
        cu_offset: int | None = None,
        reason: str = 'truncated',
        recovered: list[RangeEntry | BaseAddressEntry] | None = None,
    ) -> None:
        super().__init__(message)
        self.section = section
        self.version = version
        self.list_offset = list_offset
        self.boundary_offset = boundary_offset
        self.cu_offset = cu_offset
        self.reason = reason
        self.recovered = recovered if recovered is not None else []


# If we ever see a list with a base entry at the end, there will be an error that entry_length is not a field.

def _translate_startx_length(e: Container, cu: CompileUnit) -> RangeEntry:
    start_offset = cu.dwarfinfo.get_addr(cu, e.start_index)
    return RangeEntry(e.entry_offset, e.entry_length, start_offset, start_offset + e.length, True)

# Maps parsed entry types to RangeEntry/BaseAddressEntry objects
entry_translate: dict[str, Callable[[Container, CompileUnit], RangeEntry | BaseAddressEntry]] = {
    'DW_RLE_base_address' : lambda e, cu: BaseAddressEntry(e.entry_offset, e.address),
    'DW_RLE_offset_pair'  : lambda e, cu: RangeEntry(e.entry_offset, e.entry_length, e.start_offset, e.end_offset, False),
    'DW_RLE_start_end'    : lambda e, cu: RangeEntry(e.entry_offset, e.entry_length, e.start_address, e.end_address, True),
    'DW_RLE_start_length' : lambda e, cu: RangeEntry(e.entry_offset, e.entry_length, e.start_address, e.start_address + e.length, True),
    'DW_RLE_base_addressx': lambda e, cu: BaseAddressEntry(e.entry_offset, cu.dwarfinfo.get_addr(cu, e.index)),  # type: ignore[has-type]
    'DW_RLE_startx_endx'  : lambda e, cu: RangeEntry(e.entry_offset, e.entry_length, cu.dwarfinfo.get_addr(cu, e.start_index), cu.dwarfinfo.get_addr(cu, e.end_index), True),  # type: ignore[has-type]
    'DW_RLE_startx_length': _translate_startx_length
}

class RangeListsPair:
    """For those binaries that contain both a debug_ranges and a debug_rnglists section,
    it holds a RangeLists object for both and forwards API calls to the right one based
    on the CU version.
    """
    def __init__(
        self,
        streamv4: IO[bytes],
        streamv5: IO[bytes],
        structs: DWARFStructs,
        dwarfinfo: DWARFInfo | None = None,
    ) -> None:
        self._ranges = RangeLists(streamv4, structs, 4, dwarfinfo)
        self._rnglists = RangeLists(streamv5, structs, 5, dwarfinfo)

    def get_range_list_at_offset(
        self,
        offset: int,
        cu: CompileUnit | None = None,
        *,
        end_offset: int | None = None,
    ) -> list[RangeEntry | BaseAddressEntry]:
        """Forwards the call to either v4 section or v5 one,
        depending on DWARF version in the CU.
        """
        if cu is None:
            raise DWARFError("For this binary, \"cu\" needs to be provided")
        section = self._rnglists if cu.header.version >= 5 else self._ranges
        return section.get_range_list_at_offset(offset, cu, end_offset=end_offset)

    def get_range_list_outcome_at_offset(
        self,
        offset: int,
        cu: CompileUnit | None = None,
        *,
        end_offset: int | None = None,
    ) -> RangeListOutcome:
        """Like get_range_list_at_offset, but returns the provable prefix
        and a diagnostic instead of raising on a truncated list.
        """
        if cu is None:
            raise DWARFError("For this binary, \"cu\" needs to be provided")
        section = self._rnglists if cu.header.version >= 5 else self._ranges
        return section.get_range_list_outcome_at_offset(offset, cu, end_offset=end_offset)

    def get_range_list_at_offset_ex(self, offset: int) -> Container:
        """Gets an untranslated v5 rangelist from the v5 section.
        """
        return self._rnglists.get_range_list_at_offset_ex(offset)

    def iter_range_lists(self) -> NoReturn:
        """Tricky proposition, since the structure of ranges and rnglists
        is not identical. A realistic readelf implementation needs to be aware of both.
        """
        raise DWARFError("Iterating through two sections is not supported")

    def iter_CUs(self) -> Iterator[CompileUnit]:
        """See RangeLists.iter_CUs()

        CU structure is only present in DWARFv5 rnglists sections. A well written
        section dumper should check if one is present.
        """
        return self._rnglists.iter_CUs()

    def iter_CU_range_lists_ex(self, cu: Container) -> Iterator[CompileUnit]:
        """See RangeLists.iter_CU_range_lists_ex()

        CU structure is only present in DWARFv5 rnglists sections. A well written
        section dumper should check if one is present.
        """
        return self._rnglists.iter_CU_range_lists_ex(cu)

    def translate_v5_entry(
        self,
        entry: Container,
        cu: CompileUnit,
    ) -> RangeEntry | BaseAddressEntry:
        """Forwards a V5 entry translation request to the V5 section
        """
        return self._rnglists.translate_v5_entry(entry, cu)


class RangeLists:
    """ A single range list is a Python list consisting of RangeEntry or
        BaseAddressEntry objects.

        Since v0.29, two new parameters - version and dwarfinfo

        version is used to distinguish DWARFv5 rnglists section from
        the DWARF<=4 ranges section. Only the 4/5 distinction matters.

        The dwarfinfo is needed for enumeration, because enumeration
        requires scanning the DIEs, because ranges may overlap, even on DWARF<=4
    """
    def __init__(
        self,
        stream: IO[bytes],
        structs: DWARFStructs,
        version: int,
        dwarfinfo: DWARFInfo | None,
    ) -> None:
        self.stream = stream
        self.structs = structs
        self._max_addr = 2 ** (self.structs.address_size * 8) - 1
        self.version = version
        self._dwarfinfo = dwarfinfo
        # Cached reference index for this section version:
        # (sorted DW_AT_ranges offsets, offset -> owning CU .debug_info offset).
        # Used as an ownership boundary so a truncated list can never decode
        # another CU's table.
        self._reference_index: tuple[list[int], dict[int, int]] | None = None
        self._section_size: int | None = None

    @property
    def section_name(self) -> str:
        """Name of the backing section when the DWARFInfo context is known."""
        fallback = '.debug_rnglists' if self.version >= 5 else '.debug_ranges'
        if self._dwarfinfo is None:
            return fallback
        sec = (self._dwarfinfo.debug_rnglists_sec if self.version >= 5
               else self._dwarfinfo.debug_ranges_sec)
        if sec is not None and sec.stream is self.stream:
            return sec.name
        return fallback

    def _get_section_size(self) -> int:
        if self._section_size is None:
            pos = self.stream.tell()
            try:
                self.stream.seek(0, os.SEEK_END)
                self._section_size = self.stream.tell()
            finally:
                self.stream.seek(pos, os.SEEK_SET)
        return self._section_size

    def _get_reference_index(self) -> tuple[list[int], dict[int, int]]:
        """Map every DW_AT_ranges offset in this section version to the
        .debug_info offset of the CU that references it.

        The scan only walks the small DIE metadata (never the range section
        bytes) and is cached for the lifetime of this RangeLists object.
        """
        if self._reference_index is not None:
            return self._reference_index
        owners: dict[int, int] = {}
        if self._dwarfinfo is not None:
            want_ver5 = self.version >= 5
            for cu in self._dwarfinfo.iter_CUs():
                if (cu.header.version >= 5) != want_ver5:
                    continue
                for die in cu.iter_DIEs():
                    attr = die.attributes.get('DW_AT_ranges')
                    if attr is not None:
                        owners[attr.value] = cu.cu_offset
        ordered_offsets = sorted(owners)
        self._reference_index = (ordered_offsets, owners)
        return self._reference_index

    def get_range_list_at_offset(
        self,
        offset: int,
        cu: CompileUnit | None = None,
        *,
        end_offset: int | None = None,
    ) -> list[RangeEntry | BaseAddressEntry]:
        """ Get a range list at the given offset in the section.

            The cu argument is necessary if the ranges section is a
            DWARFv5 debug_rnglists one, and the target rangelist
            contains indirect encodings.

            ``end_offset`` optionally bounds the decode to the half-open
            section range ``[offset, end_offset)``. If the list is
            truncated (its terminator is missing before the bound, the
            section end, or another CU's referenced table), a
            RangeListTruncatedError is raised with the fully decoded
            prefix in ``recovered``.
        """
        outcome = self.get_range_list_outcome_at_offset(
            offset, cu, end_offset=end_offset)
        if outcome.diagnostic is not None:
            raise self._truncation_error(outcome.diagnostic, outcome.entries)
        return outcome.entries

    def get_range_list_outcome_at_offset(
        self,
        offset: int,
        cu: CompileUnit | None = None,
        *,
        end_offset: int | None = None,
    ) -> RangeListOutcome:
        """Decode a range list without raising on truncation.

        Returns a RangeListOutcome whose ``entries`` are the complete
        prefix provable from this unit's own bytes and whose
        ``diagnostic`` describes the read boundary when the terminator
        was not reached. No entries from adjacent CU tables are ever
        included.
        """
        self.stream.seek(offset, os.SEEK_SET)
        entries, truncation = self._parse_range_list(
            cu, start_offset=offset, end_offset=end_offset)
        if truncation is None:
            return RangeListOutcome(entries, True, None)
        cu_offset = cu.cu_offset if cu is not None else truncation.cu_offset
        diagnostic = RangeListDiagnostic(
            reason=truncation.reason,
            section=self.section_name,
            version=self.version,
            list_offset=offset,
            boundary_offset=truncation.boundary_offset,
            cu_offset=cu_offset,
            recovered_count=len(entries),
            message=truncation.message)
        return RangeListOutcome(entries, False, diagnostic)

    def _truncation_error(
        self,
        diagnostic: RangeListDiagnostic,
        recovered: list[RangeEntry | BaseAddressEntry],
    ) -> RangeListTruncatedError:
        return RangeListTruncatedError(
            diagnostic.message,
            section=diagnostic.section,
            version=diagnostic.version,
            list_offset=diagnostic.list_offset,
            boundary_offset=diagnostic.boundary_offset,
            cu_offset=diagnostic.cu_offset,
            reason=diagnostic.reason,
            recovered=recovered)

    def get_range_list_at_offset_ex(self, offset: int) -> Container:
        """Get a DWARF v5 range list, addresses and offsets unresolved,
        at the given offset in the section
        """
        return struct_parse(self.structs.Dwarf_rnglists_entries, self.stream, offset)

    def iter_range_lists(self) -> Iterator[list[RangeEntry | BaseAddressEntry]]:
        """ Yields all range lists found in the section according to readelf rules.
        Scans the DIEs for rangelist offsets, then pulls those.
        Returned rangelists are always translated into lists of BaseAddressEntry/RangeEntry objects.
        """
        # Rangelists can overlap. That is, one DIE points at the rangelist beginning, and another
        # points at the middle of the same. Therefore, enumerating them is not a well defined
        # operation - do you count those as two different (but overlapping) ones, or as a single one?
        # For debugging utility, you want two. That's what readelf does. For faithfully
        # representing the section contents, you want one.
        # That was the behaviour of pyelftools 0.28 and below - calling
        # parse until the stream end. Leaving aside the question of correctless,
        # that's uncompatible with readelf.

        ver5 = self.version >= 5
        # This maps list offset to CU
        cu_map = {die.attributes['DW_AT_ranges'].value : cu
            for cu in self._dwarfinfo.iter_CUs()  # type: ignore[union-attr] # ty: ignore[missing-union-attribute]
            for die in cu.iter_DIEs()
            if 'DW_AT_ranges' in die.attributes and (cu['version'] >= 5) == ver5}
        all_offsets = list(cu_map.keys())
        all_offsets.sort()

        for offset in all_offsets:
            # Use the outcome path so a truncated list yields only its
            # provable prefix instead of reading into a neighbor CU table.
            yield self.get_range_list_outcome_at_offset(
                offset, cu_map[offset]).entries

    def iter_CUs(self) -> Iterator[CompileUnit]:
        """For DWARF5 returns an array of objects, where each one has an array of offsets
        """
        if self.version < 5:
            raise DWARFError("CU iteration in rnglists is not supported with DWARF<5")

        assert self._dwarfinfo is not None
        structs = next(self._dwarfinfo.iter_CUs()).structs # Just pick one
        return _iter_CUs_in_section(self.stream, structs, structs.Dwarf_rnglists_CU_header)

    def iter_CU_range_lists_ex(self, cu: Container) -> Iterator[CompileUnit]:
        """For DWARF5, returns untranslated rangelists in the CU, where CU comes from iter_CUs above
        """
        stream = self.stream
        stream.seek(cu.offset_table_offset + (64 if cu.is64 else 32) * cu.offset_count)
        while stream.tell() < cu.offset_after_length + cu.unit_length:
            yield struct_parse(self.structs.Dwarf_rnglists_entries, stream)

    def translate_v5_entry(
        self,
        entry: Container,
        cu: CompileUnit,
    ) -> RangeEntry | BaseAddressEntry:
        """Translates entries in a DWARFv5 rangelist from raw parsed format to
        a list of BaseAddressEntry/RangeEntry, using the CU
        """
        return entry_translate[entry.entry_type](entry, cu)

    #------ PRIVATE ------#

    def _parse_range_list(
        self,
        cu: CompileUnit | None,
        *,
        start_offset: int,
        end_offset: int | None,
    ) -> tuple[list[RangeEntry | BaseAddressEntry], _Truncation | None]:
        """Parse one range list starting at the current stream position.

        Returns ``(entries, truncation)``. ``truncation`` is None once the
        list terminator is consumed; otherwise it describes the boundary
        that stopped the decode and the reason. Decoding is bounded by
        ``end_offset`` (when given), the section end, and the start of any
        other CU's referenced table, so a half-preserved list can never
        absorb intervals from an adjacent unit.
        """
        section_size = self._get_section_size()
        hard_end = section_size if end_offset is None else min(end_offset, section_size)

        owners: dict[int, int] | None = None
        list_owner: int | None = None
        if self._dwarfinfo is not None:
            _, owners = self._get_reference_index()
            list_owner = owners.get(start_offset)
            if list_owner is None and cu is not None:
                list_owner = cu.cu_offset

        def boundary_stop(pos: int) -> _Truncation | None:
            if pos >= hard_end:
                if end_offset is not None and end_offset <= section_size:
                    reason = 'read_boundary'
                    boundary = hard_end
                    boundary_desc = f"caller-supplied read boundary 0x{hard_end:x}"
                else:
                    reason = 'section_end'
                    boundary = section_size
                    boundary_desc = (
                        f"end of {self.section_name} (section size 0x{section_size:x})")
                unit_desc = (f" for CU at .debug_info offset 0x{list_owner:x}"
                             if list_owner is not None else "")
                return _Truncation(
                    reason=reason,
                    boundary_offset=boundary,
                    cu_offset=list_owner,
                    message=(
                        f"{self.section_name} DWARF v{self.version}: range list at "
                        f"offset 0x{start_offset:x}{unit_desc} is incomplete: reached "
                        f"{boundary_desc} before its terminator; only the fully decoded "
                        f"prefix up to offset 0x{pos:x} is provable"))
            if (owners is not None and list_owner is not None
                    and pos in owners and owners[pos] != list_owner):
                other_owner = owners[pos]
                return _Truncation(
                    reason='foreign_table',
                    boundary_offset=pos,
                    cu_offset=list_owner,
                    message=(
                        f"{self.section_name} DWARF v{self.version}: range list at "
                        f"offset 0x{start_offset:x} for CU at .debug_info offset "
                        f"0x{list_owner:x} has no terminator before another CU's "
                        f"referenced range table at offset 0x{pos:x} (CU .debug_info "
                        f"offset 0x{other_owner:x}); stopping at the unit boundary "
                        f"instead of borrowing that unit's intervals"))
            return None

        def short_read_truncation(entry_offset: int, detail: object) -> _Truncation:
            boundary = self.stream.tell()
            unit_desc = (f" for CU at .debug_info offset 0x{list_owner:x}"
                         if list_owner is not None else "")
            return _Truncation(
                reason='short_read',
                boundary_offset=boundary,
                cu_offset=list_owner,
                message=(
                    f"{self.section_name} DWARF v{self.version}: range list at "
                    f"offset 0x{start_offset:x}{unit_desc} is truncated mid-entry at "
                    f"offset 0x{entry_offset:x} (read boundary 0x{boundary:x}): {detail}; "
                    f"only complete preceding entries are reported as provable"))

        entries: list[RangeEntry | BaseAddressEntry] = []
        if self.version >= 5:
            assert cu is not None
            while True:
                pos = self.stream.tell()
                truncation = boundary_stop(pos)
                if truncation is not None:
                    return entries, truncation
                try:
                    entry = struct_parse(self.structs.Dwarf_rnglists_entry, self.stream)
                    if entry.entry_type == 'DW_RLE_end_of_list':
                        # End of list - terminator is not part of the result.
                        return entries, None
                    entries.append(entry_translate[entry.entry_type](entry, cu))
                except ELFParseError as exc:
                    return entries, short_read_truncation(pos, exc)
                except KeyError as exc:
                    # Unknown/unsupported entry encoding at the corruption
                    # boundary: keep the fully decoded prefix as provable.
                    return entries, short_read_truncation(
                        pos, f'unsupported DW_RLE entry type {exc!r}')
        else:
            while True:
                entry_offset = self.stream.tell()
                truncation = boundary_stop(entry_offset)
                if truncation is not None:
                    return entries, truncation
                try:
                    begin_offset = struct_parse(
                        self.structs.the_Dwarf_target_addr, self.stream)
                    end_offset = struct_parse(
                        self.structs.the_Dwarf_target_addr, self.stream)
                except ELFParseError as exc:
                    return entries, short_read_truncation(entry_offset, exc)
                if begin_offset == 0 and end_offset == 0:
                    # End of list - we're done.
                    return entries, None
                elif begin_offset == self._max_addr:
                    # Base address selection entry
                    entries.append(BaseAddressEntry(
                        entry_offset=entry_offset, base_address=end_offset))
                else:
                    # Range entry
                    entries.append(RangeEntry(
                        entry_offset=entry_offset,
                        entry_length=self.stream.tell() - entry_offset,
                        begin_offset=begin_offset,
                        end_offset=end_offset,
                        is_absolute=False))
        return entries, None
