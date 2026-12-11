#-------------------------------------------------------------------------------
# elftools: dwarf/lineprogram.py
#
# DWARF line number program
#
# Eli Bendersky (eliben@gmail.com)
# This code is in the public domain
#-------------------------------------------------------------------------------
from __future__ import annotations

import copy
import os
from functools import cached_property
from typing import IO, TYPE_CHECKING, Any, NamedTuple

from ..common.exceptions import DWARFError, ELFParseError
from ..common.utils import struct_parse
from .constants import DW_LNE, DW_LNS

if TYPE_CHECKING:
    from ..construct.lib.container import Container
    from .structs import DWARFStructs


# LineProgramEntry - an entry in the line program.
# A line program is a sequence of encoded entries. Some of these entries add a
# new LineState (mapping between line and address), and some don't.
#
# command:
#   The command/opcode - always numeric. For standard commands - it's the opcode
#   that can be matched with one of the DW_LNS constants. For extended commands
#   it's the extended opcode that can be matched with one of the DW_LNE
#   constants. For special commands, it's the opcode itself.
#
# args:
#   A list of decoded arguments of the command.
#
# is_extended:
#   Since extended commands are encoded by a zero followed by an extended
#   opcode, and these extended opcodes overlap with other opcodes, this
#   flag is needed to mark that the command has an extended opcode.
#
# state:
#   For commands that add a new state, it's the relevant LineState object.
#   For commands that don't add a new state, it's None.
#
class LineProgramEntry(NamedTuple):
    command: int
    is_extended: bool
    args: list[int]
    state: LineState | None


class LineProgramDiagnostic(NamedTuple):
    """ Describes why a line program stopped before its declared end.

        Offsets are relative to the start of .debug_line, the same base as
        DW_AT_stmt_list. ``trusted_end`` is the first offset whose meaning
        cannot be proven; rows at or after it are never returned.
    """
    reason: str
    section_name: str | None
    program_offset: int
    command_offset: int
    extended_opcode: int | None
    declared_length: int | None
    declared_end: int | None
    boundary_offset: int | None
    trusted_end: int
    recovered_count: int
    message: str


class LineProgramOutcome(NamedTuple):
    """ Result of decoding a line program that may be incomplete.

        ``entries`` holds only the provable prefix; ``complete`` is True when
        the declared end of the unit was reached.
    """
    entries: list[LineProgramEntry]
    complete: bool
    diagnostic: LineProgramDiagnostic | None


class LineState:
    """ Represents a line program state (or a "row" in the matrix
        describing debug location information for addresses).
        The instance variables of this class are the "state machine registers"
        described in section 6.2.2 of DWARFv3
    """
    def __init__(self, default_is_stmt: int) -> None:
        self.address = 0
        self.file = 1
        self.line = 1
        self.column = 0
        self.op_index = 0
        self.is_stmt = default_is_stmt
        self.basic_block = False
        self.end_sequence = False
        self.prologue_end = False
        self.epilogue_begin = False
        self.isa = 0
        self.discriminator = 0

    def __repr__(self) -> str:
        return '\n'.join((
            f'<LineState {id(self):x}:',
            f'  address = 0x{self.address:x}',
            *(
                f'  {attr} = {getattr(self, attr)}'
                for attr in ('file', 'line', 'column', 'is_stmt', 'basic_block',
                    'end_sequence', 'prologue_end', 'epilogue_begin', 'isa',
                    'discriminator')
            ),
            '>',
        ))


class LineProgram:
    """ Builds a "line table", which is essentially the matrix described
        in section 6.2 of DWARFv3. It's a list of LineState objects,
        sorted by increasing address, so it can be used to obtain the
        state information for each address.
    """
    def __init__(
        self,
        header: Container,
        stream: IO[bytes],
        structs: DWARFStructs,
        program_start_offset: int,
        program_end_offset: int,
        *,
        hard_end_offset: int | None = None,
        section_name: str | None = None,
        cu_offset: int | None = None,
    ) -> None:
        """
            header:
                The header of this line program. Note: LineProgram may modify
                its header by appending file entries if DW_LNE.define_file
                instructions are encountered.

            stream:
                The stream this program can be read from.

            structs:
                A DWARFStructs instance suitable for this line program

            program_{start|end}_offset:
                Offset in the debug_line section stream where this program
                starts (the actual program, after the header), and where it
                ends.
                The actual range includes start but not end: [start, end - 1]

            hard_end_offset:
                Optional offset of the next line program in the section. When
                a damaged unit_length claims bytes that belong to a neighbour,
                decoding stops here instead. Ignored when it does not lie
                before program_end_offset.

            section_name, cu_offset:
                Optional annotations used only in diagnostics.
        """
        self.stream = stream
        self.header = header
        self.structs = structs
        self.program_start_offset = program_start_offset
        self.program_end_offset = program_end_offset
        self.hard_end_offset = hard_end_offset
        self.section_name = section_name
        self.cu_offset = cu_offset

    def get_entries(self) -> list[LineProgramEntry]:
        """ Get the decoded entries for this line program. Return a list of
            LineProgramEntry objects.
            Note that this contains more information than absolutely required
            for the line table. The line table can be easily extracted from
            the list of entries by looking only at entries with non-None
            state. The extra information is mainly for the purposes of display
            with readelf and debugging.

            Only fully decodable entries are returned. A damaged unit stops
            at the earliest boundary that cannot be proven, so it never
            returns rows that belong to an adjacent line program.
        """
        return self._decode_line_program.entries

    def get_entries_outcome(self) -> LineProgramOutcome:
        """ Get the decoded entries together with completeness information.

            Use this to obtain the provable prefix and, for a damaged unit,
            the diagnostic naming the extended opcode and trusted boundary.
        """
        return self._decode_line_program

    def get_diagnostic(self) -> LineProgramDiagnostic | None:
        """ Return the diagnostic for an incomplete program, or None when
            the whole program was decoded.
        """
        return self._decode_line_program.diagnostic

    def is_complete(self) -> bool:
        """ Return whether the whole declared line program was decoded.
        """
        return self._decode_line_program.complete

    def get_file_line_for_address(self, address: int) -> tuple[Container, int] | None:
        """ Resolve an address to the file entry and line of the covering row.

            This walks exactly the same decoded prefix as get_entries(), so a
            single-address query and a full traversal of the unit agree. An
            address only covered after an undecodable extended opcode has no
            answer and returns None.
        """
        delta = 1 if self.header.version < 5 else 0
        prevstate = None
        for entry in self.get_entries():
            state = entry.state
            if state is None:
                continue
            if prevstate is not None and prevstate.address <= address < state.address:
                return self['file_entry'][prevstate.file - delta], prevstate.line
            if state.end_sequence:
                prevstate = None
            else:
                prevstate = state
        return None

    #------ PRIVATE ------#

    def __getitem__(self, name: str) -> Any:
        """ Implement dict-like access to header entries
        """
        return self.header[name]

    @cached_property
    def _stream_end(self) -> int:
        """ End of the backing section, independent of the declared unit
            length. A truncated archive may preserve less than promised.
        """
        pos = self.stream.tell()
        try:
            self.stream.seek(0, os.SEEK_END)
            return self.stream.tell()
        finally:
            self.stream.seek(pos)

    @cached_property
    def _decode_line_program(self) -> LineProgramOutcome:
        entries: list[LineProgramEntry] = []
        state = LineState(self.header['default_is_stmt'])

        # The smallest boundary is the first offset whose ownership cannot be
        # proven. Never read at or beyond it.
        bounds = [self.program_end_offset, self._stream_end]
        if (self.hard_end_offset is not None
                and self.hard_end_offset > self.program_start_offset):
            bounds.append(self.hard_end_offset)
        effective_end = min(bounds)

        def add_entry_new_state(cmd: int, args: list[int], is_extended: bool = False) -> None:
            # Add an entry that sets a new state.
            # After adding, clear some state registers.
            entries.append(LineProgramEntry(
                cmd, is_extended, args, copy.copy(state)))
            state.discriminator = 0
            state.basic_block = False
            state.prologue_end = False
            state.epilogue_begin = False

        def add_entry_old_state(cmd: int, args: list[int], is_extended: bool = False) -> None:
            # Add an entry that doesn't visibly set a new state
            entries.append(LineProgramEntry(cmd, is_extended, args, None))

        def truncation(
            reason: str,
            command_offset: int,
            *,
            extended_opcode: int | None = None,
            declared_length: int | None = None,
            declared_end: int | None = None,
            detail: str = '',
        ) -> LineProgramOutcome:
            section = self.section_name or '.debug_line'
            unit = (f" for CU at .debug_info offset 0x{self.cu_offset:x}"
                    if self.cu_offset is not None else '')
            if declared_end is None:
                extent = 'declared extent is unavailable'
            else:
                extent = f"declared extent ends at offset 0x{declared_end:x}"
            opcode_text = (f" 0x{extended_opcode:02x}"
                           if extended_opcode is not None else '')
            message = (
                f"{section}: line program at offset 0x{self.program_start_offset:x}"
                f"{unit} is incomplete at offset 0x{command_offset:x}"
                f" (extended opcode{opcode_text}; {extent}; "
                f"trusted boundary 0x{effective_end:x})"
                + (f": {detail}" if detail else '')
                + f"; only the {len(entries)} fully decoded preceding entr"
                + ('y is' if len(entries) == 1 else 'ies are') + ' provable')
            return LineProgramOutcome(
                entries, False,
                LineProgramDiagnostic(
                    reason=reason,
                    section_name=self.section_name,
                    program_offset=self.program_start_offset,
                    command_offset=command_offset,
                    extended_opcode=extended_opcode,
                    declared_length=declared_length,
                    declared_end=declared_end,
                    boundary_offset=effective_end,
                    trusted_end=command_offset,
                    recovered_count=len(entries),
                    message=message))

        def boundary_reason() -> str:
            # The declared unit end takes precedence when it coincides with a
            # neighbour: the unit itself says its bytes stop here.
            if effective_end == self.program_end_offset:
                return 'unit_end'
            if self.hard_end_offset is not None and effective_end == self.hard_end_offset:
                return 'next_unit'
            return 'section_end'

        offset = self.program_start_offset
        while offset < effective_end:
            command_start = offset
            before = len(entries)
            try:
                opcode: int = struct_parse(
                    self.structs.the_Dwarf_uint8,
                    self.stream,
                    offset)
            except ELFParseError as exc:
                return truncation(
                    boundary_reason(), command_start,
                    detail=f"the opcode could not be read: {exc}")

            # As an exercise in avoiding premature optimization, if...elif
            # chains are used here for standard and extended opcodes instead
            # of dispatch tables. This keeps the code much cleaner. Besides,
            # the majority of instructions in a typical program are special
            # opcodes anyway.
            if opcode >= self.header['opcode_base']:
                # Special opcode (follow the recipe in 6.2.5.1)
                maximum_operations_per_instruction: int = self['maximum_operations_per_instruction']
                adjusted_opcode: int = opcode - self['opcode_base']
                operation_advance: int = adjusted_opcode // self['line_range']
                address_addend: int = (
                    self['minimum_instruction_length'] *
                        ((state.op_index + operation_advance) //
                          maximum_operations_per_instruction))
                state.address += address_addend
                state.op_index = (state.op_index + operation_advance) % maximum_operations_per_instruction
                line_addend: int = self['line_base'] + (adjusted_opcode % self['line_range'])
                state.line += line_addend
                add_entry_new_state(
                    opcode, [line_addend, address_addend, state.op_index])
                offset += 1
            elif opcode == 0:
                # Extended opcode: a zero byte, then a ULEB length counting
                # the extended opcode byte and its operands, then the opcode.
                try:
                    inst_len: int = struct_parse(
                        self.structs.the_Dwarf_uleb128, self.stream,
                        command_start + 1)
                except ELFParseError as exc:
                    return truncation(
                        'short_read', command_start,
                        detail=f"the extended-opcode length could not be read: {exc}")
                after_length = self.stream.tell()
                if after_length >= effective_end:
                    # The length field itself consumed the last preserved
                    # byte; no part of the instruction body is provable.
                    reason = (boundary_reason()
                              if after_length == effective_end else 'short_read')
                    return truncation(
                        reason, command_start,
                        declared_length=inst_len,
                        detail='the extended opcode byte is not preserved')
                if inst_len == 0:
                    return truncation(
                        'zero_length', command_start,
                        declared_length=0,
                        declared_end=after_length,
                        detail='the declared length does not include the '
                               'extended opcode byte')
                try:
                    ex_opcode: int = struct_parse(
                        self.structs.the_Dwarf_uint8, self.stream,
                        after_length)
                except ELFParseError as exc:
                    return truncation(
                        'short_read', command_start,
                        declared_length=inst_len,
                        detail=f"the extended opcode could not be read: {exc}")

                declared_end = after_length + inst_len
                if declared_end > effective_end:
                    return truncation(
                        boundary_reason(), command_start,
                        extended_opcode=ex_opcode,
                        declared_length=inst_len,
                        declared_end=declared_end,
                        detail=('the extension crosses the declared end of '
                                'this unit' if boundary_reason() == 'unit_end'
                                else 'only part of the declared extension is '
                                     'preserved'))

                operand_start = after_length + 1

                def read_operand(parser: Any, what: str) -> tuple[Any, LineProgramOutcome | None]:
                    try:
                        value = struct_parse(parser, self.stream, operand_start)
                    except ELFParseError as exc:
                        return None, truncation(
                            'short_read', command_start,
                            extended_opcode=ex_opcode,
                            declared_length=inst_len,
                            declared_end=declared_end,
                            detail=f"the {what} could not be read: {exc}")
                    if self.stream.tell() > declared_end:
                        return None, truncation(
                            'operand_overrun', command_start,
                            extended_opcode=ex_opcode,
                            declared_length=inst_len,
                            declared_end=declared_end,
                            detail=f"the {what} is longer than the declared "
                                   'extension')
                    return value, None

                if ex_opcode == DW_LNE.end_sequence:
                    state.end_sequence = True
                    state.is_stmt = 0
                    add_entry_new_state(ex_opcode, [], is_extended=True)
                    # reset state
                    state = LineState(self.header['default_is_stmt'])
                elif ex_opcode == DW_LNE.set_address:
                    operand, failure = read_operand(
                        self.structs.the_Dwarf_target_addr, 'address operand')
                    if failure is not None:
                        return failure
                    state.address = operand
                    add_entry_old_state(ex_opcode, [operand], is_extended=True)
                elif ex_opcode == DW_LNE.define_file:
                    operand, failure = read_operand(
                        self.structs.Dwarf_lineprog_file_entry, 'file entry')
                    if failure is not None:
                        return failure
                    self['file_entry'].append(operand)
                    add_entry_old_state(ex_opcode, [operand], is_extended=True)
                elif ex_opcode == DW_LNE.set_discriminator:
                    operand, failure = read_operand(
                        self.structs.the_Dwarf_uleb128, 'discriminator')
                    if failure is not None:
                        return failure
                    state.discriminator = operand
                else:
                    # An extension this parser does not interpret. Its
                    # declared extent is fully inside this unit, so skip the
                    # payload without reading it and continue with the next
                    # instruction of the same program.
                    pass
                offset = declared_end
            else: # 0 < opcode < opcode_base
                # Standard opcode
                try:
                    if opcode == DW_LNS.copy:
                        add_entry_new_state(opcode, [])
                    elif opcode == DW_LNS.advance_pc:
                        operand = struct_parse(self.structs.the_Dwarf_uleb128,
                                               self.stream)
                        address_addend = (
                            operand * self.header['minimum_instruction_length'])
                        state.address += address_addend
                        add_entry_old_state(opcode, [address_addend])
                    elif opcode == DW_LNS.advance_line:
                        operand = struct_parse(self.structs.the_Dwarf_sleb128,
                                               self.stream)
                        state.line += operand
                    elif opcode == DW_LNS.set_file:
                        operand = struct_parse(self.structs.the_Dwarf_uleb128,
                                               self.stream)
                        state.file = operand
                        add_entry_old_state(opcode, [operand])
                    elif opcode == DW_LNS.set_column:
                        operand = struct_parse(self.structs.the_Dwarf_uleb128,
                                               self.stream)
                        state.column = operand
                        add_entry_old_state(opcode, [operand])
                    elif opcode == DW_LNS.negate_stmt:
                        state.is_stmt = not state.is_stmt
                        add_entry_old_state(opcode, [])
                    elif opcode == DW_LNS.set_basic_block:
                        state.basic_block = True
                        add_entry_old_state(opcode, [])
                    elif opcode == DW_LNS.const_add_pc:
                        adjusted_opcode = 255 - self['opcode_base']
                        address_addend = ((adjusted_opcode // self['line_range']) *
                                          self['minimum_instruction_length'])
                        state.address += address_addend
                        add_entry_old_state(opcode, [address_addend])
                    elif opcode == DW_LNS.fixed_advance_pc:
                        operand = struct_parse(self.structs.the_Dwarf_uint16,
                                               self.stream)
                        state.address += operand
                        add_entry_old_state(opcode, [operand])
                    elif opcode == DW_LNS.set_prologue_end:
                        state.prologue_end = True
                        add_entry_old_state(opcode, [])
                    elif opcode == DW_LNS.set_epilogue_begin:
                        state.epilogue_begin = True
                        add_entry_old_state(opcode, [])
                    elif opcode == DW_LNS.set_isa:
                        operand = struct_parse(self.structs.the_Dwarf_uleb128,
                                               self.stream)
                        state.isa = operand
                        add_entry_old_state(opcode, [operand])
                    else:
                        raise DWARFError(f"Invalid standard line program opcode: {opcode}")
                except ELFParseError as exc:
                    del entries[before:]
                    return truncation(
                        'short_read', command_start,
                        detail=f"the standard instruction could not be "
                               f"decoded: {exc}")

                offset = self.stream.tell()
                if offset > effective_end:
                    # The instruction extends into bytes that do not belong
                    # to this program; its row is not provable.
                    del entries[before:]
                    return truncation(
                        boundary_reason(), command_start,
                        detail='a standard instruction crosses the trusted '
                               'boundary')

        if offset < self.program_end_offset:
            # The declared unit continues but a tighter boundary was reached.
            return truncation(
                boundary_reason(), offset,
                declared_length=self.program_end_offset - offset,
                declared_end=self.program_end_offset,
                detail='no further bytes belong to this line program')
        return LineProgramOutcome(entries, True, None)
