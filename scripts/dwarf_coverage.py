#!/usr/bin/env python3
#-------------------------------------------------------------------------------
# dwarf_coverage.py - Function coverage table from DWARF address/range data.
#
# Usage (run from the repository root or directly by path):
#   python scripts/dwarf_coverage.py summary <elf-file> [--json]
#   python scripts/dwarf_coverage.py lookup  <elf-file> <addr> [<addr> ...]
#                                            [--json] [--strict]
#   python scripts/dwarf_coverage.py <elf-file>            # defaults to summary
#
# The sequential summary and the random address lookup use the same resolved
# coverage records. A truncated range table is reported with its CU identity
# and read boundary; intervals belonging to adjacent CUs are never borrowed.
#
# This code is in the public domain
#-------------------------------------------------------------------------------
from __future__ import annotations

import argparse
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from elftools.common.exceptions import ELFError
from elftools.elf.elffile import ELFFile
from elftools.dwarf.coverage import CoverageIndex, FunctionCoverage, iter_function_coverage


def _hex(value: int | None) -> str | None:
    return None if value is None else hex(value)


def _diagnostic_dict(diagnostic) -> dict | None:
    if diagnostic is None:
        return None
    return {
        'reason': diagnostic.reason,
        'section': diagnostic.section,
        'version': diagnostic.version,
        'list_offset': _hex(diagnostic.list_offset),
        'boundary_offset': _hex(diagnostic.boundary_offset),
        'cu_offset': _hex(diagnostic.cu_offset),
        'recovered_count': diagnostic.recovered_count,
        'message': diagnostic.message,
    }


def _record_dict(record: FunctionCoverage) -> dict:
    return {
        'cu_offset': _hex(record.cu_offset),
        'cu_name': record.cu_name,
        'die_offset': _hex(record.die_offset),
        'tag': record.tag,
        'name': record.name,
        'source': record.source,
        'complete': record.complete,
        'intervals': [[_hex(iv.begin), _hex(iv.end)] for iv in record.intervals],
        'diagnostic': _diagnostic_dict(record.diagnostic),
    }


def _emit_diagnostic_stderr(record: FunctionCoverage) -> None:
    diag = record.diagnostic
    if diag is None:
        return
    print(
        f"DIAGNOSTIC cu_offset={_hex(diag.cu_offset)} "
        f"cu_name={record.cu_name!r} section={diag.section} version={diag.version} "
        f"reason={diag.reason} list_offset={_hex(diag.list_offset)} "
        f"boundary_offset={_hex(diag.boundary_offset)} "
        f"recovered_entries={diag.recovered_count}",
        file=sys.stderr)


def _print_record_text(record: FunctionCoverage) -> None:
    name = record.name or '<unnamed>'
    intervals = ' '.join(f'[{_hex(iv.begin)}, {_hex(iv.end)})'
                         for iv in record.intervals) or '<no provable intervals>'
    status = 'complete' if record.complete else 'TRUNCATED prefix'
    print(f"CU {record.cu_name or '<unknown>'} cu_offset={_hex(record.cu_offset)} "
          f"{record.tag} {name!r} die_offset={_hex(record.die_offset)} "
          f"source={record.source} [{status}]")
    print(f"  ranges: {intervals}")
    if record.diagnostic is not None:
        print(f"  diagnostic: {record.diagnostic.message}")
        _emit_diagnostic_stderr(record)


def cmd_summary(path: str, as_json: bool, strict: bool) -> int:
    with open(path, 'rb') as stream:
        elffile = ELFFile(stream)
        dwarfinfo = elffile.get_dwarf_info()
        records = iter_function_coverage(dwarfinfo)

        if as_json:
            payload_records = [_record_dict(record) for record in records]
            incomplete = sum(1 for item in payload_records if not item['complete'])
            payload = {
                'file': path,
                'record_count': len(payload_records),
                'truncated_count': incomplete,
                'records': payload_records,
            }
            print(json.dumps(payload, indent=2, ensure_ascii=False))
            return 2 if strict and incomplete else 0

        count = 0
        incomplete = 0
        for record in records:
            count += 1
            if not record.complete:
                incomplete += 1
            _print_record_text(record)
        print(f"Coverage summary for {path}: {count} address-bearing DIE(s), "
              f"{incomplete} truncated table(s)")
        if incomplete:
            print(f"\n{incomplete} unit(s) have incomplete range tables; "
                  f"only their provable prefixes are reported.", file=sys.stderr)
        return 2 if strict and incomplete else 0


def cmd_lookup(path: str, addresses: list[int], as_json: bool, strict: bool) -> int:
    with open(path, 'rb') as stream:
        elffile = ELFFile(stream)
        dwarfinfo = elffile.get_dwarf_info()
        index = CoverageIndex.build(dwarfinfo)

        if as_json:
            queries = []
            for address in addresses:
                matches = index.lookup(address)
                queries.append({
                    'address': hex(address),
                    'matches': [_record_dict(record) for record in matches],
                })
            truncated_matches = any(not record.complete
                                    for address in addresses
                                    for record in index.lookup(address))
            print(json.dumps({'file': path, 'queries': queries},
                             indent=2, ensure_ascii=False))
        else:
            truncated_matches = False
            for address in addresses:
                matches = index.lookup(address)
                if not matches:
                    print(f"address {hex(address)} -> no provable function/CU range")
                    continue
                for record in matches:
                    if not record.complete:
                        truncated_matches = True
                        _emit_diagnostic_stderr(record)
                    intervals = ' '.join(
                        f'[{_hex(iv.begin)}, {_hex(iv.end)})'
                        for iv in record.intervals
                        if iv.begin <= address < iv.end) or '<range>'
                    flag = ' [TRUNCATED]' if not record.complete else ''
                    print(f"address {hex(address)} -> "
                          f"{record.cu_name or '<unknown>'} / {record.name or record.tag} "
                          f"({record.tag}, cu_offset={_hex(record.cu_offset)}, "
                          f"die_offset={_hex(record.die_offset)}){flag}")
                    print(f"    containing interval(s): {intervals}")

    if strict and truncated_matches:
        return 2
    return 0


def _parse_address(text: str) -> int:
    try:
        return int(text, 0)
    except ValueError as exc:
        raise argparse.ArgumentTypeError(f"invalid address: {text!r}") from exc


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description='DWARF function coverage table and random address lookup.')
    parser.add_argument('command', nargs='?', default='summary',
                        choices=('summary', 'lookup'),
                        help='summary (default) or lookup')
    parser.add_argument('file', help='ELF/DWARF debug file')
    parser.add_argument('addresses', nargs='*', type=_parse_address,
                        help='addresses for lookup mode (decimal or 0x..)')
    parser.add_argument('--json', action='store_true', help='emit JSON')
    parser.add_argument('--strict', action='store_true',
                        help='exit with status 2 when a truncated table is reported')
    args = parser.parse_args(argv)

    if args.command == 'lookup' and not args.addresses:
        parser.error('lookup requires at least one address')

    try:
        if args.command == 'lookup':
            return cmd_lookup(args.file, args.addresses, args.json, args.strict)
        return cmd_summary(args.file, args.json, args.strict)
    except BrokenPipeError:
        # Output was closed by the consumer (e.g. piping to head); exit quietly.
        raise
    except (ELFError, OSError) as exc:
        print(f"dwarf_coverage: {type(exc).__name__}: {exc}", file=sys.stderr)
        return 1


if __name__ == '__main__':
    try:
        raise SystemExit(main())
    except BrokenPipeError:
        # Flushing the broken stdout at interpreter shutdown would print a
        # noisy traceback; redirect it to /dev/null and exit successfully.
        try:
            devnull = os.open(os.devnull, os.O_WRONLY)
            os.dup2(devnull, sys.stdout.fileno())
        except OSError:
            pass
        raise SystemExit(0)
