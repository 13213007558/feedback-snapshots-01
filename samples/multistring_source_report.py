#!/usr/bin/env python
# -*- coding: utf-8 -*-
"""Print REG_MULTI_SZ source-range reports for a registry hive.

For every (or the selected) RegMultiSZ value, the report lists each logical
element with the absolute hive-file byte ranges of its content and terminator,
the list terminator, trailing padding, and the storage segments (inline
VK field, single data cell, or db/DBIndirect large-data segments).  The
existing ``RegistryValue.value()`` decoding is not changed; this script only
consumes the optional provenance report.

Examples
--------
::

    python samples/multistring_source_report.py tests/reg_samples/UNICODE_TESTS
    python samples/multistring_source_report.py \\
        testing/reg_samples/multistring_sources/acceptance-multistring.hive \\
        --value SurrogateSplit
    python samples/multistring_source_report.py <hive> --json > report.json
"""
from __future__ import print_function

import argparse
import json
import sys

from Registry import Registry
from Registry.RegistryParse import RegMultiSZ


def iter_keys(root):
    stack = [root]
    while stack:
        key = stack.pop()
        yield key
        try:
            stack.extend(key.subkeys())
        except Exception:
            # A malformed subkey list must not hide reports from earlier keys.
            continue


def collect(registry, key_path=None, value_name=None):
    if key_path:
        keys = [registry.open(key_path)]
    else:
        keys = iter_keys(registry.root())

    records = []
    for key in keys:
        try:
            values = key.values()
        except Exception:
            continue
        for value in values:
            if value.value_type() != RegMultiSZ:
                continue
            if value_name is not None and value.name() != value_name:
                continue
            report = value.multistring_source_report()
            records.append({
                "key": key.path(),
                "value": value.name(),
                "value_type": value.value_type_str(),
                "decoded": value.value(),
                "report": report.to_dict(),
                "render": report.render(),
            })
    return records


def main(argv=None):
    parser = argparse.ArgumentParser(
        description="Report exact source byte ranges for REG_MULTI_SZ elements.")
    parser.add_argument("hive", help="path to the Windows registry hive file")
    parser.add_argument("--key", default=None,
                        help="limit to the given key path (default: walk all keys)")
    parser.add_argument("--value", default=None,
                        help="limit to the named value (default: all MultiSZ values)")
    parser.add_argument("--json", action="store_true",
                        help="emit machine-readable JSON instead of the text report")
    args = parser.parse_args(argv)

    registry = Registry.Registry(args.hive)
    records = collect(registry, key_path=args.key, value_name=args.value)

    if args.json:
        print(json.dumps(records, ensure_ascii=False, indent=2))
        return 0

    if not records:
        print("No RegMultiSZ values matched the selection in %s" % args.hive)
        return 1

    for record in records:
        print("=" * 78)
        print("Key:   %s" % record["key"])
        print("Value: %s (%s)" % (record["value"], record["value_type"]))
        print("Legacy decoding (value.value()): %r" % record["decoded"])
        print(record["render"])
    print("=" * 78)
    print("%d RegMultiSZ value(s) reported." % len(records))
    return 0


if __name__ == "__main__":
    sys.exit(main())
