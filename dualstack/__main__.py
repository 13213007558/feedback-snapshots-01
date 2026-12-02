# -*- coding: utf-8 -*-
"""Command line entry: analyze pcap/pcapng captures or regenerate fixtures.

Examples:
    python -m dualstack report capture.pcap capture.pcapng --json
    python -m dualstack compare a.pcap a.pcapng
    python -m dualstack generate --output-dir examples/data/generated
"""
from __future__ import absolute_import

import argparse
import sys

from .analyzer import analyze_capture
from .captures import PROFILES, build_all, build_profile_files
from .report import compare_reports, format_json, format_text, frame_detail
from dpkt.compat import BytesIO


def _open_report(path):
    with open(path, 'rb') as handle:
        return analyze_capture(handle, source=path)


def _cmd_report(args):
    reports = [_open_report(path) for path in args.captures]
    for index, report in enumerate(reports):
        if index:
            print('')
        if args.json:
            print(format_json(report))
        else:
            print(format_text(report))
            if args.frames:
                print('')
                print(frame_detail(report))
    return 0


def _cmd_compare(args):
    report_a = _open_report(args.pcap)
    report_b = _open_report(args.pcapng)
    print(format_text(report_a))
    print('')
    print(format_text(report_b))
    print('')
    mismatches = compare_reports(report_a, report_b,
                                 label_a=args.pcap, label_b=args.pcapng)
    if mismatches:
        print('PARITY CHECK FAILED:')
        for mismatch in mismatches:
            print('  - {0}'.format(mismatch))
        return 1
    print('PARITY CHECK PASSED: identical denominators, family counts '
          'and undecidable reasons across both capture formats.')
    return 0


def _cmd_generate(args):
    paths = build_all(args.output_dir)
    print('Wrote {0} capture files to {1}'.format(len(paths), args.output_dir))
    for name, path in sorted(paths.items()):
        print('  {0}: {1}'.format(name, path))

    print('')
    print('In-memory format parity (same bytes -> same counters):')
    failures = 0
    for name, linktype, builder in PROFILES:
        pcap_data, pcapng_data = build_profile_files(linktype, builder)
        report_pcap = analyze_capture(BytesIO(pcap_data), source=name + '.pcap')
        report_pcapng = analyze_capture(BytesIO(pcapng_data),
                                        source=name + '.pcapng')
        mismatches = compare_reports(report_pcap, report_pcapng)
        status = 'OK' if not mismatches else 'FAIL'
        print('  {0}: {1}'.format(name, status))
        for mismatch in mismatches:
            print('    - {0}'.format(mismatch))
        failures += len(mismatches)
    return 1 if failures else 0


def build_parser():
    parser = argparse.ArgumentParser(
        description='Offline IPv4/IPv6 outer-address coverage checks with dpkt')
    sub = parser.add_subparsers(dest='command')

    report = sub.add_parser('report', help='analyze one or more capture files')
    report.add_argument('captures', nargs='+')
    report.add_argument('--json', action='store_true',
                        help='emit machine-readable JSON')
    report.add_argument('--frames', action='store_true',
                        help='include a per-frame verdict listing')
    report.set_defaults(func=_cmd_report)

    compare = sub.add_parser(
        'compare', help='check statistical parity between two captures')
    compare.add_argument('pcap')
    compare.add_argument('pcapng')
    compare.set_defaults(func=_cmd_compare)

    generate = sub.add_parser(
        'generate', help='regenerate the deterministic fixture files')
    generate.add_argument('--output-dir', default='examples/data/generated')
    generate.set_defaults(func=_cmd_generate)
    return parser


def main(argv=None):
    parser = build_parser()
    args = parser.parse_args(argv)
    if not getattr(args, 'func', None):
        parser.print_help()
        return 2
    return args.func(args)


if __name__ == '__main__':
    sys.exit(main())
