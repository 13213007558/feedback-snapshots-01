# -*- coding: utf-8 -*-
"""Human-readable and machine-readable rendering of coverage reports."""
from __future__ import absolute_import

import json
from collections import OrderedDict

from .analyzer import DECIDED


def format_text(report):
    """Render a per-interface coverage table plus undecidable reasons."""
    lines = []
    lines.append('Dual-stack outer-address coverage: {0}'.format(report.source))
    header = ('{interface:<20} {dlt:>6} {total:>6} {ipv4:>5} {ipv6:>5} '
              '{decided:>8} {undecidable:>11}')
    lines.append(header.format(
        interface='interface', dlt='dlt', total='total', ipv4='ipv4',
        ipv6='ipv6', decided='decided', undecidable='undecidable'))
    for name, interface in report.interfaces.items():
        lines.append(header.format(
            interface=name, dlt=interface.linktype, total=interface.total,
            ipv4=interface.ipv4, ipv6=interface.ipv6,
            decided=interface.decided, undecidable=interface.undecidable))
        if interface.reasons:
            reason_text = ', '.join(
                '{0}={1}'.format(reason, count)
                for reason, count in interface.reasons.items())
            lines.append('    undecidable reasons: {0}'.format(reason_text))
    return '\n'.join(lines)


def format_json(report, indent=2):
    return json.dumps(report.as_dict(), indent=indent, sort_keys=False)


def frame_detail(report):
    """One line per delivered frame, useful for manual re-checks."""
    lines = []
    for name, interface in report.interfaces.items():
        lines.append('[{0}] dlt={1}'.format(name, interface.linktype))
        for frame in interface.frames:
            addresses = ''
            if frame.verdict == DECIDED:
                addresses = ' {0} -> {1}'.format(frame.src, frame.dst)
            tunnels = (' encap=' + '>'.join(frame.encapsulations)
                       if frame.encapsulations else '')
            lines.append('  #{index} {verdict:<11} family={family:<4} '
                         'marker={marker:<4} reason={reason}{addr}{encap}'.format(
                             addr=addresses, encap=tunnels,
                             **frame.as_dict()))
    return '\n'.join(lines)


def counter_signature(report):
    """Comparable counter mapping excluding source-specific metadata."""
    signature = OrderedDict()
    for name, interface in report.counters().items():
        signature[name] = OrderedDict([
            ('linktype', interface['linktype']),
            ('total', interface['total']),
            ('ipv4', interface['ipv4']),
            ('ipv6', interface['ipv6']),
            ('decided', interface['decided']),
            ('undecidable', interface['undecidable']),
            ('reasons', OrderedDict(interface['reasons'])),
        ])
    return signature


def compare_reports(report_a, report_b, label_a='pcap', label_b='pcapng'):
    """Verify two reports use the same statistical definition.

    Returns a list of human-readable mismatch descriptions; an empty list
    means the per-interface denominators, family counts and reason counts
    match exactly.
    """
    sig_a = counter_signature(report_a)
    sig_b = counter_signature(report_b)
    mismatches = []

    if set(sig_a) != set(sig_b):
        mismatches.append(
            'interface sets differ: {0} has {1}, {2} has {3}'.format(
                label_a, sorted(sig_a), label_b, sorted(sig_b)))
        return mismatches

    for name in sig_a:
        for key in sig_a[name]:
            if sig_a[name][key] != sig_b[name][key]:
                mismatches.append(
                    '{iface}.{key}: {la}={va} != {lb}={vb}'.format(
                        iface=name, key=key, la=label_a,
                        va=sig_a[name][key], lb=label_b,
                        vb=sig_b[name][key]))
    return mismatches
