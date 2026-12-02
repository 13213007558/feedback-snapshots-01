"""Auditable reconciliation of two network inventories using netaddr ranges.

Two asset systems report the same address space differently:

* source A reports each address block as a single prefix (CIDR),
* source B splits the same space into fragments (ranges, smaller
  prefixes, single addresses) and mixes IPv4-mapped IPv6 addresses
  with pure IPv4.

Reconciliation normalizes every entry into :class:`netaddr.IPRange`
objects under a deployment-chosen address-family rule, merges each
side into an :class:`netaddr.IPSet`, and subtracts the sets with
range arithmetic (no address expansion).  Every difference is handed
back as an exact range together with the original input strings and
the normalization decision that produced it, so a human can audit
each gap against the raw inventory lines.
"""

from dataclasses import dataclass

from netaddr import IPAddress, IPNetwork, IPRange, IPSet

# Deployment address-family rules for IPv4-mapped IPv6 addresses
# (``::ffff:a.b.c.d``).  The rule is a deliberate, recorded choice
# because it decides which entries are comparable at all.
RULE_MAPPED_TO_IPV4 = 'mapped-to-ipv4'  # dual-stack view: ::ffff:10.0.1.0 is 10.0.1.0
RULE_KEEP_IPV6 = 'keep-ipv6'  # strict view: mapped addresses stay in the IPv6 family

_NOTATIONS = ('cidr', 'range', 'single')


@dataclass(frozen=True)
class SourceEntry:
    """One raw inventory line plus its full normalization audit trail."""

    source: str  # name of the reporting system, e.g. 'A'
    raw: str  # the line exactly as reported
    notation: str  # 'cidr' | 'range' | 'single'
    normalization: str  # human-readable record of the family decision
    ranges: tuple  # normalized IPRange tuple (the comparable form)


@dataclass(frozen=True)
class Diff:
    """One coverage gap, traceable back to the raw input lines."""

    category: str  # 'only-in-<source>'
    family: str  # 'ipv4' | 'ipv6' (after normalization)
    iprange: IPRange  # exact gap as a range
    cidrs: tuple  # same gap as minimal CIDRs, for prefix consumers
    accounted_by: tuple  # SourceEntry objects from the covering side


def _to_range(obj):
    """View any netaddr IP object as an IPRange without expanding it."""
    return IPRange(obj.first, obj.last) if hasattr(obj, 'first') else IPRange(obj, obj)


def parse_entry(source, raw, rule):
    """Parse one raw inventory line into a :class:`SourceEntry`.

    Three notations of the same coverage are accepted:

    >>> e = parse_entry('A', '10.0.0.0/28', RULE_MAPPED_TO_IPV4)
    >>> e.notation, str(e.ranges[0].cidrs()[0])
    ('cidr', '10.0.0.0/28')
    >>> parse_entry('B', '10.0.0.0-10.0.0.15', RULE_MAPPED_TO_IPV4).notation
    'range'
    >>> parse_entry('B', '10.0.0.0', RULE_MAPPED_TO_IPV4).notation
    'single'

    IPv4-mapped IPv6 input follows the deployment rule:

    >>> e = parse_entry('A', '::ffff:10.0.1.0/126', RULE_MAPPED_TO_IPV4)
    >>> e.normalization
    'ipv4-mapped -> ipv4'
    >>> str(e.ranges[0].cidrs()[0])
    '10.0.1.0/30'
    >>> e = parse_entry('A', '::ffff:10.0.1.0/126', RULE_KEEP_IPV6)
    >>> e.normalization
    'ipv4-mapped kept as ipv6'
    """
    text = raw.strip()
    if '-' in text:
        start, end = (part.strip() for part in text.split('-', 1))
        parsed, notation = IPRange(start, end), 'range'
    elif '/' in text:
        parsed, notation = _to_range(IPNetwork(text)), 'cidr'
    else:
        parsed, notation = _to_range(IPAddress(text)), 'single'

    first, last = IPAddress(parsed.first), IPAddress(parsed.last)
    if first.version == 6 and first.is_ipv4_mapped() and last.is_ipv4_mapped():
        if rule == RULE_MAPPED_TO_IPV4:
            mapped = IPRange(first.ipv4(), last.ipv4())
            return SourceEntry(source, raw, notation, 'ipv4-mapped -> ipv4', (mapped,))
        return SourceEntry(source, raw, notation, 'ipv4-mapped kept as ipv6', (parsed,))
    return SourceEntry(source, raw, notation, 'none', (parsed,))


def _set_to_ranges(ipset, version):
    """Compact an IPSet into minimal adjacent IPRanges (range arithmetic only)."""
    spans = []
    for network in sorted(ipset.iter_cidrs()):
        if spans and network.first <= spans[-1][1] + 1:
            spans[-1][1] = max(spans[-1][1], network.last)
        else:
            spans.append([network.first, network.last])
    return tuple(
        IPRange(IPAddress(first, version), IPAddress(last, version)) for first, last in spans
    )


def reconcile(entries_a, entries_b):
    """Compare two normalized inventories, per address family.

    Returns the differences in both directions.  Each side is merged
    with :class:`netaddr.IPSet` and subtracted as ranges, so prefixes
    of any size (e.g. an IPv6 /64) reconcile without enumeration.
    """
    names = (entries_a[0].source, entries_b[0].source)
    sets = {}
    for name, entries in ((names[0], entries_a), (names[1], entries_b)):
        for entry in entries:
            for iprange in entry.ranges:
                family = 'ipv6' if iprange.version == 6 else 'ipv4'
                sets.setdefault((family, name), IPSet()).add(iprange)

    diffs = []
    for family in ('ipv4', 'ipv6'):
        set_a = sets.get((family, names[0]), IPSet())
        set_b = sets.get((family, names[1]), IPSet())
        for category, covering, other, covered_entries in (
            (f'only-in-{names[0]}', set_a, set_b, entries_a),
            (f'only-in-{names[1]}', set_b, set_a, entries_b),
        ):
            for gap in _set_to_ranges(covering - other, 6 if family == 'ipv6' else 4):
                culprits = tuple(
                    entry
                    for entry in covered_entries
                    if any(r.first <= gap.last and r.last >= gap.first for r in entry.ranges)
                )
                diffs.append(Diff(category, family, gap, tuple(gap.cidrs()), culprits))
    return tuple(diffs)


# --- Hand-verifiable example inventory -------------------------------------
# A reports single prefixes; B reports fragments of the same space and
# mixes IPv4-mapped IPv6 with pure IPv4.  Blocks 1, 2 and 4 reconcile
# exactly; block 3 has one real gap (10.0.1.3) that only becomes
# comparable because of the mapped-address rule.

EXAMPLE_SOURCE_A = (
    '10.0.0.0/28',  # block 1: 10.0.0.0 - 10.0.0.15
    '2001:db8::/126',  # block 2: 2001:db8:: - 2001:db8::3
    '::ffff:10.0.1.0/126',  # block 3: mapped form of 10.0.1.0 - 10.0.1.3
    '2001:db8:1::/64',  # block 4: far too large to expand
)

EXAMPLE_SOURCE_B = (
    '10.0.0.0-10.0.0.7',  # block 1, first half as a range
    '10.0.0.8/29',  # block 1, second half on the prefix boundary
    '2001:db8::-2001:db8::3',  # block 2 as a range
    '10.0.1.0/31',  # block 3 as pure IPv4 ...
    '::ffff:10.0.1.2',  # ... plus one mapped address: 10.0.1.3 is missing
    '2001:db8:1::/65',  # block 4, lower half
    '2001:db8:1:0:8000::/65',  # block 4, upper half
)


def main(rule=RULE_MAPPED_TO_IPV4):
    entries_a = [parse_entry('A', raw, rule) for raw in EXAMPLE_SOURCE_A]
    entries_b = [parse_entry('B', raw, rule) for raw in EXAMPLE_SOURCE_B]
    print(f'address-family rule: {rule}')
    for entry in entries_a + entries_b:
        forms = ', '.join(str(r) for r in entry.ranges)
        print(
            f'  [{entry.source}] {entry.raw:<28} {entry.notation:<7} '
            f'{entry.normalization:<26} -> {forms}'
        )
    diffs = reconcile(entries_a, entries_b)
    if not diffs:
        print('inventories reconcile exactly')
    for diff in diffs:
        print(
            f'{diff.category} ({diff.family}): {diff.iprange} '
            f'size={diff.iprange.size} cidrs={[str(c) for c in diff.cidrs]}'
        )
        for entry in diff.accounted_by:
            print(
                f'    reported by [{entry.source}] "{entry.raw}" '
                f'({entry.notation}, {entry.normalization})'
            )
    return diffs


if __name__ == '__main__':
    main()
