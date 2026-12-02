"""Tests for the two-source inventory reconciliation.

Every expected range below is small enough to verify by hand, and the
gap assertions re-check each address against independent criteria
(membership in the original raw blocks) instead of trusting the
reconciler's own arithmetic.
"""

import pytest

from netaddr import IPAddress, IPNetwork, IPRange, IPSet

from inventory_reconcile import (
    EXAMPLE_SOURCE_A,
    EXAMPLE_SOURCE_B,
    RULE_KEEP_IPV6,
    RULE_MAPPED_TO_IPV4,
    parse_entry,
    reconcile,
)

RULE = RULE_MAPPED_TO_IPV4


def entries(source, raws, rule=RULE):
    return [parse_entry(source, raw, rule) for raw in raws]


def example_diffs(rule=RULE):
    return reconcile(entries('A', EXAMPLE_SOURCE_A, rule), entries('B', EXAMPLE_SOURCE_B, rule))


# --- notation coverage: the same range written three ways -------------------


def test_same_coverage_in_three_notations():
    cidr = parse_entry('A', '10.0.0.0/28', RULE)
    hyphen = parse_entry('B', '10.0.0.0-10.0.0.15', RULE)
    single = parse_entry('B', '10.0.0.0', RULE)
    assert (cidr.notation, hyphen.notation, single.notation) == ('cidr', 'range', 'single')
    assert cidr.ranges == hyphen.ranges  # identical normalized range
    assert cidr.ranges[0].size == 16
    assert single.ranges[0].size == 1
    # a single prefix on one side vs. range + single fragments on the other
    fragments = entries('B', ['10.0.0.0-10.0.0.14', '10.0.0.15'])
    assert reconcile([cidr], fragments) == ()


# --- prefix boundaries: fragments meeting exactly on a bit boundary ---------


def test_prefix_boundary_fragments_equal_single_prefix():
    a = entries('A', ['10.0.0.0/28'])
    b = entries('B', ['10.0.0.0/29', '10.0.0.8/29'])  # boundary at .8
    assert reconcile(a, b) == ()
    # hand check: the 16 addresses are exactly .0 through .15
    covered = IPSet([r for e in b for r in e.ranges])
    assert [str(ip) for ip in covered] == [f'10.0.0.{i}' for i in range(16)]


def test_boundary_off_by_one_is_caught():
    a = entries('A', ['10.0.0.0/28'])
    b = entries('B', ['10.0.0.0/29', '10.0.0.9-10.0.0.16'])  # .8 missing, .16 extra
    diffs = reconcile(a, b)
    by_category = {d.category: d for d in diffs}
    assert str(by_category['only-in-A'].iprange) == '10.0.0.8-10.0.0.8'
    assert str(by_category['only-in-B'].iprange) == '10.0.0.16-10.0.0.16'


# --- equivalence first: blocks 1, 2 and 4 reconcile exactly -----------------


def test_equivalent_blocks_produce_no_diffs():
    a = entries('A', ['10.0.0.0/28', '2001:db8::/126', '2001:db8:1::/64'])
    b = entries(
        'B',
        [
            '10.0.0.0-10.0.0.7',
            '10.0.0.8/29',
            '2001:db8::-2001:db8::3',
            '2001:db8:1::/65',
            '2001:db8:1:0:8000::/65',
        ],
    )
    assert reconcile(a, b) == ()


def test_ipv6_prefix_equals_ipv6_range_per_address():
    a = entries('A', ['2001:db8::/126'])
    b = entries('B', ['2001:db8::-2001:db8::3'])
    assert reconcile(a, b) == ()
    # independent per-address criterion: the four addresses :: .. ::3
    set_a = IPSet([a[0].ranges[0]])
    assert [str(ip) for ip in set_a] == [str(IPAddress(f'2001:db8::{i}')) for i in range(4)]


# --- the one normalization difference that opens a real gap -----------------


def test_mapped_prefix_vs_mixed_fragments_gap():
    diffs = example_diffs()
    assert len(diffs) == 1
    (diff,) = diffs
    assert diff.category == 'only-in-A'
    assert diff.family == 'ipv4'
    assert diff.iprange == IPRange('10.0.1.3', '10.0.1.3')
    assert [str(c) for c in diff.cidrs] == ['10.0.1.3/32']


def test_gap_addresses_verified_independently():
    (diff,) = example_diffs()
    # hand-derived criteria from the raw lines, not from the reconciler:
    # A's ::ffff:10.0.1.0/126 is exactly 10.0.1.0-10.0.1.3 once mapped,
    # B covers 10.0.1.0/31 and ::ffff:10.0.1.2 (i.e. 10.0.1.2).
    a_block = IPNetwork('10.0.1.0/30')
    b_fragments = [IPNetwork('10.0.1.0/31'), IPNetwork('10.0.1.2/32')]
    for address in diff.iprange:
        assert address in a_block  # legitimately expected
        assert all(address not in f for f in b_fragments)  # genuinely missing
    # and the complement: every other address of A's block is covered by B
    for address in a_block:
        if address not in IPSet([diff.iprange]):
            assert any(address in f for f in b_fragments)


def test_gap_is_auditable_back_to_raw_input():
    (diff,) = example_diffs()
    (origin,) = diff.accounted_by
    assert origin.source == 'A'
    assert origin.raw == '::ffff:10.0.1.0/126'  # original input format
    assert origin.notation == 'cidr'
    assert origin.normalization == 'ipv4-mapped -> ipv4'  # its merge choice


# --- the deployment address-family rule decides what is comparable ----------


def test_rule_choice_changes_the_diffs():
    mapped = example_diffs(RULE_MAPPED_TO_IPV4)
    kept = example_diffs(RULE_KEEP_IPV6)
    # mapped rule: one precise IPv4 gap; keep rule: families never meet,
    # so the same lines surface as three family-split diffs instead
    assert [(d.category, d.family) for d in mapped] == [('only-in-A', 'ipv4')]
    assert sorted((d.category, d.family) for d in kept) == [
        ('only-in-A', 'ipv6'),
        ('only-in-A', 'ipv6'),
        ('only-in-B', 'ipv4'),
    ]
    kept_ranges = sorted(str(d.iprange) for d in kept)
    assert kept_ranges == [
        '10.0.1.0-10.0.1.1',
        '::ffff:10.0.1.0-::ffff:10.0.1.1',
        '::ffff:10.0.1.3-::ffff:10.0.1.3',
    ]


# --- range arithmetic: a prefix far too large to expand ---------------------


def test_huge_prefix_reconciles_without_expansion():
    a = entries('A', ['2001:db8:1::/64'])
    b = entries('B', ['2001:db8:1::/65', '2001:db8:1:0:8000::/65'])
    assert reconcile(a, b) == ()  # 2**64 addresses compared as ranges


def test_huge_prefix_gap_checked_by_boundaries_only():
    a = entries('A', ['2001:db8:1::/64'])
    b = entries('B', ['2001:db8:1::/65'])  # upper half unreported
    (diff,) = reconcile(a, b)
    assert diff.category == 'only-in-A'
    assert diff.iprange.size == 2**63  # expansion would be infeasible
    assert [str(c) for c in diff.cidrs] == ['2001:db8:1:0:8000::/65']
    # verify by boundary membership, never by enumeration
    first, last = IPAddress(diff.iprange.first), IPAddress(diff.iprange.last)
    assert first == IPAddress('2001:db8:1:0:8000::')
    assert last == IPAddress('2001:db8:1:0:ffff:ffff:ffff:ffff')
    assert first - 1 in IPNetwork('2001:db8:1::/65')  # just outside: covered by B
    assert first in IPNetwork('2001:db8:1::/64')  # inside A's prefix
    assert first not in IPNetwork('2001:db8:1::/65')  # but missing from B


if __name__ == '__main__':
    raise SystemExit(pytest.main([__file__, '-q', '-p', 'no:cacheprovider']))
