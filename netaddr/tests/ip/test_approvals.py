# -----------------------------------------------------------------------------
#   Copyright (c) 2008 by David P. D. Moss. All rights reserved.
#
#   Released under the BSD license. See the LICENSE file for details.
# -----------------------------------------------------------------------------
"""Tests for the replayable team prefix approval ledger."""

import pytest

from netaddr import IPNetwork
from netaddr.approvals import (
    GRANT,
    REVOKE,
    Approval,
    ApprovalEvent,
    ApprovalLedger,
    Segment,
)


# Prefixes deliberately mix parent/child and adjacent relationships in both
# address families so that revocation and re-approval must be proven rather
# than assumed from grant order.
IPV4_SCENARIO = [
    (GRANT, 'w1', 'netops', '10.0.0.0/22'),   # wide parent
    (GRANT, 'n1', 'dba', '10.0.1.0/24'),       # narrow child of w1
    (GRANT, 'a1', 'secops', '10.0.4.0/24'),    # adjacent block, outside w1
    (GRANT, 'a2', 'secops', '10.0.5.0/24'),    # merges with a1 into 10.0.4.0/23
    (REVOKE, 'w1', None, None),                # wide-prefix revocation
    (GRANT, 'w2', 'sre', '10.0.2.0/24'),       # different team, different prefix
    (REVOKE, 'a1', None, None),
    (GRANT, 'a1b', 'secops', '10.0.4.0/24'),   # re-approval by the same team
]

IPV6_SCENARIO = [
    (GRANT, 'v1', 'netops', '2001:db8:10::/47'),        # wide parent
    (GRANT, 'v2', 'dba', '2001:db8:10::/48'),            # narrow child of v1
    (GRANT, 'v3', 'secops', '2001:db8:20::/48'),         # standalone block
    (REVOKE, 'v1', None, None),                          # wide-prefix revocation
    (GRANT, 'v4', 'sre', '2001:db8:21::/48'),            # adjacent to v3, other team
    (GRANT, 'v5', 'sre', '2001:db8:11::/48'),            # re-approves dropped half of v1
    (REVOKE, 'v3', None, None),
    (GRANT, 'v3b', 'secops', '2001:db8:20::/48'),        # same team re-approval of v3
]


def build(scenario):
    ledger = ApprovalLedger()
    for kind, approval_id, team, cidr in scenario:
        if kind == GRANT:
            ledger.grant(team, cidr, approval_id=approval_id)
        else:
            ledger.revoke(approval_id)
    return ledger


@pytest.fixture
def ledger():
    return build(IPV4_SCENARIO + IPV6_SCENARIO)


def test_wide_prefix_revocation_keeps_narrow_contributions():
    ledger = build(IPV4_SCENARIO)

    assert ledger.approvals(active_only=False) == [
        Approval('a1', 'secops', IPNetwork('10.0.4.0/24'), active=False),
        Approval('a1b', 'secops', IPNetwork('10.0.4.0/24'), active=True),
        Approval('a2', 'secops', IPNetwork('10.0.5.0/24'), active=True),
        Approval('n1', 'dba', IPNetwork('10.0.1.0/24'), active=True),
        Approval('w1', 'netops', IPNetwork('10.0.0.0/22'), active=False),
        Approval('w2', 'sre', IPNetwork('10.0.2.0/24'), active=True),
    ]

    # The revoked /22 disappears, but its surviving child /24 stays approved.
    assert [str(cidr) for cidr in ledger.compact_cidrs()] == [
        '10.0.1.0/24',
        '10.0.2.0/24',
        '10.0.4.0/23',
    ]


def test_ipv6_wide_revocation_and_team_reapproval():
    ledger = build(IPV6_SCENARIO)

    # v1 (/47) revoked leaves the /48 child v2; v5 fills the dropped /48 and
    # is adjacent to v2, v3b/v4 likewise; both adjacent pairs merge to /47s.
    assert [str(cidr) for cidr in ledger.compact_cidrs()] == [
        '2001:db8:10::/47',
        '2001:db8:20::/47',
    ]


def test_membership_after_interleaved_revocation(ledger):
    approved = [
        '10.0.1.5',      # only n1 survives from the revoked /22
        '10.0.2.9',      # w2 (sre)
        '10.0.4.4',      # a1b
        '10.0.5.5',      # a2, adjacent half of the merged /23
        '2001:db8:10::1',  # v2
        '2001:db8:11::1',  # v5
        '2001:db8:20::1',  # v3b
        '2001:db8:21::1',  # v4
    ]
    denied = [
        '10.0.0.1',          # only the revoked w1 ever covered this
        '10.0.3.7',          # gap between w2 and the secops /23
        '10.0.6.7',          # beyond every approval
        '2001:db8:12::1',    # gap between the /47 blocks
        '2001:db8:22::1',    # beyond every IPv6 approval
    ]
    for address in approved:
        assert address in ledger
    for address in denied:
        assert address not in ledger


def test_revoke_removes_only_named_contribution():
    ledger = build(IPV4_SCENARIO[:2])  # w1 wide + n1 narrow overlap
    ledger.revoke('w1')

    supporters = ledger.explain('10.0.1.7')
    assert [approval.approval_id for approval in supporters] == ['n1']
    assert '10.0.1.7' in ledger
    assert '10.0.0.7' not in ledger

    with pytest.raises(KeyError):
        ledger.revoke('unknown-id')


def test_segments_explain_partial_overlap(ledger):
    segments = ledger.segments()
    by_cidr = {str(segment.cidr): segment for segment in segments}

    # The 10.0.4.0/23 boundary is one compact CIDR but must stay explainable:
    # re-approved a1b supports only its own /24.
    assert by_cidr['10.0.4.0/24'].approval_ids == ('a1b',)
    assert by_cidr['10.0.4.0/24'].teams == ('secops',)
    assert by_cidr['10.0.5.0/24'].approval_ids == ('a2',)

    overlapping = by_cidr['2001:db8:10::/48']
    assert overlapping.approval_ids == ('v2',)
    assert overlapping.teams == ('dba',)

    # Compact export merges the adjacent v3b/v4 /48s into one /47, but the
    # provenance segments keep them split because each half has its own team.
    assert '2001:db8:20::/47' not in by_cidr
    assert by_cidr['2001:db8:20::/48'].approval_ids == ('v3b',)
    assert by_cidr['2001:db8:20::/48'].teams == ('secops',)
    assert by_cidr['2001:db8:21::/48'].approval_ids == ('v4',)
    assert by_cidr['2001:db8:21::/48'].teams == ('sre',)

    # Segments partition exactly the same boundary as the compact export.
    from netaddr.ip.sets import IPSet

    assert IPSet(segment.cidr for segment in segments) == ledger.boundary_set()


def test_nested_approvals_split_provenance_piece_by_piece():
    ledger = ApprovalLedger()
    ledger.grant('netops', '10.10.0.0/23', approval_id='wide')
    ledger.grant('dba', '10.10.1.0/24', approval_id='narrow')

    by_cidr = {str(segment.cidr): segment for segment in ledger.segments()}

    # One compact CIDR covers everything...
    assert [str(cidr) for cidr in ledger.compact_cidrs()] == ['10.10.0.0/23']
    # ...but the nested prefix splits it into two explainable pieces.
    assert by_cidr['10.10.0.0/24'].approval_ids == ('wide',)
    assert by_cidr['10.10.0.0/24'].teams == ('netops',)
    assert by_cidr['10.10.1.0/24'].approval_ids == ('narrow', 'wide')
    assert by_cidr['10.10.1.0/24'].teams == ('dba', 'netops')

    # Point queries return exactly the approvals supporting that address.
    assert [item.approval_id for item in ledger.explain('10.10.0.5')] == ['wide']
    assert [item.approval_id for item in ledger.explain('10.10.1.5')] == [
        'narrow',
        'wide',
    ]


def test_replay_with_old_revocation_is_idempotent(ledger):
    serialized = ledger.to_list()

    replayed = ApprovalLedger.replay(serialized)
    assert replayed.to_list() == serialized
    assert replayed == ledger

    # Replaying an already applied revocation changes nothing.
    replayed.revoke('w1')
    replayed.revoke('v1')
    assert replayed.compact_cidrs() == ledger.compact_cidrs()
    assert replayed.boundary_set() == ledger.boundary_set()
    assert replayed.approvals() == ledger.approvals()


def test_replay_rebuilds_membership_and_remaining_approvals(ledger):
    from_json = ApprovalLedger.from_json(ledger.to_json())
    from_events = ApprovalLedger.replay(
        ApprovalEvent.from_dict(record) for record in ledger.to_list()
    )

    for rebuilt in (from_json, from_events):
        assert [str(cidr) for cidr in rebuilt.compact_cidrs()] == [
            '10.0.1.0/24',
            '10.0.2.0/24',
            '10.0.4.0/23',
            '2001:db8:10::/47',
            '2001:db8:20::/47',
        ]
        assert rebuilt.approvals() == ledger.approvals()
        assert '10.0.1.5' in rebuilt and '10.0.0.1' not in rebuilt


def test_identical_approvals_different_order_give_identical_outputs():
    forward = build(IPV4_SCENARIO)

    shuffled = ApprovalLedger()
    shuffled.grant('secops', '10.0.5.0/24', approval_id='a2')
    shuffled.grant('dba', '10.0.1.0/24', approval_id='n1')
    shuffled.grant('sre', '10.0.2.0/24', approval_id='w2')
    shuffled.grant('netops', '10.0.0.0/22', approval_id='w1')
    shuffled.revoke('w1')
    shuffled.grant('secops', '10.0.4.0/24', approval_id='a1')
    shuffled.revoke('a1')
    shuffled.grant('secops', '10.0.4.0/24', approval_id='a1b')

    # Effective active approvals are identical, event ordering is not.
    assert forward.approvals() == shuffled.approvals()
    assert forward.boundary_set() == shuffled.boundary_set()
    assert forward.compact_cidrs() == shuffled.compact_cidrs()
    assert forward.segments() == shuffled.segments()
    assert forward.to_list() != shuffled.to_list()


def test_outputs_are_sorted_and_deterministic():
    ledger = build(IPV6_SCENARIO + IPV4_SCENARIO)
    compact = ledger.compact_cidrs()
    assert compact == sorted(compact, key=lambda cidr: (cidr.version, cidr.first))

    segments = ledger.segments()
    keys = [(segment.cidr.version, segment.cidr.first) for segment in segments]
    assert keys == sorted(keys)
    assert ledger.segments() == segments  # recomputable, no hidden state


def test_duplicate_grant_and_bad_team_rejected():
    ledger = ApprovalLedger()
    ledger.grant('netops', '10.0.0.0/8', approval_id='x')
    with pytest.raises(ValueError):
        ledger.grant('netops', '10.1.0.0/16', approval_id='x')
    with pytest.raises(ValueError):
        ledger.grant('', '10.1.0.0/16')


def test_auto_identifiers_survive_replay():
    ledger = ApprovalLedger()
    first = ledger.grant('netops', '10.0.0.0/24')
    second = ledger.grant('dba', '10.1.0.0/24')
    ledger.revoke(first.approval_id)

    replayed = ApprovalLedger.replay(ledger.to_list())
    assert [approval.approval_id for approval in replayed.approvals()] == [
        second.approval_id
    ]
    assert replayed.events[0].approval_id == first.approval_id


def test_segment_value_objects():
    segment = Segment(IPNetwork('10.0.0.0/24'), ('a1',), ('netops',))
    assert segment == Segment(IPNetwork('10.0.0.0/24'), ('a1',), ('netops',))
    assert segment != Segment(IPNetwork('10.0.0.0/24'), ('a2',), ('netops',))
