"""Acceptance tests for the verifiable continuation contract."""

import pytest
from netaddr import IPAddress, IPNetwork, IPSet

from ip_continuation import (
    AddressPager,
    ContinuationInvalidated,
    NetaddrEnumerator,
    membership_fingerprint,
)

V6_PREFIX = "2001:db8:abcd::/64"  # 2**64 addresses: must never be expanded
V4_BOUNDARY = ["203.0.113.254", "203.0.113.255", "203.0.114.0", "203.0.114.1"]
OVERLAP_A = "10.9.0.0/28"
OVERLAP_B = "10.9.0.8/29"  # overlaps the upper half of OVERLAP_A

V4_MEMBERS = [IPAddress(a) for a in (
    [f"10.9.0.{i}" for i in range(16)] + V4_BOUNDARY
)]


def build_order_a():
    return IPSet([V6_PREFIX] + V4_BOUNDARY + [OVERLAP_A, OVERLAP_B])


def build_order_b():
    return IPSet([OVERLAP_B, OVERLAP_A] + V4_BOUNDARY[::-1] + [V6_PREFIX])


def compressed_variant():
    """Same membership, different representation: /32 singles -> /31 pairs."""
    return IPSet(
        [V6_PREFIX, "203.0.113.254/31", "203.0.114.0/31", OVERLAP_A, OVERLAP_B]
    )


def split_variant():
    """Same membership: /28 replaced by two /29 halves."""
    return IPSet(
        [V6_PREFIX] + V4_BOUNDARY + ["10.9.0.0/29", "10.9.0.8/29"]
    )


class RecordingEnumerator:
    """Test double recording how many addresses get materialized."""

    def __init__(self):
        self.steps = 0
        self._inner = NetaddrEnumerator()

    def enumerate(self, network, first, limit):
        for address in self._inner.enumerate(network, first, limit):
            self.steps += 1
            yield address


def read_all(pager, limit, max_addresses):
    """Page through the set, returning (addresses, per-page step counts)."""
    recorder = pager._enumerator
    addresses, page_steps, token = [], [], None
    while len(addresses) < max_addresses:
        before = recorder.steps
        items, token = pager.page(min(limit, max_addresses - len(addresses)), token)
        page_steps.append(recorder.steps - before)
        addresses.extend(items)
        if token is None:
            break
    return addresses, page_steps


def test_build_orders_share_fingerprint_and_content():
    assert membership_fingerprint(build_order_a()) == membership_fingerprint(
        build_order_b()
    )


def test_same_result_across_build_orders_and_page_sizes():
    recorder_a, recorder_b = RecordingEnumerator(), RecordingEnumerator()
    pages_a, _ = read_all(AddressPager(build_order_a(), recorder_a), 3, 24)
    pages_b, _ = read_all(AddressPager(build_order_b(), recorder_b), 5, 24)
    assert pages_a == pages_b
    assert pages_a[:20] == V4_MEMBERS  # IPv4 sorts before IPv6, overlaps merged
    assert str(pages_a[20]) == "2001:db8:abcd::"


def test_reads_stay_within_budget_despite_huge_prefix():
    recorder = RecordingEnumerator()
    pager = AddressPager(build_order_a(), recorder)
    items, token = pager.page(4)
    assert [str(a) for a in items] == [f"10.9.0.{i}" for i in range(4)]
    assert recorder.steps == 4  # the /64 was never expanded
    items, token = pager.page(4, token)
    assert recorder.steps == 8


def test_full_scan_of_small_membership_materializes_each_address_once():
    small = IPSet(V4_BOUNDARY + [OVERLAP_A, OVERLAP_B])
    recorder = RecordingEnumerator()
    addresses, page_steps = read_all(AddressPager(small, recorder), 3, 10**6)
    assert addresses == V4_MEMBERS
    assert recorder.steps == len(V4_MEMBERS) == 20
    assert all(steps <= 3 for steps in page_steps)


def test_equivalent_compression_keeps_token_valid_without_skip_or_dup():
    recorder = RecordingEnumerator()
    pager = AddressPager(build_order_a(), recorder)
    first_page, token = pager.page(7)  # stop mid-set

    # Reorganize in place: same membership, compressed representation.
    compressed_pager = AddressPager(compressed_variant(), RecordingEnumerator())
    assert compressed_pager.fingerprint == pager.fingerprint
    rest, _ = read_all_from(compressed_pager, token, 5, 17)

    uninterrupted, _ = read_all(
        AddressPager(build_order_a(), RecordingEnumerator()), 4, 24
    )
    assert first_page + rest == uninterrupted


def test_split_representation_keeps_token_valid():
    pager = AddressPager(build_order_a())
    _, token = pager.page(10)
    split_pager = AddressPager(split_variant())
    assert split_pager.fingerprint == pager.fingerprint
    items, _ = split_pager.page(6, token)
    assert [str(a) for a in items] == [f"10.9.0.{i}" for i in range(10, 16)]


def read_all_from(pager, token, limit, max_addresses):
    addresses = []
    while token is not None and len(addresses) < max_addresses:
        items, token = pager.page(min(limit, max_addresses - len(addresses)), token)
        addresses.extend(items)
    return addresses, token


def test_removing_boundary_addresses_invalidates_token_loudly():
    ipset = build_order_a()
    pager = AddressPager(ipset)
    _, token = pager.page(18)  # cursor sits at 203.0.113.255 area

    ipset.remove("203.0.113.255")
    ipset.remove("203.0.114.0")
    with pytest.raises(ContinuationInvalidated):
        pager.page(4, token)


def test_adding_an_address_also_invalidates():
    ipset = build_order_a()
    pager = AddressPager(ipset)
    _, token = pager.page(2)
    ipset.add("198.51.100.7")
    with pytest.raises(ContinuationInvalidated):
        pager.page(2, token)


def test_token_roundtrip_and_malformed_token():
    pager = AddressPager(build_order_a())
    items, token = pager.page(20)
    assert items == V4_MEMBERS
    again, _ = pager.page(4, token)
    assert str(again[0]) == "2001:db8:abcd::"
    with pytest.raises(ValueError):
        pager.page(1, "not-a-token")


def test_safe_vs_unsafe_change_classification():
    base = build_order_a()
    base_fp = membership_fingerprint(base)

    reorganized = compressed_variant()
    assert membership_fingerprint(reorganized) == base_fp  # safe to continue

    shrunk = IPSet(base)
    shrunk.remove(IPNetwork(V4_BOUNDARY[1]))
    assert membership_fingerprint(shrunk) != base_fp  # must restart
