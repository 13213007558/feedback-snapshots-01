# -*- coding: utf-8 -*-
"""Frame-level classification tests.

Every case is built from bytes the dpkt readers would deliver; the analyzer
must never depend on object instances that do not survive a file round trip.
"""
import dpkt
import pytest

from dualstack import analyzer as az
from dualstack import captures as cap
from dualstack.analyzer import (
    DECIDED,
    FAMILY_IPV4,
    FAMILY_IPV6,
    FAMILY_NONE,
    REASON_DECIDED,
    REASON_NON_IP_OUTER,
    REASON_TRUNCATED_LINK_HEADER,
    REASON_TRUNCATED_NETWORK_HEADER,
    REASON_UNKNOWN_LINKTYPE,
    UNDECIDABLE,
)


def _ethernet(payload, ethertype):
    return cap._ethernet(payload, ethertype)


def test_full_ipv4_and_ipv6_frames_are_decided():
    v4 = _ethernet(cap._ipv4(1000, 80), dpkt.ethernet.ETH_TYPE_IP)
    v6 = _ethernet(cap._ipv6(3000, 443), dpkt.ethernet.ETH_TYPE_IP6)

    verdict_v4 = az.classify_frame(v4, dpkt.pcap.DLT_EN10MB)
    verdict_v6 = az.classify_frame(v6, dpkt.pcap.DLT_EN10MB)

    assert verdict_v4.verdict == DECIDED
    assert verdict_v4.family == FAMILY_IPV4
    assert verdict_v4.src == cap.OUTER_V4_SRC
    assert verdict_v4.dst == cap.OUTER_V4_DST
    assert verdict_v6.verdict == DECIDED
    assert verdict_v6.family == FAMILY_IPV6
    assert verdict_v6.src == cap.OUTER_V6_SRC
    assert verdict_v6.dst == cap.OUTER_V6_DST


def test_different_ports_same_outer_are_both_counted():
    # Port-only differences must not change outer address judgment.
    first = _ethernet(cap._ipv4(1000, 80), dpkt.ethernet.ETH_TYPE_IP)
    second = _ethernet(cap._ipv4(2000, 443), dpkt.ethernet.ETH_TYPE_IP)
    for index, frame in enumerate((first, second)):
        verdict = az.classify_frame(frame, dpkt.pcap.DLT_EN10MB, index)
        assert verdict.verdict == DECIDED
        assert verdict.family == FAMILY_IPV4
        assert verdict.src == cap.OUTER_V4_SRC
        assert verdict.dst == cap.OUTER_V4_DST


def test_ipv4_truncated_after_ethernet_marker():
    frame = _ethernet(cap._ipv4(1, 2), dpkt.ethernet.ETH_TYPE_IP)
    # Keep the ethertype but cut the 20-byte IPv4 header to 12 bytes.
    truncated = frame[:dpkt.ethernet.ETH_HDR_LEN + 12]
    verdict = az.classify_frame(truncated, dpkt.pcap.DLT_EN10MB)

    assert verdict.verdict == UNDECIDABLE
    assert verdict.reason == REASON_TRUNCATED_NETWORK_HEADER
    assert verdict.family == FAMILY_IPV4
    assert verdict.marker == FAMILY_IPV4
    assert verdict.src is None and verdict.dst is None


def test_ipv6_truncated_after_ethernet_marker():
    frame = _ethernet(cap._ipv6(1, 2), dpkt.ethernet.ETH_TYPE_IP6)
    truncated = frame[:dpkt.ethernet.ETH_HDR_LEN + 24]
    verdict = az.classify_frame(truncated, dpkt.pcap.DLT_EN10MB)

    assert verdict.verdict == UNDECIDABLE
    assert verdict.reason == REASON_TRUNCATED_NETWORK_HEADER
    assert verdict.family == FAMILY_IPV6


def test_truncation_inside_link_header_has_no_marker():
    frame = _ethernet(cap._ipv4(1, 2), dpkt.ethernet.ETH_TYPE_IP)
    verdict = az.classify_frame(frame[:8], dpkt.pcap.DLT_EN10MB)

    assert verdict.verdict == UNDECIDABLE
    assert verdict.reason == REASON_TRUNCATED_LINK_HEADER
    assert verdict.family == FAMILY_NONE
    assert verdict.marker == FAMILY_NONE


def test_complete_non_ip_frame_is_reported_non_ip():
    verdict = az.classify_frame(cap._arp_frame(), dpkt.pcap.DLT_EN10MB)
    assert verdict.verdict == UNDECIDABLE
    assert verdict.reason == REASON_NON_IP_OUTER
    assert verdict.family == FAMILY_NONE


def test_gre_outer_addresses_are_decided_and_inner_is_labelled():
    verdict = az.classify_frame(cap._gre_ipv4_frame(), dpkt.pcap.DLT_EN10MB)
    assert verdict.verdict == DECIDED
    assert verdict.family == FAMILY_IPV4
    assert (verdict.src, verdict.dst) == (cap.OUTER_V4_SRC, cap.OUTER_V4_DST)
    assert verdict.encapsulations == ['gre', FAMILY_IPV4]


def test_pppoe_frame_decides_outer_ipv4():
    verdict = az.classify_frame(cap._pppoe_ipv4_frame(), dpkt.pcap.DLT_EN10MB)
    assert verdict.verdict == DECIDED
    assert verdict.family == FAMILY_IPV4
    assert verdict.encapsulations[0] == 'pppoe'


def test_vlan_tag_is_transparent_to_outer_judgment():
    from dpkt.ethernet import VLANtag8021Q
    tag = VLANtag8021Q(id=100, type=dpkt.ethernet.ETH_TYPE_IP)
    frame = bytes(dpkt.ethernet.Ethernet(
        dst=b'\x00' * 6, src=b'\x11' * 6,
        type=dpkt.ethernet.ETH_TYPE_8021Q,
        vlan_tags=[tag], data=cap._ipv4(1, 2)))
    verdict = az.classify_frame(frame, dpkt.pcap.DLT_EN10MB)
    assert verdict.verdict == DECIDED
    assert verdict.family == FAMILY_IPV4
    assert verdict.src == cap.OUTER_V4_SRC


def test_sll_and_raw_linktypes():
    sll_frame = cap._sll_wrap(cap._ipv4(1, 2), dpkt.ethernet.ETH_TYPE_IP)
    sll_verdict = az.classify_frame(sll_frame, dpkt.pcap.DLT_LINUX_SLL)
    assert sll_verdict.verdict == DECIDED
    assert sll_verdict.family == FAMILY_IPV4

    raw_frame = bytes(cap._ipv4(1, 2))
    raw_verdict = az.classify_frame(raw_frame, dpkt.pcap.DLT_RAW)
    assert raw_verdict.verdict == DECIDED
    assert raw_verdict.family == FAMILY_IPV4

    raw_truncated = az.classify_frame(raw_frame[:12], dpkt.pcap.DLT_RAW)
    assert raw_truncated.reason == REASON_TRUNCATED_NETWORK_HEADER


def test_raw_ipv6_explicit_linktype():
    frame = bytes(cap._ipv6(1, 2))
    verdict = az.classify_frame(frame, dpkt.pcap.DLT_IPV6)
    assert verdict.verdict == DECIDED
    assert verdict.family == FAMILY_IPV6


def test_unknown_linktype_is_reported():
    verdict = az.classify_frame(b'whatever', 9999)
    assert verdict.verdict == UNDECIDABLE
    assert verdict.reason == REASON_UNKNOWN_LINKTYPE


def test_analyze_records_denominator_covers_every_frame():
    frames = cap.ethernet_frames()
    records = [(1000 + index, frame) for index, (_label, frame) in enumerate(frames)]
    report = az.analyze_records(records, dpkt.pcap.DLT_EN10MB)

    assert report.total == len(frames)
    assert report.decided + report.undecidable == report.total
    assert report.ipv4 + report.ipv6 == report.decided
    assert report.reasons == {
        REASON_TRUNCATED_NETWORK_HEADER: 2,
        REASON_TRUNCATED_LINK_HEADER: 1,
        REASON_NON_IP_OUTER: 1,
    }


def test_index_is_position_within_interface_stream():
    frames = cap.ethernet_frames()
    records = [(float(index), frame) for index, (_label, frame) in enumerate(frames)]
    report = az.analyze_records(records, dpkt.pcap.DLT_EN10MB)
    assert [frame.index for frame in report.frames] == list(range(len(frames)))


@pytest.mark.parametrize('profile', cap.PROFILES, ids=[p[0] for p in cap.PROFILES])
def test_every_profile_partitions_cleanly(profile):
    name, linktype, builder = profile
    report = az.analyze_records(
        [(0.0, frame) for _label, frame in builder()], linktype)
    assert report.total > 0
    assert report.decided + report.undecidable == report.total
    for frame in report.frames:
        if frame.verdict == DECIDED:
            assert frame.reason == REASON_DECIDED
            assert frame.family in (FAMILY_IPV4, FAMILY_IPV6)
            assert frame.src and frame.dst
        else:
            assert frame.reason != REASON_DECIDED


def test_tunnel_detection_uses_version_nibble_not_dispatch_table():
    # dpkt registers IP protocol 41 to the IPv6 class even for an IPv4 outer;
    # the analyzer must label the inner family from its version nibble.
    outer_v4_with_v6 = dpkt.ip.IP(
        src=b'\x01\x01\x01\x01', dst=b'\x02\x02\x02\x02',
        p=41, data=dpkt.ip6.IP6(
            src=b'\x20' * 16, dst=b'\x30' * 16, nxt=6,
            data=dpkt.tcp.TCP(sport=1, dport=2)))
    frame = _ethernet(outer_v4_with_v6, dpkt.ethernet.ETH_TYPE_IP)
    verdict = az.classify_frame(frame, dpkt.pcap.DLT_EN10MB)
    assert verdict.verdict == DECIDED
    assert verdict.family == FAMILY_IPV4
    assert verdict.encapsulations == [FAMILY_IPV6]

    outer_v6_with_v4 = dpkt.ip6.IP6(
        src=b'\x20' * 16, dst=b'\x30' * 16, nxt=41,
        data=dpkt.ip.IP(src=b'\x0a\x00\x00\x01', dst=b'\x0a\x00\x00\x02',
                        p=6, data=dpkt.tcp.TCP(sport=1, dport=2)))
    frame6 = _ethernet(outer_v6_with_v4, dpkt.ethernet.ETH_TYPE_IP6)
    verdict6 = az.classify_frame(frame6, dpkt.pcap.DLT_EN10MB)
    assert verdict6.family == FAMILY_IPV6
    assert verdict6.encapsulations == [FAMILY_IPV4]


def test_truncated_gre_payload_keeps_reliable_outer_decision():
    inner = dpkt.ip.IP(src=b'\xc0\xa8\x01\x01', dst=b'\xc0\xa8\x01\x02',
                       p=1, data=dpkt.icmp.ICMP())
    tunnel = dpkt.gre.GRE(p=dpkt.ethernet.ETH_TYPE_IP, data=inner)
    outer = dpkt.ip.IP(src=b'\x0a\x09\x09\x09', dst=b'\x0a\x08\x08\x08',
                       p=dpkt.ip.IP_PROTO_GRE, data=tunnel)
    frame = _ethernet(outer, dpkt.ethernet.ETH_TYPE_IP)
    # Keep the full 20-byte outer IP header but cut into the GRE layer.
    truncated = frame[:dpkt.ethernet.ETH_HDR_LEN + dpkt.ip.IP_HDR_LEN + 2]
    verdict = az.classify_frame(truncated, dpkt.pcap.DLT_EN10MB)
    assert verdict.verdict == DECIDED
    assert (verdict.src, verdict.dst) == ('10.9.9.9', '10.8.8.8')


def test_mpls_and_teb_paths():
    ip_packet = cap._ipv4(1, 2)
    mpls_frame = _ethernet(b'\x00\x01\x01\xff' + bytes(ip_packet),
                           dpkt.ethernet.ETH_TYPE_MPLS)
    mpls_verdict = az.classify_frame(mpls_frame, dpkt.pcap.DLT_EN10MB)
    assert mpls_verdict.verdict == DECIDED
    assert mpls_verdict.family == FAMILY_IPV4

    inner_ethernet = _ethernet(ip_packet, dpkt.ethernet.ETH_TYPE_IP)
    teb_frame = _ethernet(inner_ethernet, dpkt.ethernet.ETH_TYPE_TEB)
    teb_verdict = az.classify_frame(teb_frame, dpkt.pcap.DLT_EN10MB)
    assert teb_verdict.verdict == DECIDED
    assert teb_verdict.encapsulations[0] == 'teb'
