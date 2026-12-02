# -*- coding: utf-8 -*-
"""End-to-end checks through the real dpkt pcap/pcapng reader entry points.

The same frame bytes are written into both file formats.  The tests assert
that the records actually delivered by the readers lead to identical
per-interface denominators, family counts and undecidable reasons.
"""
import dpkt
import pytest
from dpkt.compat import BytesIO

from dualstack import analyzer as az
from dualstack import captures as cap
from dualstack.report import compare_reports, counter_signature


@pytest.mark.parametrize('profile', cap.PROFILES, ids=[p[0] for p in cap.PROFILES])
def test_pcap_and_pcapng_readers_deliver_identical_frames(profile):
    name, linktype, builder = profile
    frames = builder()
    pcap_data = cap.pcap_bytes(linktype, frames)
    pcapng_data = cap.pcapng_bytes(linktype, frames)

    pcap_records = list(dpkt.pcap.Reader(BytesIO(pcap_data)))
    pcapng_records = list(dpkt.pcapng.Reader(BytesIO(pcapng_data)))

    # The reading entry points must hand back exactly the bytes written.
    assert [buf for _ts, buf in pcap_records] == [frame for _label, frame in frames]
    assert [buf for _ts, buf in pcapng_records] == [frame for _label, frame in frames]
    assert dpkt.pcap.Reader(BytesIO(pcap_data)).datalink() == linktype
    assert dpkt.pcapng.Reader(BytesIO(pcapng_data)).datalink() == linktype


@pytest.mark.parametrize('profile', cap.PROFILES, ids=[p[0] for p in cap.PROFILES])
def test_statistical_parity_between_formats(profile):
    name, linktype, builder = profile
    pcap_data, pcapng_data = cap.build_profile_files(linktype, builder)

    report_pcap = az.analyze_capture(BytesIO(pcap_data), source=name + '.pcap')
    report_pcapng = az.analyze_capture(BytesIO(pcapng_data),
                                       source=name + '.pcapng')

    assert counter_signature(report_pcap) == counter_signature(report_pcapng)
    assert compare_reports(report_pcap, report_pcapng) == []


def test_ethernet_expected_counters():
    frames = cap.ethernet_frames()
    report = az.analyze_capture(
        BytesIO(cap.pcap_bytes(dpkt.pcap.DLT_EN10MB, frames)), source='en10mb')
    interface = list(report.interfaces.values())[0]

    assert interface.total == 9
    assert interface.ipv4 == 4
    assert interface.ipv6 == 1
    assert interface.decided == 5
    assert interface.undecidable == 4
    assert interface.reasons['truncated_network_header'] == 2
    assert interface.reasons['truncated_link_header'] == 1
    assert interface.reasons['non_ip_outer'] == 1


def test_sll_and_raw_expected_counters():
    sll_report = az.analyze_capture(
        BytesIO(cap.pcap_bytes(dpkt.pcap.DLT_LINUX_SLL, cap.sll_frames())),
        source='sll')
    sll = list(sll_report.interfaces.values())[0]
    assert (sll.total, sll.ipv4, sll.ipv6, sll.decided, sll.undecidable) == \
        (5, 2, 1, 3, 2)

    raw_report = az.analyze_capture(
        BytesIO(cap.pcap_bytes(dpkt.pcap.DLT_RAW, cap.raw_frames())),
        source='raw')
    raw = list(raw_report.interfaces.values())[0]
    assert (raw.total, raw.ipv4, raw.ipv6, raw.decided, raw.undecidable) == \
        (4, 1, 1, 2, 2)


def test_multi_interface_pcapng_attributes_every_frame():
    stream = BytesIO()
    cap.write_multi_interface_pcapng(stream, cap.PROFILES)
    stream.seek(0)
    report = az.analyze_capture(stream, source='multi')

    assert list(report.interfaces) == ['if0-dlt1', 'if1-dlt113', 'if2-dlt12']
    totals = [interface.total for interface in report.interfaces.values()]
    assert totals == [len(cap.ethernet_frames()),
                      len(cap.sll_frames()),
                      len(cap.raw_frames())]

    # The per-interface totals must match what the single-interface pcap files
    # produce for the same frame bytes.
    for iface_id, (name, linktype, builder) in enumerate(cap.PROFILES):
        single = az.analyze_capture(
            BytesIO(cap.pcap_bytes(linktype, builder())), source=name)
        single_iface = list(single.interfaces.values())[0]
        multi_iface = report.interfaces['if{0}-dlt{1}'.format(iface_id, linktype)]
        assert multi_iface.total == single_iface.total
        assert multi_iface.ipv4 == single_iface.ipv4
        assert multi_iface.ipv6 == single_iface.ipv6
        assert multi_iface.reasons == single_iface.reasons


def test_universal_reader_accepts_both_formats():
    for linktype, builder in (
        (dpkt.pcap.DLT_EN10MB, cap.ethernet_frames),
        (dpkt.pcap.DLT_LINUX_SLL, cap.sll_frames),
    ):
        frames = builder()
        for data in (cap.pcap_bytes(linktype, frames),
                     cap.pcapng_bytes(linktype, frames)):
            reader = dpkt.pcap.UniversalReader(BytesIO(data))
            assert len(list(reader)) == len(frames)


def test_timestamps_survive_round_trip_in_both_formats():
    frames = cap.ethernet_frames()[:3]
    pcap_stream = BytesIO()
    cap.write_pcap(pcap_stream, dpkt.pcap.DLT_EN10MB, frames)
    pcapng_stream = BytesIO()
    cap.write_pcapng(pcapng_stream, dpkt.pcap.DLT_EN10MB, frames)

    pcap_ts = [ts for ts, _buf in dpkt.pcap.Reader(BytesIO(pcap_stream.getvalue()))]
    pcapng_ts = [ts for ts, _buf in dpkt.pcapng.Reader(
        BytesIO(pcapng_stream.getvalue()))]
    assert pcap_ts == pcapng_ts == [1000.0, 1001.0, 1002.0]


def test_parity_check_reports_counter_mismatch():
    good = az.analyze_capture(
        BytesIO(cap.pcap_bytes(dpkt.pcap.DLT_EN10MB, cap.ethernet_frames())),
        source='good')
    fewer_frames = cap.ethernet_frames()[:-1]
    bad = az.analyze_capture(
        BytesIO(cap.pcap_bytes(dpkt.pcap.DLT_EN10MB, fewer_frames)),
        source='bad')
    mismatches = compare_reports(good, bad, label_a='good', label_b='bad')
    assert any('total' in item for item in mismatches)


def test_big_endian_pcapng_uses_same_counters_as_little_endian():
    from dpkt import pcapng
    from io import BytesIO

    frames = cap.ethernet_frames()
    stream = BytesIO()
    stream.write(bytes(pcapng.SectionHeaderBlock()))
    stream.write(bytes(pcapng.InterfaceDescriptionBlock(
        linktype=dpkt.pcap.DLT_EN10MB, snaplen=1500)))
    for index, (_label, frame) in enumerate(frames):
        timestamp = int((1000 + index) * 1_000_000)
        block = pcapng.EnhancedPacketBlock(
            iface_id=0, pkt_data=frame,
            ts_high=timestamp >> 32, ts_low=timestamp & 0xffffffff)
        stream.write(bytes(block))
    stream.seek(0)

    report = az.analyze_capture(stream, source='big-endian')
    interface = list(report.interfaces.values())[0]
    assert (interface.total, interface.ipv4, interface.ipv6,
            interface.decided, interface.undecidable) == (9, 4, 1, 5, 4)
