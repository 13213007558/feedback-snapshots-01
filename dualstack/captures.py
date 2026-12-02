# -*- coding: utf-8 -*-
"""Deterministic offline capture fixtures for dual-stack coverage checks.

The frame definitions here are plain bytes built with dpkt protocol classes.
The same bytes are written into classic pcap and pcapng files so that any
counter difference between the two reader formats is a reader bug rather than
a fixture difference.  No network traffic is produced.

Three capture profiles are provided, one per link layer:

* Ethernet (DLT_EN10MB) - plain frames, encapsulated frames and truncations;
* Linux cooked capture v1 (DLT_LINUX_SLL) - the same outer scenarios behind an
  SLL header;
* raw IP (DLT_RAW) - frames starting directly at the IP header.
"""
from __future__ import absolute_import

import socket
import struct

from dpkt import arp
from dpkt import ethernet
from dpkt import gre
from dpkt import icmp
from dpkt import ip as ipmod
from dpkt import ip6 as ip6mod
from dpkt import pcap
from dpkt import pcapng
from dpkt import ppp
from dpkt import sll as sllmod
from dpkt import tcp
from dpkt.compat import BytesIO

# Stable outer addresses used by every fixture, making reports easy to audit.
OUTER_V4_SRC = '10.0.0.1'
OUTER_V4_DST = '10.0.0.2'
OUTER_V6_SRC = '2001:db8::1'
OUTER_V6_DST = '2001:db8::2'
INNER_V4_SRC = '192.168.1.1'
INNER_V4_DST = '192.168.1.2'

_DST_MAC = b'\x00' * 6
_SRC_MAC = b'\x11' * 6


def _ipv4(sport, dport, src=OUTER_V4_SRC, dst=OUTER_V4_DST):
    return ipmod.IP(
        src=socket_inet(src, socket.AF_INET),
        dst=socket_inet(dst, socket.AF_INET),
        p=ipmod.IP_PROTO_TCP,
        data=tcp.TCP(sport=sport, dport=dport),
    )


def _ipv6(sport, dport, src=OUTER_V6_SRC, dst=OUTER_V6_DST):
    return ip6mod.IP6(
        src=socket_inet(src, socket.AF_INET6),
        dst=socket_inet(dst, socket.AF_INET6),
        nxt=ipmod.IP_PROTO_TCP,
        data=tcp.TCP(sport=sport, dport=dport),
    )


def socket_inet(text, family):
    return socket.inet_pton(family, text)


def _ethernet(payload, ethertype):
    return bytes(ethernet.Ethernet(dst=_DST_MAC, src=_SRC_MAC,
                                   type=ethertype, data=payload))


def _gre_ipv4_frame():
    inner = ipmod.IP(
        src=socket_inet(INNER_V4_SRC, socket.AF_INET),
        dst=socket_inet(INNER_V4_DST, socket.AF_INET),
        p=ipmod.IP_PROTO_ICMP,
        data=icmp.ICMP(),
    )
    tunnel = gre.GRE(p=ethernet.ETH_TYPE_IP, data=inner)
    outer = ipmod.IP(
        src=socket_inet(OUTER_V4_SRC, socket.AF_INET),
        dst=socket_inet(OUTER_V4_DST, socket.AF_INET),
        p=ipmod.IP_PROTO_GRE,
        data=tunnel,
    )
    return _ethernet(outer, ethernet.ETH_TYPE_IP)


def _pppoe_ipv4_frame():
    ppp_frame = bytes(ppp.PPP(p=ppp.PPP_IP, data=_ipv4(5000, 53)))
    pppoe_hdr = b'\x11\x00\x00\x01' + struct.pack('>H', len(ppp_frame))
    return _ethernet(pppoe_hdr + ppp_frame, ethernet.ETH_TYPE_PPPoE)


def _arp_frame():
    return _ethernet(
        arp.ARP(sha=_SRC_MAC, spa=socket_inet(OUTER_V4_SRC, socket.AF_INET),
                tha=b'\x00' * 6, tpa=socket_inet(OUTER_V4_DST, socket.AF_INET)),
        ethernet.ETH_TYPE_ARP,
    )


def ethernet_frames():
    """Return the ordered Ethernet fixture as ``(label, frame_bytes)``."""
    full_v4_a = _ethernet(_ipv4(1000, 80), ethernet.ETH_TYPE_IP)
    full_v4_b = _ethernet(_ipv4(2000, 443), ethernet.ETH_TYPE_IP)
    full_v6 = _ethernet(_ipv6(3000, 443), ethernet.ETH_TYPE_IP6)
    gre_frame = _gre_ipv4_frame()
    pppoe_frame = _pppoe_ipv4_frame()

    # Only the outer marker survives: the captured IP header is shorter than
    # the fixed 20/40-byte header that carries both addresses.
    truncated_v4 = full_v4_a[:ethernet.ETH_HDR_LEN + 12]
    truncated_v6 = full_v6[:ethernet.ETH_HDR_LEN + 24]
    # Cut inside the Ethernet header itself - even the ethertype is missing.
    truncated_link = full_v4_a[:8]
    arp_frame = _arp_frame()

    return [
        ('ipv4_full_tcp_80', full_v4_a),
        ('ipv4_full_tcp_443', full_v4_b),
        ('ipv6_full_tcp_443', full_v6),
        ('ipv4_gre_encapsulated', gre_frame),
        ('ipv4_pppoe_encapsulated', pppoe_frame),
        ('ipv4_truncated_after_marker', truncated_v4),
        ('ipv6_truncated_after_marker', truncated_v6),
        ('truncated_inside_ethernet_header', truncated_link),
        ('arp_non_ip_outer', arp_frame),
    ]


def _sll_wrap(ip_packet, ethtype):
    return bytes(sllmod.SLL(
        type=0, hrd=1, hlen=6, hdr=b'\x00' * 8,
        ethtype=ethtype, data=ip_packet,
    ))


def sll_frames():
    """Ordered Linux cooked-capture fixture as ``(label, frame_bytes)``."""
    full_v4_a = _sll_wrap(_ipv4(1000, 80), ethernet.ETH_TYPE_IP)
    full_v4_b = _sll_wrap(_ipv4(2000, 443), ethernet.ETH_TYPE_IP)
    full_v6 = _sll_wrap(_ipv6(3000, 443), ethernet.ETH_TYPE_IP6)
    truncated_v4 = full_v4_a[:sllmod.SLL.__hdr_len__ + 12]
    truncated_link = full_v4_a[:8]
    return [
        ('sll_ipv4_full_tcp_80', full_v4_a),
        ('sll_ipv4_full_tcp_443', full_v4_b),
        ('sll_ipv6_full_tcp_443', full_v6),
        ('sll_ipv4_truncated_after_marker', truncated_v4),
        ('sll_truncated_inside_sll_header', truncated_link),
    ]


def raw_frames():
    """Ordered raw-IP fixture as ``(label, frame_bytes)``."""
    full_v4 = bytes(_ipv4(1000, 80))
    full_v6 = bytes(_ipv6(3000, 443))
    truncated_v4 = full_v4[:12]
    truncated_v6 = full_v6[:24]
    return [
        ('raw_ipv4_full_tcp_80', full_v4),
        ('raw_ipv6_full_tcp_443', full_v6),
        ('raw_ipv4_truncated_after_marker', truncated_v4),
        ('raw_ipv6_truncated_after_marker', truncated_v6),
    ]


PROFILES = [
    ('en10mb', pcap.DLT_EN10MB, ethernet_frames),
    ('linux_sll', pcap.DLT_LINUX_SLL, sll_frames),
    ('raw', pcap.DLT_RAW, raw_frames),
]


def write_pcap(fileobj, linktype, frames):
    """Write ``(label, bytes)`` frames into a classic pcap stream."""
    writer = pcap.Writer(fileobj, linktype=linktype)
    for index, (_label, frame) in enumerate(frames):
        writer.writepkt(frame, ts=1000 + index)
    fileobj.flush()
    return fileobj


def _idb(name, linktype):
    option = pcapng.PcapngOptionLE(
        code=pcapng.PCAPNG_OPT_IF_NAME, data=name.encode('utf-8'))
    end = pcapng.PcapngOptionLE()
    return pcapng.InterfaceDescriptionBlockLE(
        linktype=linktype, snaplen=1500, opts=[option, end])


def write_pcapng(fileobj, linktype, frames, interface_name=None):
    """Write the same frames into a pcapng stream with a named interface."""
    if interface_name is None:
        interface_name = 'if0-dlt{0}'.format(linktype)
    writer = pcapng.Writer(fileobj, idb=[_idb(interface_name, linktype)])
    for index, (_label, frame) in enumerate(frames):
        writer.writepkt(frame, ts=1000 + index)
    fileobj.flush()
    return fileobj


def write_multi_interface_pcapng(fileobj, profiles):
    """Write one IDB per profile and attribute each frame to its interface."""
    idbs = [_idb('if{0}-dlt{1}'.format(i, linktype), linktype)
            for i, (_name, linktype, _builder) in enumerate(profiles)]
    writer = pcapng.Writer(fileobj, idb=idbs)
    for iface_id, (_name, linktype, builder) in enumerate(profiles):
        for index, (_label, frame) in enumerate(builder()):
            block = pcapng.EnhancedPacketBlockLE(
                iface_id=iface_id, pkt_data=frame)
            writer.writepkt(block, ts=1000 + iface_id * 100 + index)
    fileobj.flush()
    return fileobj


def pcap_bytes(linktype, frames):
    return write_pcap(BytesIO(), linktype, frames).getvalue()


def pcapng_bytes(linktype, frames, interface_name=None):
    return write_pcapng(BytesIO(), linktype, frames,
                        interface_name).getvalue()


def build_profile_files(linktype, builder):
    """Return matching ``(pcap_bytes, pcapng_bytes)`` for one profile."""
    frames = builder()
    return pcap_bytes(linktype, frames), pcapng_bytes(linktype, frames)


def build_all(directory):
    """Materialize every fixture pair and the multi-interface file.

    Returns a dict mapping logical file names to absolute paths.
    """
    import os

    os.makedirs(directory, exist_ok=True)
    paths = {}
    multi = BytesIO()
    write_multi_interface_pcapng(multi, PROFILES)
    multi_path = os.path.join(directory, 'dualstack-multi.pcapng')
    with open(multi_path, 'wb') as handle:
        handle.write(multi.getvalue())
    paths['multi_pcapng'] = multi_path

    for name, linktype, builder in PROFILES:
        frames = builder()
        pcap_path = os.path.join(directory, name + '.pcap')
        pcapng_path = os.path.join(directory, name + '.pcapng')
        with open(pcap_path, 'wb') as handle:
            write_pcap(handle, linktype, frames)
        with open(pcapng_path, 'wb') as handle:
            write_pcapng(handle, linktype, frames,
                         interface_name='if0-dlt{0}'.format(linktype))
        paths[name + '_pcap'] = pcap_path
        paths[name + '_pcapng'] = pcapng_path
    return paths
