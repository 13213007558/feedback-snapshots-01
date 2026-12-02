# -*- coding: utf-8 -*-
"""Classify offline-captured frames by whether the outer IP address family can
be decided reliably.

The analyzer only looks at the raw frame bytes delivered by the pcap/pcapng
readers.  Every frame falls into one of two buckets:

* ``decided``  - an outer IPv4 or IPv6 header was fully present, so both outer
  addresses and the address family are known;
* ``undecidable`` - only the link-layer marker (or nothing at all) survived.
  The machine-readable ``reason`` explains why.

Frames whose outer IP is fully present but tunnels another packet (GRE,
IP-in-IP, Ethernet-in-Ethernet) are still counted once against the *outer*
family: the encapsulated payload never changes the per-interface denominator.
"""
from __future__ import absolute_import

import socket
import struct
from collections import OrderedDict

import dpkt
from dpkt import ethernet
from dpkt import ip as ipmod
from dpkt import ip6 as ip6mod
from dpkt import loopback as loopbackmod
from dpkt import pcap
from dpkt import pcapng
from dpkt import ppp
from dpkt import pppoe
from dpkt import sll as sllmod
from dpkt import sll2 as sll2mod

# Verdict / reason labels.  These strings are part of the reporting contract and
# are also used by the tests, so they are kept stable.
DECIDED = 'decided'
UNDECIDABLE = 'undecidable'
FAMILY_IPV4 = 'ipv4'
FAMILY_IPV6 = 'ipv6'
FAMILY_NONE = 'none'

REASON_DECIDED = 'decided'
# The link-layer header itself was cut short, so no outer marker is available.
REASON_TRUNCATED_LINK_HEADER = 'truncated_link_header'
# A link-layer marker named IPv4/IPv6, but the captured IP header was too short
# to hold both outer addresses.
REASON_TRUNCATED_NETWORK_HEADER = 'truncated_network_header'
# The frame carried a complete, non-IP outer protocol (ARP, LLDP, unknown
# ethertype, ...), so there is no outer IP address family to report.
REASON_NON_IP_OUTER = 'non_ip_outer'
# The capture linktype is not handled by this analyzer.
REASON_UNKNOWN_LINKTYPE = 'unknown_linktype'

_IPV4 = ethernet.ETH_TYPE_IP
_IPV6 = ethernet.ETH_TYPE_IP6
_VLAN_TYPES = ethernet._ETH_TYPES_QINQ
_MPLS_TYPES = (ethernet.ETH_TYPE_MPLS, ethernet.ETH_TYPE_MPLS_MCAST)
_PPPOE_SESSION = ethernet.ETH_TYPE_PPPoE
_TEB = ethernet.ETH_TYPE_TEB

# Linktypes whose on-wire frame starts directly with the IP header.
_RAW_LINKTYPES = frozenset([pcap.DLT_RAW, pcap.DLT_IPV4, pcap.DLT_IPV6])
_NULL_LINKTYPES = frozenset([pcap.DLT_NULL, pcap.DLT_LOOP])

_IP_PROTO_IPIP = ipmod.IP_PROTO_IPIP
_IP_PROTO_IP6IP = 41          # IPv6 encapsulation (RFC 2473)
_IP_PROTO_GRE = ipmod.IP_PROTO_GRE


class FrameVerdict(object):
    """Per-frame classification result.

    Attributes:
        index: zero-based position of the frame within its interface stream.
        family: ``FAMILY_IPV4``, ``FAMILY_IPV6`` or ``FAMILY_NONE``.
        verdict: ``DECIDED`` or ``UNDECIDABLE``.
        reason: one of the ``REASON_*`` constants.
        src/dst: outer addresses as text, or ``None`` when undecidable.
        encapsulations: ordered outer-to-inner tunnel labels found behind the
            outer IP header (e.g. ``['gre', 'ipv4']``).
        marker: link-layer family hint observed before the IP header, or
            ``FAMILY_NONE`` when no marker was available.
    """

    __slots__ = ('index', 'family', 'verdict', 'reason', 'src', 'dst',
                 'encapsulations', 'marker')

    def __init__(self, index, family, verdict, reason, src=None, dst=None,
                 encapsulations=None, marker=FAMILY_NONE):
        self.index = index
        self.family = family
        self.verdict = verdict
        self.reason = reason
        self.src = src
        self.dst = dst
        self.encapsulations = encapsulations or []
        self.marker = marker

    @property
    def decidable(self):
        return self.verdict == DECIDED

    def as_dict(self):
        return OrderedDict([
            ('index', self.index),
            ('family', self.family),
            ('verdict', self.verdict),
            ('reason', self.reason),
            ('marker', self.marker),
            ('src', self.src),
            ('dst', self.dst),
            ('encapsulations', list(self.encapsulations)),
        ])

    def __repr__(self):
        return ('FrameVerdict(index={0!r}, family={1!r}, verdict={2!r}, '
                'reason={3!r}, src={4!r}, dst={5!r})').format(
                    self.index, self.family, self.verdict, self.reason,
                    self.src, self.dst)


class InterfaceReport(object):
    """Aggregate counters for one capture interface."""

    def __init__(self, interface, linktype):
        self.interface = interface
        self.linktype = linktype
        self.total = 0
        self.ipv4 = 0
        self.ipv6 = 0
        self.decided = 0
        self.undecidable = 0
        # Ordered so the first occurrence of a reason is reflected in output.
        self.reasons = OrderedDict()
        self.frames = []

    def add(self, frame):
        self.total += 1
        self.frames.append(frame)
        if frame.verdict == DECIDED:
            self.decided += 1
            if frame.family == FAMILY_IPV4:
                self.ipv4 += 1
            elif frame.family == FAMILY_IPV6:
                self.ipv6 += 1
        else:
            self.undecidable += 1
            self.reasons[frame.reason] = self.reasons.get(frame.reason, 0) + 1

    def as_dict(self):
        return OrderedDict([
            ('interface', self.interface),
            ('linktype', self.linktype),
            ('total', self.total),
            ('ipv4', self.ipv4),
            ('ipv6', self.ipv6),
            ('decided', self.decided),
            ('undecidable', self.undecidable),
            ('reasons', OrderedDict(self.reasons)),
        ])


class CaptureReport(object):
    """All interface reports produced for one capture file."""

    def __init__(self, source, interfaces=None):
        self.source = source
        self.interfaces = OrderedDict() if interfaces is None else interfaces

    def _report_for(self, interface, linktype):
        report = self.interfaces.get(interface)
        if report is None:
            report = InterfaceReport(interface, linktype)
            self.interfaces[interface] = report
        return report

    def add(self, interface, linktype, frame):
        self._report_for(interface, linktype).add(frame)

    def counters(self):
        """Comparable, format-independent counter mapping."""
        return OrderedDict(
            (name, report.as_dict())
            for name, report in self.interfaces.items()
        )

    def as_dict(self):
        return OrderedDict([
            ('source', self.source),
            ('interfaces', self.counters()),
        ])


def _family_for_ethertype(ethertype):
    if ethertype == _IPV4:
        return FAMILY_IPV4
    if ethertype == _IPV6:
        return FAMILY_IPV6
    return FAMILY_NONE


def _walk_ethernet_marker(buf):
    """Follow Ethernet-style tags until the first network-layer marker.

    Returns ``(ethertype, payload, truncated)``.  ``ethertype`` is the terminal
    ethertype (IP, IPv6, PPPoE, MPLS, ...).  ``truncated`` is set when a tag
    header could not be read completely.
    """
    if len(buf) < ethernet.ETH_HDR_LEN:
        return None, b'', True
    ethertype = struct_unpack_be16(buf, 12)
    payload = buf[ethernet.ETH_HDR_LEN:]

    # 802.1Q / QinQ: each tag is 4 bytes and ends with the next ethertype.
    while ethertype in _VLAN_TYPES:
        if len(payload) < 4:
            return ethertype, payload, True
        ethertype = struct_unpack_be16(payload, 2)
        payload = payload[4:]

    # MPLS labels are 4 bytes each; the bottom-of-stack bit ends the stack.
    while ethertype in _MPLS_TYPES:
        if len(payload) < 4:
            return ethertype, payload, True
        bottom_of_stack = payload[2] & 0x01
        payload = payload[4:]
        if bottom_of_stack:
            # The label stack does not name a network protocol.  The IP
            # version nibble of the payload is used instead.
            ethertype = _ip_version_marker(payload)
            break

    return ethertype, payload, False


def struct_unpack_be16(buf, offset):
    return (buf[offset] << 8) | buf[offset + 1]


def _ip_version_marker(buf):
    """Return the IP-family ethertype implied by an IP version nibble."""
    if not buf:
        return None
    version = buf[0] >> 4
    if version == 4:
        return _IPV4
    if version == 6:
        return _IPV6
    return None


def _parse_outer_ip(ethertype, payload):
    """Parse the outermost IP header and walk recognized tunnels.

    Returns ``(family, src, dst, encapsulations, truncated)``.  ``truncated``
    is True when the marker promised an IP header but the captured bytes were
    too short to contain the full fixed header (and therefore the addresses).
    """
    family = _family_for_ethertype(ethertype)
    if family == FAMILY_NONE:
        return FAMILY_NONE, None, None, [], False

    if family == FAMILY_IPV4:
        if len(payload) < ipmod.IP_HDR_LEN:
            return family, None, None, [], True
        outer = ipmod.IP(payload)
        src = socket.inet_ntop(socket.AF_INET, outer.src)
        dst = socket.inet_ntop(socket.AF_INET, outer.dst)
        encapsulations = _walk_ip_tunnels(outer)
    else:
        if len(payload) < ip6mod.IP6.__hdr_len__:
            return family, None, None, [], True
        outer = ip6mod.IP6(payload)
        src = socket.inet_ntop(socket.AF_INET6, outer.src)
        dst = socket.inet_ntop(socket.AF_INET6, outer.dst)
        encapsulations = _walk_ip6_tunnels(outer)

    return family, src, dst, encapsulations, False


def _ip_packet_from_bytes(buf):
    """Parse an IP header from raw bytes using its version nibble.

    dpkt's protocol dispatch tables do not distinguish IPv4-in-IPv6 (41) from
    IPv6-in-IPv4, so tunnel detection keys off the on-wire version nibble
    rather than the outer protocol number's registered class.
    """
    if not buf:
        return None
    version = buf[0] >> 4
    try:
        if version == 4 and len(buf) >= ipmod.IP_HDR_LEN:
            return ipmod.IP(buf)
        if version == 6 and len(buf) >= ip6mod.IP6.__hdr_len__:
            return ip6mod.IP6(buf)
    except dpkt.UnpackError:
        return None
    return None


def _payload_bytes(packet):
    return packet.data if isinstance(packet.data, (bytes, bytearray)) else bytes(packet.data)


def _walk_ip_tunnels(ip_packet, depth=0):
    """Describe recognized tunnels behind an outer IPv4 header."""
    labels = []
    current = ip_packet
    while depth < 4:
        depth += 1
        proto = current.p
        payload = _payload_bytes(current)
        if proto == _IP_PROTO_GRE:
            try:
                gre_packet = dpkt.gre.GRE(payload)
            except dpkt.UnpackError:
                break
            labels.append('gre')
            inner = _ip_packet_from_bytes(_payload_bytes(gre_packet))
            if inner is None:
                break
            return labels + _label_tunnel_head(inner, depth)
        if proto in (_IP_PROTO_IPIP, _IP_PROTO_IP6IP):
            inner = _ip_packet_from_bytes(payload)
            if inner is None:
                break
            return labels + _label_tunnel_head(inner, depth)
        break
    return labels


def _label_tunnel_head(packet, depth):
    """Label the family of ``packet`` and continue walking its own tunnels."""
    if isinstance(packet, ipmod.IP):
        return [FAMILY_IPV4] + _walk_ip_tunnels(packet, depth)
    return [FAMILY_IPV6] + _walk_ip6_tunnels(packet, depth)


def _walk_ip6_tunnels(ip6_packet, depth=0):
    """Describe recognized tunnels behind an outer IPv6 header."""
    nxt = ip6_packet.nxt
    payload = _payload_bytes(ip6_packet)
    if nxt == _IP_PROTO_GRE:
        try:
            gre_packet = dpkt.gre.GRE(payload)
        except dpkt.UnpackError:
            return []
        inner = _ip_packet_from_bytes(_payload_bytes(gre_packet))
        if inner is None:
            return ['gre']
        return ['gre'] + _label_tunnel_head(inner, depth)
    if nxt in (_IP_PROTO_IPIP, _IP_PROTO_IP6IP):
        inner = _ip_packet_from_bytes(payload)
        if inner is None:
            return []
        return _label_tunnel_head(inner, depth)
    return []


def _undecidable(index, marker, reason):
    family = marker if marker in (FAMILY_IPV4, FAMILY_IPV6) else FAMILY_NONE
    return FrameVerdict(index, family, UNDECIDABLE, reason, marker=marker)


def _classify_en10mb(index, buf):
    ethertype, payload, truncated = _walk_ethernet_marker(buf)
    if truncated:
        return _undecidable(index, _family_for_ethertype(ethertype),
                            REASON_TRUNCATED_LINK_HEADER)

    if ethertype in (_IPV4, _IPV6):
        family, src, dst, enc, trunc = _parse_outer_ip(ethertype, payload)
        if trunc:
            return _undecidable(index, family, REASON_TRUNCATED_NETWORK_HEADER)
        return FrameVerdict(index, family, DECIDED, REASON_DECIDED,
                            src, dst, enc, marker=family)

    if ethertype == _PPPOE_SESSION:
        return _classify_pppoe(index, payload)

    if ethertype == _TEB and len(payload) >= ethernet.ETH_HDR_LEN:
        # Transparent Ethernet bridging: an inner Ethernet frame follows, but
        # the outer Ethernet header itself carried no IP addresses.
        inner = _classify_en10mb(index, payload)
        if inner.verdict == DECIDED:
            inner.encapsulations = ['teb'] + inner.encapsulations
        return inner

    # ARP, LLDP, unknown ethertypes, ... are complete but non-IP.
    return _undecidable(index, FAMILY_NONE, REASON_NON_IP_OUTER)


def _classify_pppoe(index, payload):
    # PPPoE session header is 6 bytes; the PPP frame follows.  The optional
    # HDLC-like address/control bytes (0xff 0x03) may precede the protocol
    # field, which itself may be compressed to one byte.
    ppp_offset = pppoe.PPPoE.__hdr_len__
    if len(payload) < ppp_offset + 1:
        return _undecidable(index, FAMILY_NONE, REASON_TRUNCATED_LINK_HEADER)

    cursor = ppp_offset
    if len(payload) > cursor + 1 and payload[cursor] == 0xff and \
            payload[cursor + 1] == 0x03:
        cursor += 2

    if cursor >= len(payload):
        return _undecidable(index, FAMILY_NONE, REASON_TRUNCATED_LINK_HEADER)
    if payload[cursor] & ppp.PFC_BIT == 0:
        if len(payload) < cursor + 2:
            return _undecidable(index, FAMILY_NONE,
                                REASON_TRUNCATED_LINK_HEADER)
        proto = struct_unpack_be16(payload, cursor)
        cursor += 2
    else:
        proto = payload[cursor]
        cursor += 1

    ip_payload = payload[cursor:]
    if proto == ppp.PPP_IP:
        ethertype = _IPV4
    elif proto == ppp.PPP_IP6:
        ethertype = _IPV6
    else:
        return _undecidable(index, FAMILY_NONE, REASON_NON_IP_OUTER)

    family, src, dst, enc, trunc = _parse_outer_ip(ethertype, ip_payload)
    if trunc:
        return _undecidable(index, family, REASON_TRUNCATED_NETWORK_HEADER)
    return FrameVerdict(index, family, DECIDED, REASON_DECIDED,
                        src, dst, ['pppoe'] + enc, marker=family)


def _classify_sll(index, buf, sll_class):
    if len(buf) < sll_class.__hdr_len__:
        return _undecidable(index, FAMILY_NONE, REASON_TRUNCATED_LINK_HEADER)
    packet = sll_class(buf)
    ethertype = packet.ethtype
    payload = buf[sll_class.__hdr_len__:]
    if ethertype not in (_IPV4, _IPV6):
        return _undecidable(index, FAMILY_NONE, REASON_NON_IP_OUTER)
    family, src, dst, enc, trunc = _parse_outer_ip(ethertype, payload)
    if trunc:
        return _undecidable(index, family, REASON_TRUNCATED_NETWORK_HEADER)
    return FrameVerdict(index, family, DECIDED, REASON_DECIDED,
                        src, dst, enc, marker=family)


def _classify_loopback(index, buf):
    if len(buf) < loopbackmod.Loopback.__hdr_len__:
        return _undecidable(index, FAMILY_NONE, REASON_TRUNCATED_LINK_HEADER)
    packet = loopbackmod.Loopback(buf)
    payload = buf[loopbackmod.Loopback.__hdr_len__:]
    if packet.family == 2:
        ethertype = _IPV4
    elif packet.family in (24, 28, 30):
        ethertype = _IPV6
    else:
        return _undecidable(index, FAMILY_NONE, REASON_NON_IP_OUTER)
    family, src, dst, enc, trunc = _parse_outer_ip(ethertype, payload)
    if trunc:
        return _undecidable(index, family, REASON_TRUNCATED_NETWORK_HEADER)
    return FrameVerdict(index, family, DECIDED, REASON_DECIDED,
                        src, dst, enc, marker=family)


def _classify_raw(index, buf, linktype):
    if linktype == pcap.DLT_IPV6:
        ethertype = _IPV6
    elif linktype == pcap.DLT_IPV4:
        ethertype = _IPV4
    else:
        ethertype = _ip_version_marker(buf)
        if ethertype is None:
            return _undecidable(index, FAMILY_NONE, REASON_NON_IP_OUTER)
    family, src, dst, enc, trunc = _parse_outer_ip(ethertype, buf)
    if trunc:
        return _undecidable(index, family, REASON_TRUNCATED_NETWORK_HEADER)
    return FrameVerdict(index, family, DECIDED, REASON_DECIDED,
                        src, dst, enc, marker=family)


_LINKTYPE_HANDLERS = None


def _build_linktype_handlers():
    return {
        pcap.DLT_EN10MB: _classify_en10mb,
        pcap.DLT_LINUX_SLL: lambda i, buf: _classify_sll(i, buf, sllmod.SLL),
        pcap.DLT_LINUX_SLL2: lambda i, buf: _classify_sll(i, buf, sll2mod.SLL2),
        pcap.DLT_NULL: _classify_loopback,
        pcap.DLT_LOOP: _classify_loopback,
    }


def classify_frame(buf, linktype, index=0):
    """Classify one raw frame delivered by a capture reader.

    Args:
        buf: captured frame bytes (excluding any pcap/pcapng block headers).
        linktype: data-link type stored in the capture (pcap DLT_* constant).
        index: position of the frame inside its interface stream.

    Returns:
        FrameVerdict
    """
    global _LINKTYPE_HANDLERS
    if _LINKTYPE_HANDLERS is None:
        _LINKTYPE_HANDLERS = _build_linktype_handlers()

    if linktype in _RAW_LINKTYPES:
        return _classify_raw(index, buf, linktype)
    handler = _LINKTYPE_HANDLERS.get(linktype)
    if handler is None:
        return _undecidable(index, FAMILY_NONE, REASON_UNKNOWN_LINKTYPE)
    return handler(index, buf)


def analyze_records(records, linktype, interface='if0'):
    """Analyze ``(timestamp, buf)`` records delivered for one interface."""
    report = InterfaceReport(interface, linktype)
    for index, (_ts, buf) in enumerate(records):
        report.add(classify_frame(buf, linktype, index))
    return report


def analyze_capture(fileobj, source='<stream>'):
    """Analyze an open pcap or pcapng capture through the real dpkt readers.

    pcap files describe a single link layer; pcapng files may carry several
    interface description blocks, so the pcapng blocks are walked directly to
    keep every frame attributed to its originating interface.
    """
    magic = fileobj.read(4)
    fileobj.seek(0)
    report = CaptureReport(source)

    # The Section Header Block type is 0x0A0D0D0A; on-disk it reads as
    # 0x0A0D0D0A in both byte orders because the block type field itself is
    # byte-swapped to the host order used by the following Byte-Order Magic.
    host_order_magic = struct.unpack('<I', magic)[0]
    is_pcapng = host_order_magic in (pcapng.PCAPNG_BT_SHB,
                                     pcapng.BYTE_ORDER_MAGIC)
    if is_pcapng:
        _analyze_pcapng(fileobj, report)
    else:
        reader = pcap.Reader(fileobj)
        interface = _interface_name(0, reader.datalink())
        for frame in _iter_reader_frames(reader, reader.datalink(), interface):
            report.add(interface, reader.datalink(), frame)
    return report


def _iter_reader_frames(reader, linktype, interface):
    for index, (_ts, buf) in enumerate(reader):
        yield classify_frame(buf, linktype, index)


def _interface_name(iface_id, linktype):
    return 'if{0}-dlt{1}'.format(iface_id, linktype)


def _read_idb_name(idb, iface_id, linktype):
    for opt in getattr(idb, 'opts', []):
        if opt.code == pcapng.PCAPNG_OPT_IF_NAME:
            return opt.data.decode('utf-8', 'replace')
    return _interface_name(iface_id, linktype)


def _analyze_pcapng(fileobj, report):
    reader = pcapng.Reader(fileobj)
    little_endian = reader._Reader__le
    endian = '<' if little_endian else '>'
    stream = reader._Reader__f

    interfaces = {}
    interfaces[0] = (
        _read_idb_name(reader.idb, 0, reader.idb.linktype),
        reader.idb.linktype,
    )
    per_iface_index = {}

    while True:
        header = stream.read(8)
        if len(header) < 8:
            break
        block_type, block_len = struct.unpack(endian + 'II', header)
        body = header + stream.read(block_len - 8)

        if block_type == pcapng.PCAPNG_BT_IDB:
            iface_id = len(interfaces)
            idb = (pcapng.InterfaceDescriptionBlockLE(body) if little_endian
                   else pcapng.InterfaceDescriptionBlock(body))
            interfaces[iface_id] = (
                _read_idb_name(idb, iface_id, idb.linktype),
                idb.linktype,
            )
        elif block_type in (pcapng.PCAPNG_BT_EPB, pcapng.PCAPNG_BT_PB):
            block = (pcapng.EnhancedPacketBlockLE(body) if little_endian
                     else pcapng.EnhancedPacketBlock(body))
            name, linktype = interfaces.get(
                block.iface_id,
                (_interface_name(block.iface_id, 0), 0),
            )
            index = per_iface_index.get(block.iface_id, 0)
            per_iface_index[block.iface_id] = index + 1
            report.add(name, linktype,
                       classify_frame(block.pkt_data, linktype, index))
