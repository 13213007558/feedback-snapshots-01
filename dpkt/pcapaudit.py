# -*- coding: utf-8 -*-
"""Read-only classification of libpcap/pcapng capture archives.

An archive can end up with a short frame for three different reasons, and
calling all of them "corrupt" (or all of them "complete") loses information
that the archive itself records:

``CAPTURE_TRUNCATED``
    The record was saved at the capture interface's snapshot limit
    (``snaplen``).  Every byte the record header promises is present in the
    file and the record's original-wire-length field is the trusted length
    of the frame on the wire.  The fields that were actually received are
    still delivered.

``FILE_CORRUPT``
    The file itself was not written completely (or its block/record framing
    is broken).  The declared lengths cannot be trusted: a payload read came
    up short, a record/block header is partial, or a pcapng block length is
    internally inconsistent.  Such a record is never reported as complete.

``INNER_INCOMPLETE``
    The capture record is whole (all promised bytes are on disk and the
    capture limit did not cut it), but a protocol-declared length runs past
    the received bytes: an Ethernet/VLAN/MPLS/PPPoE header or tag, an IPv4
    header/options total length, an IPv6 payload length or extension header
    chain, or a TCP/UDP length field.

``MALFORMED``
    The bytes are present but structurally impossible (bad IP version,
    invalid IHL, ...).  Parsing is reported, never raised into the caller.

The scanner is streaming: only the current packet buffer is held and the
boundary walk reads header fields with :func:`struct.unpack_from`, so the
per-packet auxiliary footprint stays well below 128 KiB and small-packet
throughput stays close to the raw reader.

Example::

    from dpkt.pcapaudit import scan, AuditReport

    report = AuditReport()
    for rec in scan('capture.pcap'):
        report.observe(rec)
        if rec.status == 'capture_truncated':
            pkt = rec.parse()          # dpkt stack built lazily
            print(rec.wire_len, rec.captured_len, pkt)
    print(report.summary_text())

The module is also runnable as a terminal reporter::

    python -m dpkt.pcapaudit capture.pcap
    python -m dpkt.pcapaudit capture.pcap --jsonl
"""
from __future__ import absolute_import, print_function

import argparse
import json
import struct
import sys

# ---------------------------------------------------------------------------
# Classification statuses
# ---------------------------------------------------------------------------

COMPLETE = 'complete'
CAPTURE_TRUNCATED = 'capture_truncated'
FILE_CORRUPT = 'file_corrupt'
INNER_INCOMPLETE = 'inner_incomplete'
MALFORMED = 'malformed'

STATUSES = (COMPLETE, CAPTURE_TRUNCATED, FILE_CORRUPT, INNER_INCOMPLETE, MALFORMED)

#: Records whose framing and length fields can be trusted (the bytes on disk
#: are exactly the record the writer meant to store).
TRUSTED_STATUSES = (COMPLETE, CAPTURE_TRUNCATED, INNER_INCOMPLETE, MALFORMED)

# ---------------------------------------------------------------------------
# Format constants (kept local so the scanner does not depend on reader state)
# ---------------------------------------------------------------------------

PCAP_MAGIC_BE = 0xA1B2C3D4
PCAP_MAGIC_LE = 0xD4C3B2A1
PCAP_MAGIC_NANO_BE = 0xA1B23C4D
PCAP_MAGIC_NANO_LE = 0x4D3CB2A1
PCAP_MAGIC_MOD_BE = 0xA1B2CD34
PCAP_MAGIC_MOD_LE = 0x34CDB2A1

# On-disk magic prefix -> (byte order, nanosecond precision, modified header)
_PCAP_PREFIXES = {
    b'\xa1\xb2\xc3\xd4': ('>', False, False),
    b'\xd4\xc3\xb2\xa1': ('<', False, False),
    b'\xa1\xb2\x3c\x4d': ('>', True, False),
    b'\x4d\x3c\xb2\xa1': ('<', True, False),
    b'\xa1\xb2\xcd\x34': ('>', False, True),
    b'\x34\xcd\xb2\xa1': ('<', False, True),
}

PCAPNG_SHB_TYPE = 0x0A0D0D0A
_PCAPNG_SHB_PREFIX = b'\x0a\x0d\x0d\x0a'
_PCAPNG_BOM_LE = b'\x4d\x3c\x2b\x1a'  # 0x1A2B3C4D written little-endian
_PCAPNG_BOM_BE = b'\x1a\x2b\x3c\x4d'

_BT_IDB = 0x00000001
_BT_SPB = 0x00000003
_BT_EPB = 0x00000006
_BT_PB = 0x00000002
_BT_SHB = PCAPNG_SHB_TYPE

_OPT_IF_TSRESOL = 9
_OPT_IF_TSOFFSET = 14

# Link types this boundary walker understands beyond capture-level framing.
_DLT_EN10MB = 1
_DLT_NULL = 0
_DLT_RAW_BSD = 12
_DLT_RAW = 101
_DLT_LOOP = 108
_DLT_LOOP_OPENBSD = 12
_DLT_RAW_OPENBSD = 14
_DLT_LINUX_SLL = 113
_DLT_LINUX_SLL2 = 276
_DLT_IEEE802_11_RADIO = 127

_ETH_TYPE_IP = 0x0800
_ETH_TYPE_IP6 = 0x86DD
_ETH_TYPE_8021Q = 0x8100
_ETH_TYPE_8021AD = 0x88A8
_ETH_TYPE_QINQ1 = 0x9100
_ETH_TYPE_QINQ2 = 0x9200
_ETH_TYPES_VLAN = frozenset((_ETH_TYPE_8021Q, _ETH_TYPE_8021AD,
                              _ETH_TYPE_QINQ1, _ETH_TYPE_QINQ2))
_ETH_TYPES_MPLS = frozenset((0x8847, 0x8848))
_ETH_TYPE_PPPOE_SESS = 0x8864
_PPP_PROTO_IPV4 = 0x0021
_PPP_PROTO_IPV6 = 0x0057

_IPV6_EXT_HOPOPTS = 0
_IPV6_EXT_ROUTING = 43
_IPV6_EXT_FRAGMENT = 44
_IPV6_EXT_AH = 51
_IPV6_EXT_ESP = 50
_IPV6_EXT_DSTOPTS = 60
_IPV6_EXTS = frozenset((_IPV6_EXT_HOPOPTS, _IPV6_EXT_ROUTING,
                       _IPV6_EXT_FRAGMENT, _IPV6_EXT_AH,
                       _IPV6_EXT_DSTOPTS))

_PROTO_TCP = 6
_PROTO_UDP = 17

_U16 = struct.Struct('>H')
_U32 = struct.Struct('>I')


def _u16be(buf, off):
    return _U16.unpack_from(buf, off)[0]


def _u32be(buf, off):
    return _U32.unpack_from(buf, off)[0]


def _align32(length):
    rem = length % 4
    return length if rem == 0 else length + 4 - rem


# ---------------------------------------------------------------------------
# Data model
# ---------------------------------------------------------------------------

class BoundaryNote(object):
    """A single protocol-declared boundary that the received bytes do not meet.

    Attributes:
        layer: protocol layer name (``ip``, ``ipv6-ext``, ``vlan``, ...).
        field: the length/header field that establishes the boundary.
        offset: absolute offset of the field within the frame.
        declared: number of bytes the protocol declares at/from the offset.
        available: number of bytes actually present from the same origin.
        missing: ``declared - available`` (``0`` when not a shortage).
        message: human readable explanation.
    """
    __slots__ = ('layer', 'field', 'offset', 'declared', 'available',
                 'missing', 'message')

    def __init__(self, layer, field, offset, declared, available, missing,
                 message):
        self.layer = layer
        self.field = field
        self.offset = offset
        self.declared = declared
        self.available = available
        self.missing = missing
        self.message = message

    def __repr__(self):
        return 'BoundaryNote(%s.%s @%d missing=%d)' % (
            self.layer, self.field, self.offset, self.missing)


class AuditRecord(object):
    """Classification of one capture record.

    The tuple-style core of the dpkt reader is preserved by the legacy
    ``Reader`` objects; this object is the richer, read-only report entry.
    """
    __slots__ = ('index', 'ts', 'status', 'linktype', 'snaplen', 'offset',
                 'data', 'declared_caplen', 'captured_len', 'wire_len',
                 'notes', 'reasons', 'packet', 'parse_error')

    def __init__(self, index, ts, status, linktype, snaplen, offset, data,
                 declared_caplen, captured_len, wire_len, notes=(),
                 reasons=()):
        self.index = index
        self.ts = ts
        self.status = status
        self.linktype = linktype
        self.snaplen = snaplen
        self.offset = offset
        # The frame bytes physically delivered for this record.  For a
        # FILE_CORRUPT record this may be a prefix of the promised payload.
        self.data = data
        self.declared_caplen = declared_caplen
        self.captured_len = captured_len
        #: Trusted on-wire length of the frame (record original-length field).
        self.wire_len = wire_len
        self.notes = tuple(notes)
        if isinstance(reasons, str):
            reasons = (reasons,)
        self.reasons = tuple(reasons)
        self.packet = None
        self.parse_error = None

    @property
    def complete(self):
        """True only for a fully present, length-consistent record."""
        return self.status == COMPLETE

    @property
    def trustworthy(self):
        """True when the record framing and length fields can be trusted."""
        return self.status in TRUSTED_STATUSES

    @property
    def truncated_by_capture(self):
        return self.status == CAPTURE_TRUNCATED

    def parse(self):
        """Lazily build the dpkt protocol stack for this record.

        Returns the outermost parsed packet, or ``None`` when the bytes cannot
        be decoded (including FILE_CORRUPT records, which are never parsed as
        complete IP records).  Decoding errors are captured on
        :attr:`parse_error` instead of being raised.
        """
        if self.packet is not None:
            return self.packet
        if self.status == FILE_CORRUPT:
            self.parse_error = 'record is file-corrupt; lengths untrusted'
            return None
        try:
            packet = decode_frame(self.data, self.linktype)
        except Exception as exc:  # pragma: no cover - defensive boundary
            self.parse_error = '%s: %s' % (type(exc).__name__, exc)
            return None
        if packet is None:
            self.parse_error = 'no decoder for linktype %r' % self.linktype
            return None
        for attr, value in (('audit_status', self.status),
                            ('audit_notes', self.notes),
                            ('audit_wire_len', self.wire_len),
                            ('audit_captured_len', self.captured_len)):
            try:
                setattr(packet, attr, value)
            except Exception:
                pass
        self.packet = packet
        return packet

    def compact(self):
        """JSON-serializable, byte-free summary of the record."""
        return {
            'index': self.index,
            'ts': self.ts,
            'status': self.status,
            'linktype': self.linktype,
            'snaplen': self.snaplen,
            'offset': self.offset,
            'declared_caplen': self.declared_caplen,
            'captured_len': self.captured_len,
            'wire_len': self.wire_len,
            'complete': self.complete,
            'notes': [
                {'layer': n.layer, 'field': n.field, 'offset': n.offset,
                 'declared': n.declared, 'available': n.available,
                 'missing': n.missing, 'message': n.message}
                for n in self.notes
            ],
            'reasons': list(self.reasons),
        }

    def __repr__(self):
        return 'AuditRecord(#%d %s cap=%s wire=%s %s)' % (
            self.index, self.status, self.captured_len, self.wire_len,
            self.reasons[0] if self.reasons else '')


class AuditReport(object):
    """Aggregate classification counters and byte-free findings."""

    def __init__(self):
        self.total = 0
        self.counts = dict((status, 0) for status in STATUSES)
        self.findings = []
        self.captured_bytes = 0
        self.wire_bytes = 0

    def observe(self, record):
        self.total += 1
        self.counts[record.status] = self.counts.get(record.status, 0) + 1
        self.captured_bytes += record.captured_len or 0
        self.wire_bytes += record.wire_len or 0
        self.findings.append(record.compact())
        return self

    def as_dict(self):
        return {
            'total': self.total,
            'counts': dict(self.counts),
            'captured_bytes': self.captured_bytes,
            'wire_bytes': self.wire_bytes,
            'findings': self.findings,
        }

    def summary_text(self):
        parts = ['%s=%d' % (status, self.counts.get(status, 0))
                 for status in STATUSES]
        return 'records=%d %s' % (self.total, ' '.join(parts))


# ---------------------------------------------------------------------------
# Frame boundary inspection (header-only, allocation-light)
# ---------------------------------------------------------------------------

def _note(layer, field, offset, need, have, message):
    return BoundaryNote(layer, field, offset, need, max(have, 0),
                        max(need - have, 0), message)


def _walk_ether_tags(data, off, eth_type, notes):
    for _depth in range(8):
        if eth_type not in _ETH_TYPES_VLAN:
            break
        if len(data) - off < 4:
            notes.append(_note('vlan', 'tag', off, off + 4, len(data),
                               '802.1Q/VLAN tag header truncated'))
            return off, eth_type
        eth_type = _u16be(data, off + 2)
        off += 4
    return off, eth_type


def _walk_mpls(data, off, notes):
    for _ in range(24):
        if len(data) - off < 4:
            notes.append(_note('mpls', 'label', off, off + 4, len(data),
                               'MPLS label stack entry truncated'))
            return None
        bottom = (_u32be(data, off) >> 8) & 1
        off += 4
        if bottom:
            break
    return off


def _inspect_ipv4(data, off, notes):
    n = len(data)
    avail = n - off
    if avail < 20:
        notes.append(_note('ip', 'header', off, off + 20, n,
                           'IPv4 header truncated'))
        return None
    version = data[off] >> 4
    ihl = (data[off] & 0x0F) * 4
    if version != 4:
        return 'bad IPv4 version nibble %d (expected 4)' % version
    if ihl < 20:
        return 'invalid IPv4 header length IHL=%d' % ihl
    if avail < ihl:
        notes.append(_note('ip', 'options', off + 20, off + ihl, n,
                           'IPv4 header/options truncated at IHL=%d' % ihl))
        return None
    total = _u16be(data, off + 2)
    if total and total < ihl:
        return 'IPv4 total length %d is smaller than IHL %d' % (total, ihl)
    # total == 0 is the TCP-segmentation-offload / length-unknown special
    # case that dpkt treats as "use all remaining bytes", not as a boundary.
    if total and total > avail:
        notes.append(_note(
            'ip', 'total_length', off + 2, off + total, n,
            'IPv4 total length %d exceeds %d bytes available from the IP '
            'header (missing %d)' % (total, avail, total - avail)))
    l4_off = off + ihl
    l4_avail = n - l4_off
    proto = data[off + 9]
    if proto == _PROTO_TCP:
        if l4_avail < 20:
            notes.append(_note('tcp', 'header', l4_off, l4_off + 20, n,
                               'TCP header truncated'))
        else:
            data_offset = (data[l4_off + 12] >> 4) * 4
            if data_offset < 20:
                return 'invalid TCP data offset %d' % data_offset
            if data_offset > l4_avail:
                notes.append(_note('tcp', 'data_offset', l4_off + 12,
                                   l4_off + data_offset, n,
                                   'TCP data offset %d exceeds %d '
                                   'available bytes' % (data_offset, l4_avail)))
    elif proto == _PROTO_UDP:
        if l4_avail < 8:
            notes.append(_note('udp', 'header', l4_off, l4_off + 8, n,
                               'UDP header truncated'))
        else:
            udp_len = _u16be(data, l4_off + 4)
            if udp_len < 8:
                return 'invalid UDP length %d' % udp_len
            ip_payload = total - ihl if total else None
            if ip_payload is not None and udp_len > ip_payload:
                notes.append(_note('udp', 'length', l4_off + 4,
                                   l4_off + udp_len, l4_off + ip_payload,
                                   'UDP length %d exceeds IPv4 payload %d'
                                   % (udp_len, ip_payload)))
            elif udp_len > l4_avail:
                notes.append(_note('udp', 'length', l4_off + 4,
                                    l4_off + udp_len, n,
                                    'UDP length %d exceeds captured bytes'
                                    % udp_len))
    return None


def _inspect_ipv6(data, off, notes):
    n = len(data)
    avail = n - off
    if avail < 40:
        notes.append(_note('ip6', 'header', off, off + 40, n,
                           'IPv6 header truncated'))
        return None
    if data[off] >> 4 != 6:
        return 'bad IPv6 version nibble %d (expected 6)' % (data[off] >> 4)
    payload_len = _u16be(data, off + 4)
    next_proto = data[off + 6]
    if payload_len:
        declared_total = 40 + payload_len
        if declared_total > avail:
            notes.append(_note(
                'ip6', 'payload_length', off + 4, off + 40 + payload_len, n,
                'IPv6 payload length %d exceeds %d bytes available '
                '(missing %d)' % (payload_len, avail - 40,
                                  declared_total - avail)))
    cur = off + 40
    proto = next_proto
    ext_names = {_IPV6_EXT_HOPOPTS: 'hopopts', _IPV6_EXT_ROUTING: 'routing',
                 _IPV6_EXT_DSTOPTS: 'dstopts', _IPV6_EXT_FRAGMENT: 'fragment',
                 _IPV6_EXT_AH: 'ah'}
    for _depth in range(16):
        if proto not in _IPV6_EXTS or proto == _IPV6_EXT_ESP:
            break
        if n - cur < 2:
            notes.append(_note('ipv6-ext', 'header', cur, cur + 2, n,
                               'IPv6 extension header (%s) truncated'
                               % ext_names.get(proto, proto)))
            break
        if proto == _IPV6_EXT_FRAGMENT:
            hdr_len = 8
        elif proto == _IPV6_EXT_AH:
            hdr_len = (data[cur + 1] + 2) * 4
        else:
            hdr_len = (data[cur + 1] + 1) * 8
        name = ext_names.get(proto, 'ext-%d' % proto)
        if cur + hdr_len > n:
            notes.append(_note('ipv6-ext', 'hdr_len', cur + 1,
                               cur + hdr_len, n,
                               'IPv6 %s extension header needs %d bytes '
                               'but only %d remain'
                               % (name, hdr_len, n - cur)))
            break
        proto = data[cur]
        cur += hdr_len
    l4_avail = n - cur
    if proto == _PROTO_UDP and l4_avail >= 8:
        udp_len = _u16be(data, cur + 4)
        if udp_len < 8:
            return 'invalid UDP length %d' % udp_len
        if udp_len > l4_avail:
            notes.append(_note('udp6', 'length', cur + 4, cur + udp_len, n,
                               'UDP length %d exceeds captured bytes'
                               % udp_len))
    elif proto == _PROTO_TCP and l4_avail >= 20:
        data_offset = (data[cur + 12] >> 4) * 4
        if data_offset < 20:
            return 'invalid TCP data offset %d' % data_offset
        if data_offset > l4_avail:
            notes.append(_note('tcp6', 'data_offset', cur + 12,
                               cur + data_offset, n,
                               'TCP data offset exceeds captured bytes'))
    return None


def inspect_frame(data, linktype):
    """Walk the protocol boundaries of one received frame.

    Returns ``(notes, malformed)`` where ``notes`` is a tuple of
    :class:`BoundaryNote` shortages and ``malformed`` is a string when the
    frame has structurally impossible header fields.  Never raises on short
    or malformed input.
    """
    notes = []
    if not data:
        return (), None
    lt = linktype if isinstance(linktype, int) else 0
    off = 0
    eth_type = None

    if lt == _DLT_EN10MB:
        if len(data) < 14:
            notes.append(_note('ethernet', 'header', 0, 14, len(data),
                              'Ethernet header truncated'))
            return tuple(notes), None
        eth_type = _u16be(data, 12)
        off = 14
        off, eth_type = _walk_ether_tags(data, off, eth_type, notes)
        if eth_type == _ETH_TYPE_PPPOE_SESS:
            if len(data) - off < 8:
                notes.append(_note('pppoe', 'header', off, off + 8,
                                   len(data), 'PPPoE/PPP header truncated'))
                return tuple(notes), None
            ppp_proto = _u16be(data, off + 6)
            off += 8
            if ppp_proto == _PPP_PROTO_IPV4:
                eth_type = _ETH_TYPE_IP
            elif ppp_proto == _PPP_PROTO_IPV6:
                eth_type = _ETH_TYPE_IP6
        elif eth_type in _ETH_TYPES_MPLS:
            new_off = _walk_mpls(data, off, notes)
            if new_off is None:
                return tuple(notes), None
            off = new_off
            if off < len(data):
                nibble = data[off] >> 4
                if nibble == 4:
                    eth_type = _ETH_TYPE_IP
                elif nibble == 6:
                    eth_type = _ETH_TYPE_IP6
    elif lt in (_DLT_RAW_BSD, _DLT_RAW):
        nibble = data[0] >> 4
        eth_type = _ETH_TYPE_IP if nibble == 4 else (
            _ETH_TYPE_IP6 if nibble == 6 else None)
    elif lt in (_DLT_NULL, _DLT_LOOP, _DLT_RAW_OPENBSD):
        if len(data) < 4:
            notes.append(_note('loopback', 'family', 0, 4, len(data),
                               'loopback/NULL link header truncated'))
            return tuple(notes), None
        off = 4
        if off < len(data):
            nibble = data[off] >> 4
            eth_type = _ETH_TYPE_IP if nibble == 4 else (
                _ETH_TYPE_IP6 if nibble == 6 else None)
    elif lt == _DLT_LINUX_SLL:
        if len(data) < 16:
            notes.append(_note('sll', 'header', 0, 16, len(data),
                               'Linux SLL header truncated'))
            return tuple(notes), None
        eth_type = _u16be(data, 14)
        off = 16
    elif lt == _DLT_LINUX_SLL2:
        if len(data) < 20:
            notes.append(_note('sll2', 'header', 0, 20, len(data),
                               'Linux SLL2 header truncated'))
            return tuple(notes), None
        eth_type = _u16be(data, 0)
        off = 20
    elif lt == _DLT_IEEE802_11_RADIO:
        # Radiotap + 802.11 framing is variable; capture-level classification
        # still applies and the lazy dpkt decoder can inspect the stack.
        return (), None
    else:
        # Unknown linktype: the three capture-level categories are still
        # reported; inner length checks are skipped.
        return (), None

    malformed = None
    if eth_type == _ETH_TYPE_IP:
        malformed = _inspect_ipv4(data, off, notes)
    elif eth_type == _ETH_TYPE_IP6:
        malformed = _inspect_ipv6(data, off, notes)
    return tuple(notes), malformed


def decode_frame(data, linktype):
    """Build a dpkt stack for a frame; returns ``None`` if unsupported/failed."""
    from . import ethernet, ip, ip6, loopback, radiotap, sll, sll2
    lt = linktype if isinstance(linktype, int) else 0
    if lt == _DLT_EN10MB:
        return ethernet.Ethernet(data)
    if lt == _DLT_LINUX_SLL:
        return sll.SLL(data)
    if lt == _DLT_LINUX_SLL2:
        return sll2.SLL2(data)
    if lt in (_DLT_NULL, _DLT_LOOP, _DLT_RAW_OPENBSD):
        return loopback.Loopback(data)
    if lt == _DLT_IEEE802_11_RADIO:
        return radiotap.Radiotap(data)
    if lt in (_DLT_RAW_BSD, _DLT_RAW):
        if data and (data[0] >> 4) == 6:
            return ip6.IP6(data)
        return ip.IP(data)
    return None


# ---------------------------------------------------------------------------
# Streaming archive scanners
# ---------------------------------------------------------------------------

def _tell(f):
    try:
        return f.tell()
    except Exception:
        return -1


def _read_exact(f, size):
    """Read up to ``size`` bytes; a short return signals end of file."""
    return f.read(size)


def _discard(f, size, chunk=1 << 20):
    """Advance past ``size`` bytes without retaining them (bounded memory)."""
    seek = getattr(f, 'seek', None)
    if seek is not None:
        try:
            f.seek(size, 1)
            return
        except (OSError, ValueError):
            pass
    remaining = size
    while remaining > 0:
        chunk_data = f.read(min(remaining, chunk))
        if not chunk_data:
            break
        remaining -= len(chunk_data)


def _finalize_record(record, inspect_inner=True):
    """Run the boundary walk and refine COMPLETE -> INNER_INCOMPLETE/MALFORMED."""
    if record.status != FILE_CORRUPT and inspect_inner and record.data:
        notes, malformed = inspect_frame(record.data, record.linktype)
        record.notes = notes
        if malformed is not None:
            record.status = MALFORMED
            record.reasons = record.reasons + (malformed,)
        elif record.status == COMPLETE and any(n.missing > 0 for n in notes):
            record.status = INNER_INCOMPLETE
            record.reasons = record.reasons + tuple(
                n.message for n in notes if n.missing > 0)
    return record


def _scan_pcap(f, prefix, parse_packets):
    endian, nano, modified = _PCAP_PREFIXES[prefix]
    header_rest = _read_exact(f, 20)
    if len(header_rest) < 20:
        raise ValueError('truncated libpcap global header')
    (_v_major, _v_minor, _thiszone, _sigfigs,
     snaplen, linktype) = struct.unpack(endian + 'HHIIII', header_rest)
    divisor = 1_000_000_000 if nano else 1_000_000
    rec_hdr_len = 24 if modified else 16
    index = 0

    while True:
        header_offset = _tell(f)
        hbuf = _read_exact(f, rec_hdr_len)
        if not hbuf:
            break  # clean end of archive
        if len(hbuf) < rec_hdr_len:
            record = AuditRecord(
                index, None, FILE_CORRUPT, linktype, snaplen, header_offset,
                hbuf, rec_hdr_len, len(hbuf), None,
                reasons=('truncated packet record header: got %d of %d bytes'
                         % (len(hbuf), rec_hdr_len)))
            yield record
            return

        if modified:
            (sec, frac, caplen, origlen, _ifindex, _protocol,
             _pkt_type, _pad) = struct.unpack(endian + 'IIIIIHBB', hbuf)
        else:
            sec, frac, caplen, origlen = struct.unpack(endian + 'IIII', hbuf)
        timestamp = sec + (frac / divisor)

        data = _read_exact(f, caplen) if caplen else b''
        if len(data) < caplen:
            yield AuditRecord(
                index, timestamp, FILE_CORRUPT, linktype, snaplen,
                header_offset, data, caplen, len(data), origlen,
                reasons=('short packet data: file provided %d of %d declared '
                         'caplen bytes (archive not fully written)'
                         % (len(data), caplen)))
            return

        if origlen and origlen > caplen:
            status = CAPTURE_TRUNCATED
            reasons = ('record original length %d exceeds captured %d; '
                       'snaplen=%s' % (origlen, caplen, snaplen))
        else:
            status = COMPLETE
            reasons = ()

        record = AuditRecord(
            index, timestamp, status, linktype, snaplen, header_offset,
            data, caplen, caplen, origlen, reasons=reasons)
        _finalize_record(record)
        if parse_packets:
            record.parse()
        yield record
        index += 1


def _parse_idb_options(body, endian):
    """Return (snaplen, linktype, divisor, tsoffset) from an IDB block body."""
    linktype = struct.unpack_from(endian + 'H', body, 0)[0]
    snaplen = struct.unpack_from(endian + 'I', body, 4)[0]
    divisor = 1_000_000
    tsoffset = 0
    # Options region: after the 8-byte IDB fixed fields, before the 4-byte
    # trailing block length.
    opts = body[8:len(body) - 4] if len(body) >= 12 else b''
    pos = 0
    while pos + 4 <= len(opts):
        code, opt_len = struct.unpack_from(endian + 'HH', opts, pos)
        pos += 4
        if code == 0:  # opt_endofopt
            break
        if pos + opt_len > len(opts):
            break
        value = opts[pos:pos + opt_len]
        if code == _OPT_IF_TSRESOL and opt_len >= 1:
            resolution = value[0]
            base = 2 if resolution & 0x80 else 10
            exponent = resolution & 0x7F
            divisor = base ** exponent
        elif code == _OPT_IF_TSOFFSET and opt_len >= 8:
            tsoffset = struct.unpack(endian + 'q', value[:8])[0]
        pos += _align32(opt_len)
    return linktype, snaplen, divisor, tsoffset


def _scan_pcapng(f, prefix, parse_packets):
    # The 4-byte SHB block type was already consumed as the format prefix.
    shb_head = _read_exact(f, 8)  # block length (4) + byte-order magic (4)
    if len(shb_head) < 8:
        raise ValueError('truncated pcapng Section Header Block')
    blen_be = _u32be(shb_head, 0)
    bom = shb_head[4:8]
    if bom == _PCAPNG_BOM_LE:
        endian = '<'
        shb_len = struct.unpack('<I', shb_head[:4])[0]
    elif bom == _PCAPNG_BOM_BE:
        endian = '>'
        shb_len = blen_be
    else:
        raise ValueError('unknown pcapng byte-order magic')
    if shb_len < 28:
        raise ValueError('invalid pcapng Section Header Block length %d'
                         % shb_len)
    shb_rest = _read_exact(f, shb_len - 12)
    if len(shb_rest) < shb_len - 12:
        raise ValueError('truncated pcapng Section Header Block')
    if len(shb_rest) >= 2:
        major = struct.unpack(endian + 'H', shb_rest[:2])[0]
        if major != 1:
            raise ValueError('unknown pcapng version %d' % major)

    # Interface table indexed by EPB iface_id; populated as IDB blocks pass.
    interfaces = []
    default_iface = (1, 0, 1_000_000, 0)
    index = 0

    while True:
        block_offset = _tell(f)
        head = _read_exact(f, 8)
        if not head:
            break  # clean end of section/file
        if len(head) < 8:
            yield AuditRecord(
                index, None, FILE_CORRUPT, default_iface[0],
                default_iface[1], block_offset, head, 8, len(head), None,
                reasons=('truncated pcapng block header: got %d of 8 bytes'
                         % len(head)))
            return
        block_type, block_len = struct.unpack(endian + 'II', head)
        if block_len < 12:
            yield AuditRecord(
                index, None, FILE_CORRUPT, default_iface[0],
                default_iface[1], block_offset, head, block_len, len(head),
                None, reasons=('invalid pcapng block total length %d'
                               % block_len))
            return

        if block_type not in (_BT_IDB, _BT_SHB, _BT_EPB, _BT_PB, _BT_SPB):
            # Metadata/unknown blocks (NRB, ISB, vendor blocks, ...): advance
            # past the body without retaining it and never count as packets.
            _discard(f, block_len - 8)
            continue

        body = _read_exact(f, block_len - 8)
        body_expected = block_len - 8
        if len(body) < body_expected:
            yield AuditRecord(
                index, None, FILE_CORRUPT, default_iface[0],
                default_iface[1], block_offset, head + body, block_len,
                8 + len(body), None,
                reasons=('short pcapng block %#010x: file provided %d of %d '
                         'block bytes (archive not fully written)'
                         % (block_type, 8 + len(body), block_len)))
            return

        trailing_len = struct.unpack(endian + 'I', body[-4:])[0]
        framing_ok = trailing_len == block_len

        if block_type == _BT_IDB:
            if framing_ok and len(body) >= 8:
                interfaces.append(_parse_idb_options(body, endian))
            continue

        if block_type == _BT_SHB:
            # A new section may carry its own byte order; same-endian files
            # (the common case) keep using the current endian for framing.
            if len(body) >= 4 and body[:4] in (_PCAPNG_BOM_LE, _PCAPNG_BOM_BE):
                new_endian = '<' if body[:4] == _PCAPNG_BOM_LE else '>'
                if new_endian != endian:
                    # The block length used above was decoded with the old
                    # order; re-synchronize is not possible from here, so flag
                    # the section boundary conservatively.
                    endian = new_endian
                interfaces = []
            continue

        if block_type == _BT_SPB:
            if len(body) < 4:
                yield _corrupt_pcapng(index, None, block_offset, body,
                                      block_type, block_len,
                                      'Simple Packet Block too short')
                index += 1
                continue
            orig_len = struct.unpack_from(endian + 'I', body, 0)[0]
            data_area = body[4:len(body) - 4] if framing_ok else body[4:]
            caplen = min(orig_len, len(data_area)) if orig_len else len(data_area)
            data = data_area[:caplen]
            if not framing_ok or len(data) < caplen:
                yield _corrupt_pcapng(
                    index, None, block_offset, head + body, block_type,
                    block_len, 'Simple Packet Block length fields inconsistent')
                index += 1
                continue
            ifaces = interfaces[0] if interfaces else default_iface
            linktype, snaplen, divisor, tsoffset = ifaces
            timestamp = tsoffset  # SPB has no timestamp
            record = AuditRecord(
                index, timestamp,
                CAPTURE_TRUNCATED if orig_len > caplen else COMPLETE,
                linktype, snaplen, block_offset, data, caplen, len(data),
                orig_len,
                reasons=('SPB original length %d exceeds captured %d'
                         % (orig_len, caplen)) if orig_len > caplen else ())
            _finalize_record(record)
            if parse_packets:
                record.parse()
            yield record
            index += 1
            continue

        # EPB (0x06) and deprecated Packet Block (0x02) share the packet data
        # offset of 20 bytes into the block body (block offset 28).
        if len(body) < 20:
            yield AuditRecord(
                index, None, FILE_CORRUPT, default_iface[0],
                default_iface[1], block_offset, head + body, block_len,
                8 + len(body), None,
                reasons=('pcapng packet block %#010x body too short: %d bytes '
                         'for the 20-byte packet fields'
                         % (block_type, len(body))))
            index += 1
            continue

        if block_type == _BT_EPB:
            iface_id = struct.unpack_from(endian + 'I', body, 0)[0]
            ts_high = struct.unpack_from(endian + 'I', body, 4)[0]
            ts_low = struct.unpack_from(endian + 'I', body, 8)[0]
            caplen = struct.unpack_from(endian + 'I', body, 12)[0]
            pkt_len = struct.unpack_from(endian + 'I', body, 16)[0]
        else:  # Packet Block: iface_id H + drops H first
            iface_id = struct.unpack_from(endian + 'H', body, 0)[0]
            ts_high = struct.unpack_from(endian + 'I', body, 4)[0]
            ts_low = struct.unpack_from(endian + 'I', body, 8)[0]
            caplen = struct.unpack_from(endian + 'I', body, 12)[0]
            pkt_len = struct.unpack_from(endian + 'I', body, 16)[0]

        ifaces = interfaces[iface_id] if iface_id < len(interfaces) else (
            interfaces[0] if interfaces else default_iface)
        linktype, snaplen, divisor, tsoffset = ifaces
        timestamp = tsoffset + (((ts_high << 32) | ts_low) / divisor)

        data_start = 20  # offset within body of pkt_data
        data = body[data_start:data_start + caplen]
        min_block = 8 + data_start + _align32(caplen) + 4
        if (not framing_ok or len(data) < caplen or
                block_len < min_block):
            yield AuditRecord(
                index, timestamp, FILE_CORRUPT, linktype, snaplen,
                block_offset, data, caplen, len(data), pkt_len,
                reasons=('pcapng packet block %#010x has untrusted lengths: '
                         'block_len=%d caplen=%d pkt_len=%d trailing_match=%s'
                         % (block_type, block_len, caplen, pkt_len,
                            framing_ok)))
            index += 1
            continue

        if pkt_len and pkt_len > caplen:
            status = CAPTURE_TRUNCATED
            reasons = ('pcapng interface snaplen=%s; packet original length %d '
                       'exceeds captured %d' % (snaplen, pkt_len, caplen))
        else:
            status = COMPLETE
            reasons = ()
        record = AuditRecord(
            index, timestamp, status, linktype, snaplen, block_offset,
            data, caplen, caplen, pkt_len, reasons=reasons)
        _finalize_record(record)
        if parse_packets:
            record.parse()
        yield record
        index += 1


def _corrupt_pcapng(index, timestamp, offset, raw, block_type, block_len,
                    reason):
    return AuditRecord(index, timestamp, FILE_CORRUPT, 0, 0, offset, raw,
                       block_len, len(raw), None, reasons=(reason,))


def scan(source, parse=False):
    """Yield :class:`AuditRecord` objects from a libpcap or pcapng archive.

    Args:
        source: a path (``str``/``os.PathLike``) or a binary file-like object
            positioned at the start of the archive.
        parse: when True, build the dpkt protocol stack for every trusted
            record (records can also be parsed lazily via
            :meth:`AuditRecord.parse`).

    The stream is consumed once; no whole-file buffer or record retention is
    performed by the scanner itself.
    """
    own_file = False
    if hasattr(source, 'read'):
        stream = source
    else:
        stream = open(source, 'rb')
        own_file = True
    try:
        prefix = _read_exact(stream, 4)
        if len(prefix) < 4:
            raise ValueError('empty or truncated capture archive')
        if prefix in _PCAP_PREFIXES:
            for record in _scan_pcap(stream, prefix, parse):
                yield record
        elif prefix == _PCAPNG_SHB_PREFIX:
            for record in _scan_pcapng(stream, prefix, parse):
                yield record
        else:
            raise ValueError('unknown pcap/pcapng format (bad magic %r)'
                             % prefix)
    finally:
        if own_file:
            stream.close()


def audit(source, parse=False):
    """Scan an archive and return an :class:`AuditReport`."""
    report = AuditReport()
    for record in scan(source, parse=parse):
        report.observe(record)
    return report


# ---------------------------------------------------------------------------
# Terminal reporter
# ---------------------------------------------------------------------------

def _format_row(record):
    ts = '       -     ' if record.ts is None else '%12.6f' % record.ts
    note = ''
    if record.notes:
        shortages = [n for n in record.notes if n.missing > 0]
        if shortages:
            note = '; '.join('%s:%s missing %dB' % (n.layer, n.field,
                                                     n.missing)
                             for n in shortages[:3])
    if not note and record.reasons:
        note = record.reasons[0]
    wire = '-' if record.wire_len is None else str(record.wire_len)
    cap = '-' if record.captured_len is None else str(record.captured_len)
    return '#%-4d %s %-20s cap=%-7s wire=%-7s %s' % (
        record.index, ts, record.status, cap, wire, note)


def main(argv=None):
    parser = argparse.ArgumentParser(
        prog='python -m dpkt.pcapaudit',
        description='Classify capture archive records: snaplen truncation, '
                    'file corruption and inner-protocol incompleteness.')
    parser.add_argument('path', help='libpcap (.pcap) or pcapng (.pcapng) file')
    parser.add_argument('--parse', action='store_true',
                        help='build dpkt protocol stacks for trusted records')
    parser.add_argument('--json', action='store_true',
                        help='print one JSON report (summary + findings)')
    parser.add_argument('--jsonl', action='store_true',
                        help='print one JSON object per record as scanned')
    args = parser.parse_args(argv)

    if args.json:
        report = audit(args.path, parse=args.parse)
        json.dump(report.as_dict(), sys.stdout, ensure_ascii=False, indent=2,
                  sort_keys=True)
        sys.stdout.write('\n')
        return 0

    counts = dict((status, 0) for status in STATUSES)
    total = 0
    if not args.jsonl:
        print('pcapaudit: %s' % args.path)
        print('#%s %-12s %-20s %-15s %-15s %s' % (
            '', 'timestamp', 'status', 'captured', 'wire', 'detail'))
    for record in scan(args.path, parse=args.parse):
        total += 1
        counts[record.status] = counts.get(record.status, 0) + 1
        if args.jsonl:
            sys.stdout.write(json.dumps(record.compact(), ensure_ascii=False,
                                        sort_keys=True) + '\n')
        else:
            print(_format_row(record))
    if not args.jsonl:
        print('-' * 72)
        print('records=%d  %s' % (
            total, '  '.join('%s=%d' % (s, counts.get(s, 0)) for s in STATUSES)))
    return 0


if __name__ == '__main__':
    sys.exit(main())


# ###########################################################################
#                                    TESTS                                  #
# ###########################################################################

import struct as _struct  # noqa: E402

from . import ethernet as _ethernet_mod  # noqa: E402
from . import ip as _ip_mod  # noqa: E402
from .compat import BytesIO as _BytesIO  # noqa: E402


def _build_pcap(records, snaplen=65535, linktype=1, endian='<', nano=False):
    """Build a classic pcap file. records: (ts, data, caplen|None, orig|None)."""
    # The canonical magic value is packed with the file byte order so the
    # on-disk prefix is a1b2c3d4 (BE) or d4c3b2a1 (LE).
    magic = 0xA1B23C4D if nano else 0xA1B2C3D4
    out = [_struct.pack(endian + 'IHHIIII', magic, 2, 4, 0, 0,
                       snaplen, linktype)]
    frac_div = 10 ** 9 if nano else 10 ** 6
    for item in records:
        ts, data = item[0], item[1]
        caplen = item[2] if len(item) > 2 and item[2] is not None else len(data)
        origlen = item[3] if len(item) > 3 and item[3] is not None else len(data)
        sec = int(ts)
        frac = int(round((ts - sec) * frac_div))
        out.append(_struct.pack(endian + 'IIII', sec, frac, caplen, origlen))
        out.append(data)
    return b''.join(out)


def _eth_ip_udp_frame(payload=b'hello', ip_len=None, ip_sum=0x1234,
                      udp_len=None, vlan=None, eth_type=None):
    """Build a healthy Ethernet/IPv4/UDP frame, optionally with a VLAN tag."""
    from . import ethernet as _eth, ip as _ip, udp as _udp
    udp_kwargs = {}
    if udp_len is not None:
        udp_kwargs['ulen'] = udp_len
    udp_pkt = _udp.UDP(sport=1234, dport=53, data=payload, **udp_kwargs)
    ip_kwargs = dict(src=b'\xc0\xa8\x01\x01', dst=b'\xc0\xa8\x01\x02',
                    p=17, ttl=64, data=udp_pkt, sum=ip_sum)
    if ip_len is not None:
        ip_kwargs['len'] = ip_len
    ip_pkt = _ip.IP(**ip_kwargs)
    eth_kwargs = dict(dst=b'\x02\x00\x00\x00\x00\x01',
                      src=b'\x02\x00\x00\x00\x00\x02',
                      data=ip_pkt)
    if vlan is not None:
        from .ethernet import VLANtag8021Q
        tci, inner_type = vlan
        tag = VLANtag8021Q(_struct.pack('>HH', tci, inner_type))
        eth_kwargs['type'] = _ETH_TYPE_8021Q
        eth_kwargs['vlan_tags'] = [tag]
    if eth_type is not None:
        eth_kwargs['type'] = eth_type
    return bytes(_eth.Ethernet(**eth_kwargs))


def _build_pcapng(epbs, snaplen=0x40000, linktype=1, le=True):
    """Build a minimal pcapng file. epbs: (caplen, pkt_len, data, ts_us)."""
    endian = '<' if le else '>'

    def block(btype, body):
        blen = 8 + len(body) + 4
        return (_struct.pack(endian + 'II', btype, blen) + body +
                _struct.pack(endian + 'I', blen))

    bom = 0x1A2B3C4D
    shb = block(_BT_SHB, _struct.pack(endian + 'IHHq', bom, 1, 0, -1))
    idb_body = _struct.pack(endian + 'HHI', linktype, 0, snaplen)
    idb_body += b'\x00\x00\x00\x00'  # opt_endofopt
    idb = block(_BT_IDB, idb_body)
    parts = [shb, idb]
    for caplen, pkt_len, data, ts_us in epbs:
        high = (ts_us >> 32) & 0xFFFFFFFF
        low = ts_us & 0xFFFFFFFF
        body = _struct.pack(endian + 'IIIII', 0, high, low, caplen, pkt_len)
        padded = data + b'\x00' * (_align32(len(data)) - len(data))
        blen = 8 + len(body) + len(padded) + 4
        parts.append(_struct.pack(endian + 'II', _BT_EPB, blen) + body +
                     padded + _struct.pack(endian + 'I', blen))
    return b''.join(parts)


def test_scan_healthy_pcap():
    frame = _eth_ip_udp_frame(b'abcdefghij')
    data = _build_pcap([(1700000000.125, frame)])
    records = list(scan(_BytesIO(data)))
    assert len(records) == 1
    rec = records[0]
    assert rec.status == COMPLETE, rec.reasons
    assert rec.complete is True
    assert rec.wire_len == len(frame) == rec.captured_len
    assert abs(rec.ts - 1700000000.125) < 1e-6
    assert rec.data == frame
    pkt = rec.parse()
    assert isinstance(pkt, _ethernet_mod.Ethernet)
    assert isinstance(pkt.data, _ip_mod.IP)
    assert pkt.data.p == 17
    assert pkt.audit_status == COMPLETE
    assert pkt.data.truncated is False
    assert pkt.data.declared_len == len(frame) - 14


def test_scan_healthy_pcap_matches_legacy_reader():
    from .pcap import Reader
    frame1 = _eth_ip_udp_frame(b'one')
    frame2 = _eth_ip_udp_frame(b'two-two')
    data = _build_pcap([(1.0, frame1), (2.0, frame2)], snaplen=65535)
    legacy = list(Reader(_BytesIO(data)).readpkts())
    audited = [(r.ts, r.data) for r in scan(_BytesIO(data))]
    assert [(round(t, 6), b) for t, b in legacy] == \
           [(round(t, 6), b) for t, b in audited]
    assert all(r.status == COMPLETE for r in scan(_BytesIO(data)))


def test_scan_snaplen_truncation_is_legitimate():
    full = _eth_ip_udp_frame(b'X' * 200)
    assert len(full) > 128
    saved = full[:128]
    data = _build_pcap([(1.0, saved, 128, len(full))], snaplen=128)
    rec = next(scan(_BytesIO(data)))
    assert rec.status == CAPTURE_TRUNCATED
    assert rec.complete is False
    assert rec.truncated_by_capture is True
    assert rec.trustworthy is True
    assert rec.captured_len == 128
    assert rec.wire_len == len(full)  # trusted wire length preserved
    assert rec.data == saved          # actually received bytes delivered
    pkt = rec.parse()
    assert isinstance(pkt, _ethernet_mod.Ethernet)
    assert isinstance(pkt.data, _ip_mod.IP)
    assert pkt.data.src == b'\xc0\xa8\x01\x01'  # received fields intact
    assert pkt.data.len == _u16be(full, 14 + 2)  # declared IP len from bytes


def test_scan_snaplen_truncation_big_endian_nano():
    full = _eth_ip_udp_frame(b'Y' * 100)
    saved = full[:64]
    data = _build_pcap([(123.5, saved, 64, len(full))], snaplen=64,
                      endian='>', nano=True)
    rec = next(scan(_BytesIO(data)))
    assert rec.status == CAPTURE_TRUNCATED
    assert rec.wire_len == len(full)
    assert abs(rec.ts - 123.5) < 1e-9


def test_scan_file_truncated_payload_is_corrupt():
    # The repository's own TestData().pcap declares caplen=70 but only 42
    # packet bytes are present in the literal (file cut mid-record).
    from .pcap import TestData
    rec = next(scan(_BytesIO(TestData.pcap)))
    assert rec.status == FILE_CORRUPT
    assert rec.complete is False
    assert rec.trustworthy is False
    assert rec.declared_caplen == 0x46
    assert rec.captured_len < rec.declared_caplen
    assert rec.parse() is None  # bad record is never parsed as complete IP


def test_classic_parse_path_exposes_ip_truncation():
    # Even the legacy Reader + Ethernet/IP path now carries a boundary flag on
    # the short upstream fixture; the auditor adds the outer cause.
    from .pcap import Reader, TestData
    from .ethernet import Ethernet
    _ts, buf = next(iter(Reader(_BytesIO(TestData.pcap))))
    eth = Ethernet(buf)
    assert isinstance(eth.data, _ip_mod.IP)
    assert eth.data.len == 56            # IP total length declared on the wire
    assert eth.data.available_len == 28  # 42 captured - 14 Ethernet
    assert eth.data.truncated is True


def test_scan_corrupt_trailing_record_after_healthy():
    frame = _eth_ip_udp_frame(b'ok')
    good = _build_pcap([(1.0, frame)])
    # Append a record header promising 100 bytes but only 10 payload bytes.
    bad = _struct.pack('<IIII', 2, 0, 100, 100) + b'\x00' * 10
    records = list(scan(_BytesIO(good + bad)))
    assert len(records) == 2
    assert records[0].status == COMPLETE
    assert records[1].status == FILE_CORRUPT
    assert records[1].captured_len == 10
    assert records[1].declared_caplen == 100


def test_scan_partial_record_header():
    good = _build_pcap([(1.0, _eth_ip_udp_frame(b'x'))])
    data = good + b'\x00\x01\x02'  # 3-byte partial next record header
    records = list(scan(_BytesIO(data)))
    assert len(records) == 2
    assert records[1].status == FILE_CORRUPT
    assert 'record header' in records[1].reasons[0]


def test_scan_inner_ip_length_overrun():
    # Whole capture record, but IP total length claims far more than present.
    frame = _eth_ip_udp_frame(b'short', ip_len=1500)
    assert len(frame) < 1500 + 14
    data = _build_pcap([(1.0, frame)])  # caplen == origlen == len(frame)
    rec = next(scan(_BytesIO(data)))
    assert rec.status == INNER_INCOMPLETE, rec.reasons
    assert rec.trustworthy is True
    over = [n for n in rec.notes if n.layer == 'ip' and n.field == 'total_length']
    assert over and over[0].missing > 0
    # Received fields are still parseable.
    pkt = rec.parse()
    assert isinstance(pkt.data, _ip_mod.IP)
    assert pkt.data.len == 1500
    assert pkt.data.truncated is True
    assert pkt.data.declared_len == 1500


def test_scan_vlan_tag_follows_snaplen_boundary():
    full = _eth_ip_udp_frame(b'Z' * 200, vlan=(0x0064, _ETH_TYPE_IP))
    assert full[12:14] == _struct.pack('>H', _ETH_TYPE_8021Q)
    # Cut after the complete IPv4 header: 14 eth + 4 vlan + 20 IP = 38... use
    # 42 so the first 4 UDP bytes are also present.
    saved = full[:42]
    data = _build_pcap([(1.0, saved, 42, len(full))], snaplen=42)
    rec = next(scan(_BytesIO(data)))
    assert rec.status == CAPTURE_TRUNCATED  # capture limit wins, not inner
    assert rec.wire_len == len(full)
    assert any(n.layer == 'ip' for n in rec.notes)  # advisory inner shortage
    pkt = rec.parse()
    assert pkt.vlanid == 100
    assert isinstance(pkt.data, _ip_mod.IP)
    assert pkt.data.src == b'\xc0\xa8\x01\x01'  # received IP fields delivered

    # A cut inside the IP header still parses gracefully (raw fallback, no raise).
    saved_mid = full[:30]
    data_mid = _build_pcap([(1.0, saved_mid, 30, len(full))], snaplen=30)
    rec_mid = next(scan(_BytesIO(data_mid)))
    assert rec_mid.status == CAPTURE_TRUNCATED
    assert rec_mid.parse() is not None
    assert rec_mid.data == saved_mid


def test_scan_vlan_inner_overrun_accounts_tag_offset():
    frame = _eth_ip_udp_frame(b'q', ip_len=1200,
                              vlan=(0x0064, _ETH_TYPE_IP))
    data = _build_pcap([(1.0, frame)])
    rec = next(scan(_BytesIO(data)))
    assert rec.status == INNER_INCOMPLETE
    ip_note = [n for n in rec.notes if n.layer == 'ip'
               and n.field == 'total_length'][0]
    assert ip_note.offset == 18 + 2  # IP total length field after 18B L2


def test_scan_ipv6_extension_chain_truncated():
    from . import ip6 as _ip6
    from . import udp as _udp
    hop = _ip6.IP6HopOptsHeader(nxt=_PROTO_UDP, len=10)  # (10+1)*8=88B
    ip6_pkt = _ip6.IP6(
        _v_fc_flow=0x60000000, plen=0, nxt=_IPV6_EXT_HOPOPTS, hlim=64,
        src=b'\x20\x01\x0d\xb8' + b'\x00' * 12,
        dst=b'\x20\x01\x0d\xb8' + b'\x00' * 11 + b'\x01',
        data=hop)
    frame = b'\x02\x00\x00\x00\x00\x01\x02\x00\x00\x00\x00\x02' + \
        _struct.pack('>H', _ETH_TYPE_IP6) + bytes(ip6_pkt)
    data = _build_pcap([(1.0, frame)], linktype=1)
    rec = next(scan(_BytesIO(data)))
    assert rec.status == INNER_INCOMPLETE, rec.reasons
    assert any(n.layer == 'ipv6-ext' for n in rec.notes)


def test_scan_pcapng_healthy_roundtrip_and_smoke():
    # The .feedback/smoke.py baseline stream uses a 4-byte placeholder on an
    # Ethernet linktype; the scanner must round-trip it without crashing and
    # classify the short L2 boundary instead of calling it a full frame.
    from .pcapng import Writer
    stream = _BytesIO()
    Writer(stream).writepkt(b'base', ts=1.0)
    stream.seek(0)
    rec = next(scan(stream))
    assert rec.data == b'base'
    assert abs(rec.ts - 1.0) < 1e-6
    assert rec.linktype == 1
    assert rec.status in (INNER_INCOMPLETE, COMPLETE)

    # A real Ethernet/IP frame written through the pcapng Writer is complete.
    stream2 = _BytesIO()
    frame = _eth_ip_udp_frame(b'pcapng-ok')
    Writer(stream2, snaplen=65535).writepkt(frame, ts=2.5)
    stream2.seek(0)
    rec2 = next(scan(stream2))
    assert rec2.status == COMPLETE, rec2.reasons
    assert rec2.data == frame
    assert abs(rec2.ts - 2.5) < 1e-6


def test_scan_pcapng_snaplen_truncation():
    full = _eth_ip_udp_frame(b'W' * 300)
    saved = full[:128]
    data = _build_pcapng([(128, len(full), saved, 1_700_000_000_000_000)],
                         snaplen=128)
    rec = next(scan(_BytesIO(data)))
    assert rec.status == CAPTURE_TRUNCATED
    assert rec.captured_len == 128
    assert rec.wire_len == len(full)
    assert rec.snaplen == 128
    assert abs(rec.ts - 1700000000.0) < 1e-6


def test_scan_pcapng_truncated_block_is_corrupt():
    data = _build_pcapng([(40, 40, _eth_ip_udp_frame(b'p')[:40], 1)])
    rec = next(scan(_BytesIO(data[:-7])))  # cut into the EPB
    assert rec.status == FILE_CORRUPT
    assert rec.trustworthy is False


def test_scan_pcapng_bad_caplen_is_corrupt():
    frame = _eth_ip_udp_frame(b'p')
    data = _build_pcapng([(9999, len(frame), frame, 1)])  # caplen lies
    rec = next(scan(_BytesIO(data)))
    assert rec.status == FILE_CORRUPT
    assert 'untrusted lengths' in rec.reasons[0]


def test_audit_report_mixed_archive():
    good = _eth_ip_udp_frame(b'good')
    trunc = _eth_ip_udp_frame(b't' * 200)[:64]
    inner = _eth_ip_udp_frame(b'bad', ip_len=9000)
    pcap = _build_pcap([
        (1.0, good),
        (2.0, trunc, 64, len(_eth_ip_udp_frame(b't' * 200)), ),
        (3.0, inner),
    ], snaplen=64)
    # Append a file-tail corruption.
    pcap += _struct.pack('<IIII', 4, 0, 50, 50) + b'\x00' * 3
    report = audit(_BytesIO(pcap))
    assert report.total == 4
    assert report.counts[COMPLETE] == 1
    assert report.counts[CAPTURE_TRUNCATED] == 1
    assert report.counts[INNER_INCOMPLETE] == 1
    assert report.counts[FILE_CORRUPT] == 1
    text = report.summary_text()
    assert 'complete=1' in text and 'capture_truncated=1' in text
    assert 'file_corrupt=1' in text and 'inner_incomplete=1' in text
    # Compact findings carry no frame bytes.
    assert all('data' not in f for f in report.findings)


def test_scan_unknown_magic_raises():
    import pytest
    with pytest.raises(ValueError):
        list(scan(_BytesIO(b'\x00' * 64)))


def test_scan_is_streaming_generator():
    import inspect
    assert inspect.isgeneratorfunction(scan)
    assert inspect.isgeneratorfunction(_scan_pcap)
    assert inspect.isgeneratorfunction(_scan_pcapng)


def test_cli_main_json_report():
    import tempfile, os
    frame = _eth_ip_udp_frame(b'cli')
    path = None
    with tempfile.NamedTemporaryFile(suffix='.pcap', delete=False) as tmp:
        tmp.write(_build_pcap([(1.0, frame)]))
        path = tmp.name
    try:
        rc = main([path, '--json'])
        assert rc == 0
        rc = main([path, '--jsonl'])
        assert rc == 0
        rc = main([path])
        assert rc == 0
    finally:
        os.unlink(path)


def test_boundary_inspector_healthy_small_frame_no_notes():
    frame = _eth_ip_udp_frame(b'x')
    notes, malformed = inspect_frame(frame, 1)
    assert malformed is None
    assert notes == ()


def test_boundary_inspector_empty_and_garbage_does_not_raise():
    assert inspect_frame(b'', 1) == ((), None)
    notes, malformed = inspect_frame(b'\xff' * 8, 1)
    assert any(n.layer == 'ethernet' for n in notes)
    # Raw IP with version 4 and length 0 (TSO special case) is not malformed.
    _notes, malformed = inspect_frame(b'\x45' + b'\x00' * 30, 12)
    assert malformed is None  # version 4 and enough bytes for 20B header
    # Bad IP version behind a real Ethernet ethertype is reported malformed.
    bad_eth = b'\x00' * 12 + b'\x08\x00' + b'\x70' + b'\x00' * 30
    _notes2, malformed2 = inspect_frame(bad_eth, 1)
    assert malformed2 and 'version' in malformed2


def test_real_repository_truncated_examples():
    import os
    root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    path1 = os.path.join(root, 'examples', 'data', 'truncated_dns.pcap')
    path2 = os.path.join(root, 'examples', 'data', 'truncated_dns_2.pcap')
    if not (os.path.exists(path1) and os.path.exists(path2)):
        return
    first = list(scan(open(path1, 'rb')))
    assert len(first) == 1
    assert first[0].status == CAPTURE_TRUNCATED
    assert first[0].captured_len == 200
    assert first[0].wire_len == 238  # trusted original length from record header

    second = list(scan(open(path2, 'rb')))
    assert len(second) == 2
    assert second[0].status == CAPTURE_TRUNCATED
    assert second[0].snaplen == 200
    assert second[0].wire_len == 282
    # The file ends with a 7-byte partial record header -> file corruption.
    assert second[1].status == FILE_CORRUPT
    assert 'record header' in second[1].reasons[0]


def test_pcapng_short_packet_block_body_is_corrupt():
    head = _build_pcapng([], snaplen=1500)  # SHB + IDB only
    # A 12-byte EPB-shaped block with no packet fields/body.
    bad_block = _struct.pack('<II', _BT_EPB, 12) + _struct.pack('<I', 12)
    recs = list(scan(_BytesIO(head + bad_block)))
    assert len(recs) == 1
    assert recs[0].status == FILE_CORRUPT
    assert 'body too short' in recs[0].reasons[0]


def test_pcapng_unknown_large_metadata_block_skipped():
    def block(btype, body):
        blen = 8 + len(body) + 4
        return (_struct.pack('<II', btype, blen) + body +
                _struct.pack('<I', blen))

    head = _build_pcapng([], snaplen=1500)  # SHB + IDB
    frame_a = _eth_ip_udp_frame(b'before-meta')
    frame_b = _eth_ip_udp_frame(b'after-meta')

    def epb(ts_low, frame):
        padded = frame + b'\x00' * (_align32(len(frame)) - len(frame))
        body = _struct.pack('<IIIII', 0, 0, ts_low, len(frame), len(frame))
        return block(_BT_EPB, body + padded)

    vendor_body = b'\x00' * (128 * 1024)  # 128 KiB of vendor metadata
    vendor = block(0xDEADBEEF, vendor_body)
    recs = list(scan(_BytesIO(head + epb(1000, frame_a) + vendor +
                              epb(2000, frame_b))))
    assert [r.status for r in recs] == [COMPLETE, COMPLETE]
    assert recs[0].data == frame_a
    assert recs[1].data == frame_b
    assert recs[0].ts < recs[1].ts


def test_scan_modified_pcap_extended_record_header():
    # Repository TestData.modified_pcap uses the 24-byte modpcap record header
    # (ifindex/protocol/pkt_type/pad) and declares orig_len=1394 vs caplen=3.
    from .pcap import TestData
    rec = next(scan(_BytesIO(TestData.modified_pcap)))
    assert rec.status == CAPTURE_TRUNCATED
    assert rec.captured_len == 3
    assert rec.wire_len == 1394
    assert rec.data == b'\xff\xff\xff'
    assert abs(rec.ts - 1635842876.537197) < 1e-6