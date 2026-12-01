"""只依据现有字节的协议头部边界走查器。

设计原则：

1. 每一步读取都先检查 ``len(data)``，绝不靠切片越界后的短字节“猜”出边界；
2. 长度字段（如 IPv4 IHL、TCP data offset）声明的头部结束位置与字节实际
   可证明的结束位置分开记录；
3. 一旦某个可变长头部的完整声明范围超出捕获字节，就在该层停下，
   把“截取位置”和“之后无法判断的内容”交给解释层；
4. 支持本任务需要的两种链路：Ethernet II(DLT_EN10MB) 与
   Linux cooked v1(DLT_LINUX_SLL)，以及裸 IP/loopback 的尽力支持；
   网络层支持 IPv4，传输层支持 TCP/UDP。

本模块不依赖 dpkt，便于验证器用另一套独立实现交叉核对。
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Dict, List, Optional, Tuple

# 链路类型 -> 链路头固定长度（实际解析以字段为准，这里仅用于无法读取时的提示）
LINK_FIXED_LEN = {
    1: 14,
    113: 16,
    0: 4,
    108: 4,
    12: 0,
    14: 0,
    276: 20,  # SLL2 固定头部 20 字节
}

ETH_TYPE_IPV4 = 0x0800
ETH_TYPE_IPV6 = 0x86DD
ETH_TYPES_VLAN = {0x8100, 0x88A8, 0x9100}

IP_PROTO_ICMP = 1
IP_PROTO_TCP = 6
IP_PROTO_UDP = 17

IP_OPTION_NAMES = {
    0: "EOL", 1: "NOP", 2: "Security", 3: "LSRR", 4: "Timestamp?",
    7: "RecordRoute", 8: "StreamID", 9: "SSRR", 68: "Timestamp",
    131: "RouteRecord?",
}
TCP_OPTION_NAMES = {
    0: "EOL", 1: "NOP", 2: "MSS", 3: "WSCALE", 4: "SACK_PERMITTED",
    5: "SACK", 8: "TIMESTAMP", 28: "USER_TIMEOUT", 29: "TCP_AO",
}


def u16be(buf: bytes, offset: int) -> int:
    return (buf[offset] << 8) | buf[offset + 1]


def u32be(buf: bytes, offset: int) -> int:
    return int.from_bytes(buf[offset:offset + 4], "big")


def mac_str(raw: bytes) -> str:
    return ":".join(f"{b:02x}" for b in raw)


def ipv4_str(raw: bytes) -> str:
    return ".".join(str(b) for b in raw)


@dataclass
class OptionTruncation:
    """可变选项区在截取点附近的解析结果。"""

    region: str  # "ipv4_options" | "tcp_options"
    declared_option_bytes: int
    available_option_bytes: int
    missing_option_bytes: int
    partial_option: Optional[Dict[str, object]] = None
    parsed_options: List[Dict[str, object]] = field(default_factory=list)


@dataclass
class LayerBoundary:
    """一层头部的边界证据。

    ``declared_header_end`` 是长度字段声称的头部结束偏移；
    ``proven_header_end`` 是现有字节足以完整证明的最深结束偏移；
    二者在头部被截断时不相等。
    """

    layer: str
    start: int
    fixed_header_len: int
    declared_header_len: Optional[int]
    declared_header_end: Optional[int]
    proven_header_end: int
    status: str  # complete / truncated_fixed / truncated_in_options / unsupported
    fields: Dict[str, object] = field(default_factory=dict)
    note: str = ""
    option_truncation: Optional[OptionTruncation] = None


@dataclass
class BoundaryTrace:
    linktype: int
    layers: List[LayerBoundary] = field(default_factory=list)
    final_proven_offset: int = 0
    cut_offset: Optional[int] = None
    cut_layer: Optional[str] = None
    cut_detail: Optional[Dict[str, object]] = None
    connection: Optional[Dict[str, object]] = None
    payload_captured_bytes: Optional[int] = None
    warnings: List[str] = field(default_factory=list)

    def proven_ends(self) -> Dict[str, int]:
        return {layer.layer: layer.proven_header_end for layer in self.layers}


def _walk_options_prefix(opts: bytes, region: str, declared_len: int,
                         name_map: Dict[int, str]) -> OptionTruncation:
    """安全遍历已捕获的选项前缀，定位被截断的选项。"""
    parsed: List[Dict[str, object]] = []
    partial: Optional[Dict[str, object]] = None
    pos = 0
    while pos < len(opts):
        kind = opts[pos]
        name = name_map.get(kind, f"Option{kind}")
        if kind == 0:  # EOL 单字节
            parsed.append({"kind": kind, "name": "EOL", "length": 1, "offset": pos})
            pos += 1
            continue
        if kind == 1:  # NOP 单字节
            parsed.append({"kind": kind, "name": "NOP", "length": 1, "offset": pos})
            pos += 1
            continue
        if pos + 2 > len(opts):
            partial = {"kind": kind, "name": name, "declared_length": None,
                       "available_bytes": len(opts) - pos}
            break
        opt_len = opts[pos + 1]
        if opt_len < 2:
            partial = {"kind": kind, "name": name, "declared_length": opt_len,
                       "available_bytes": len(opts) - pos, "malformed": True}
            break
        if pos + opt_len > len(opts):
            partial = {
                "kind": kind,
                "name": name,
                "declared_length": opt_len,
                "available_bytes": len(opts) - pos,
                "missing_bytes": pos + opt_len - len(opts),
            }
            break
        body = opts[pos + 2:pos + opt_len]
        parsed.append({"kind": kind, "name": name, "length": opt_len,
                       "offset": pos, "data_hex": body.hex()})
        pos += opt_len

    return OptionTruncation(
        region=region,
        declared_option_bytes=declared_len,
        available_option_bytes=len(opts),
        missing_option_bytes=max(0, declared_len - len(opts)),
        partial_option=partial,
        parsed_options=parsed,
    )


def _trace_link(data: bytes, linktype: int, trace: BoundaryTrace
                 ) -> Tuple[int, int, Optional[LayerBoundary]]:
    """解析链路层，返回 ``(链路头 proven_end,  ethertype, layer)``。"""
    n = len(data)

    if linktype == 1:  # Ethernet II
        if n < 14:
            layer = LayerBoundary(
                layer="ethernet", start=0, fixed_header_len=14,
                declared_header_len=14, declared_header_end=14,
                proven_header_end=n, status="truncated_fixed",
                note=f"Ethernet 固定头需要 14 字节，现有 {n} 字节")
            trace.layers.append(layer)
            trace.cut_offset = n
            trace.cut_layer = "ethernet_fixed"
            trace.cut_detail = {"needed_offset": 14, "available": n}
            return n, 0, layer
        dst = data[0:6]
        src = data[6:12]
        ethertype = u16be(data, 12)
        end = 14
        fields: Dict[str, object] = {
            "dst_mac": mac_str(dst), "src_mac": mac_str(src),
            "ethertype": f"0x{ethertype:04x}",
        }
        note = "Ethernet II 固定头 14 字节完整"
        # 尽力处理 802.1Q/QinQ 标签（每种 4 字节），本任务样本不含 VLAN
        tags = []
        while ethertype in ETH_TYPES_VLAN and end + 4 <= n and len(tags) < 2:
            tci = u16be(data, end)
            next_type = u16be(data, end + 2)
            tags.append({"tci": tci, "ethertype": f"0x{ethertype:04x}"})
            end += 4
            ethertype = next_type
            fields["vlan_tags"] = tags
        if tags:
            note = f"Ethernet + {len(tags)} 层 VLAN 标签，链路头 {end} 字节完整"
        layer = LayerBoundary(
            layer="ethernet", start=0, fixed_header_len=14 + 4 * len(tags),
            declared_header_len=end, declared_header_end=end,
            proven_header_end=end, status="complete", fields=fields, note=note)
        trace.layers.append(layer)
        return end, ethertype, layer

    if linktype == 113:  # Linux SLL v1
        if n < 16:
            layer = LayerBoundary(
                layer="linux_sll", start=0, fixed_header_len=16,
                declared_header_len=16, declared_header_end=16,
                proven_header_end=n, status="truncated_fixed",
                note=f"Linux SLL 固定头需要 16 字节，现有 {n} 字节")
            trace.layers.append(layer)
            trace.cut_offset = n
            trace.cut_layer = "linux_sll_fixed"
            trace.cut_detail = {"needed_offset": 16, "available": n}
            return n, 0, layer
        pkttype = u16be(data, 0)
        hrd = u16be(data, 2)
        hlen = u16be(data, 4)
        addr = data[6:14]
        ethertype = u16be(data, 14)
        layer = LayerBoundary(
            layer="linux_sll", start=0, fixed_header_len=16,
            declared_header_len=16, declared_header_end=16,
            proven_header_end=16, status="complete",
            fields={
                "packet_type": pkttype, "arp_hardware_type": hrd,
                "address_length": hlen, "address": mac_str(addr[:min(hlen, 8)]),
                "ethertype": f"0x{ethertype:04x}",
            },
            note="Linux cooked v1 固定头 16 字节完整（含 8 字节地址字段）")
        trace.layers.append(layer)
        return 16, ethertype, layer

    if linktype in (12, 14):  # DLT_RAW：无链路头，直接是 IP
        return 0, ETH_TYPE_IPV4, None

    if linktype in (0, 108):  # DLT_NULL / DLT_LOOP：4 字节地址族
        if n < 4:
            trace.warnings.append(f"{linktype} 链路头不足 4 字节")
            return n, 0, None
        family_be = u32be(data, 0)
        family_le = int.from_bytes(data[0:4], "little")
        family = 2 if family_be == 2 else (2 if family_le == 2 else family_be)
        layer = LayerBoundary(
            layer="loopback", start=0, fixed_header_len=4,
            declared_header_len=4, declared_header_end=4,
            proven_header_end=4, status="complete",
            fields={"address_family": family}, note="loopback 4 字节族字段完整")
        trace.layers.append(layer)
        return 4, ETH_TYPE_IPV4 if family == 2 else 0, layer

    trace.warnings.append(f"暂不支持链路类型 DLT_{linktype}，仅给出原始字节长度")
    return 0, 0, None


def trace_boundaries(data: bytes, linktype: int) -> BoundaryTrace:
    """对一条记录的捕获字节做严格边界走查。"""
    trace = BoundaryTrace(linktype=linktype)
    n = len(data)

    l2_end, ethertype, _l2 = _trace_link(data, linktype, trace)
    # 链路固定头本身未读完时，不存在任何完整的头部边界
    if trace.cut_layer in ("ethernet_fixed", "linux_sll_fixed"):
        trace.final_proven_offset = 0
        return trace
    trace.final_proven_offset = l2_end

    # 链路头已被截断时，无法继续走到网络层
    if trace.cut_layer is not None and trace.cut_layer.endswith("_fixed") and l2_end < LINK_FIXED_LEN.get(linktype, l2_end):
        return trace

    if ethertype == ETH_TYPE_IPV6:
        trace.warnings.append("样本为 IPv6，本走查器仅展开 IPv4/TCP/UDP 边界")
        return trace
    if ethertype not in (0, ETH_TYPE_IPV4):
        last = trace.layers[-1].layer if trace.layers else "link"
        trace.warnings.append(f"链路层协议类型 0x{ethertype:04x} 不是 IPv4，停止上层展开")
        return trace
    if ethertype == 0 and linktype not in (12, 14):
        return trace  # 无法确定网络层协议

    ip0 = l2_end
    if n - ip0 < 20:
        layer = LayerBoundary(
            layer="ipv4", start=ip0, fixed_header_len=20,
            declared_header_len=None, declared_header_end=None,
            proven_header_end=n, status="truncated_fixed",
            note=f"IPv4 固定头需要 20 字节（自偏移 {ip0}），剩余 {n - ip0} 字节")
        trace.layers.append(layer)
        trace.cut_offset = n
        trace.cut_layer = "ipv4_fixed"
        trace.cut_detail = {"start": ip0, "needed": 20, "available": n - ip0}
        trace.final_proven_offset = l2_end  # 最后一个完整边界是链路头结束
        return trace

    version_ihl = data[ip0]
    version = version_ihl >> 4
    ihl_bytes = (version_ihl & 0x0F) * 4
    if version != 4:
        trace.warnings.append(f"IP 版本字段={version}，不是 IPv4，停止展开")
        return trace
    if ihl_bytes < 20 or ihl_bytes > 60:
        layer = LayerBoundary(
            layer="ipv4", start=ip0, fixed_header_len=20,
            declared_header_len=ihl_bytes, declared_header_end=ip0 + ihl_bytes,
            proven_header_end=ip0 + 20, status="unsupported",
            fields={"version": version, "ihl_nibble": version_ihl & 0x0F,
                    "ihl_bytes": ihl_bytes},
            note=f"IHL 声明 {ihl_bytes} 字节超出合理范围(20..60)")
        trace.layers.append(layer)
        trace.cut_offset = n
        trace.cut_layer = "ipv4_ihl_invalid"
        trace.final_proven_offset = ip0 + 20
        return trace

    total_length = u16be(data, ip0 + 2)
    proto = data[ip0 + 9]
    src = ipv4_str(data[ip0 + 12:ip0 + 16])
    dst = ipv4_str(data[ip0 + 16:ip0 + 20])
    ip_declared_end = ip0 + ihl_bytes
    ip_fields = {
        "version": 4,
        "ihl_nibble": version_ihl & 0x0F,
        "ihl_bytes": ihl_bytes,
        "total_length": total_length,
        "protocol": proto,
        "src": src,
        "dst": dst,
    }

    if n < ip_declared_end:
        # 可变长 IPv4 选项被截：固定 20 字节可证明，声明的完整 IP 头不可证明
        available_opts = n - (ip0 + 20)
        declared_opts = ihl_bytes - 20
        opt_trace = _walk_options_prefix(
            data[ip0 + 20:n], "ipv4_options", declared_opts, IP_OPTION_NAMES)
        layer = LayerBoundary(
            layer="ipv4", start=ip0, fixed_header_len=20,
            declared_header_len=ihl_bytes, declared_header_end=ip_declared_end,
            proven_header_end=ip0 + 20, status="truncated_in_options",
            fields=ip_fields,
            note=(f"IPv4 固定头 20 字节完整；IHL 声明头部 {ihl_bytes} 字节，"
                  f"但记录在偏移 {n} 结束，选项区仅存 {available_opts}/{declared_opts} 字节"),
            option_truncation=opt_trace)
        trace.layers.append(layer)
        trace.cut_offset = n
        trace.cut_layer = "ipv4_options"
        trace.cut_detail = {
            "offset_in_record": n,
            "offset_in_layer": n - ip0,
            "options_start_in_record": ip0 + 20,
            "declared_ip_header_end": ip_declared_end,
            "bytes_missing_to_complete_ip_header": ip_declared_end - n,
            "option_truncation": {
                "declared_option_bytes": declared_opts,
                "available_option_bytes": available_opts,
                "missing_option_bytes": declared_opts - available_opts,
                "partial_option": opt_trace.partial_option,
            },
            "next_layer_start": ip_declared_end,
        }
        trace.final_proven_offset = ip0 + 20
        return trace

    # IPv4 头部完整（含全部选项）
    ip_layer = LayerBoundary(
        layer="ipv4", start=ip0, fixed_header_len=20,
        declared_header_len=ihl_bytes, declared_header_end=ip_declared_end,
        proven_header_end=ip_declared_end, status="complete", fields=ip_fields,
        note=f"IPv4 头部 {ihl_bytes} 字节（含 {ihl_bytes - 20} 字节选项）全部在捕获字节内")
    trace.layers.append(ip_layer)
    trace.final_proven_offset = ip_declared_end

    # IP 载荷边界：优先采用 total_length，但不得超过实际字节
    ip_payload_end = ip0 + total_length if total_length >= ihl_bytes else n
    ip_payload_end = min(ip_payload_end, n)
    l40 = ip_declared_end

    if proto == IP_PROTO_TCP:
        if n - l40 < 20:
            layer = LayerBoundary(
                layer="tcp", start=l40, fixed_header_len=20,
                declared_header_len=None, declared_header_end=None,
                proven_header_end=n, status="truncated_fixed",
                fields={"src": src, "dst": dst, "protocol": "tcp"},
                note=f"TCP 固定头需要 20 字节（自偏移 {l40}），剩余 {n - l40} 字节")
            trace.layers.append(layer)
            trace.cut_offset = n
            trace.cut_layer = "tcp_fixed"
            trace.cut_detail = {"start": l40, "needed": 20, "available": n - l40}
            trace.final_proven_offset = l40
            return trace

        sport = u16be(data, l40)
        dport = u16be(data, l40 + 2)
        seq = u32be(data, l40 + 4)
        ack = u32be(data, l40 + 8)
        off_flags = u16be(data, l40 + 12)
        data_off_words = off_flags >> 12
        flags = off_flags & 0x01FF
        tcp_hdr_len = data_off_words * 4
        tcp_fields = {
            "sport": sport, "dport": dport, "seq": seq, "ack": ack,
            "data_offset_nibble": data_off_words, "tcp_header_bytes": tcp_hdr_len,
            "flags": f"0x{flags:03x}",
            "src": src, "dst": dst, "protocol": "tcp",
        }
        trace.connection = {
            "protocol": "tcp", "src": src, "sport": sport,
            "dst": dst, "dport": dport,
            "tuple": f"tcp:{src}:{sport}-{dst}:{dport}",
        }
        if data_off_words < 5 or tcp_hdr_len > 60:
            layer = LayerBoundary(
                layer="tcp", start=l40, fixed_header_len=20,
                declared_header_len=tcp_hdr_len, declared_header_end=l40 + tcp_hdr_len,
                proven_header_end=l40 + 20, status="unsupported", fields=tcp_fields,
                note=f"TCP data offset={data_off_words} 非法（应 ≥5 且头部 ≤60）")
            trace.layers.append(layer)
            trace.final_proven_offset = l40 + 20
            return trace

        tcp_declared_end = l40 + tcp_hdr_len
        if n < tcp_declared_end:
            available_opts = n - (l40 + 20)
            declared_opts = tcp_hdr_len - 20
            opt_trace = _walk_options_prefix(
                data[l40 + 20:n], "tcp_options", declared_opts, TCP_OPTION_NAMES)
            layer = LayerBoundary(
                layer="tcp", start=l40, fixed_header_len=20,
                declared_header_len=tcp_hdr_len, declared_header_end=tcp_declared_end,
                proven_header_end=l40 + 20, status="truncated_in_options",
                fields=tcp_fields,
                note=(f"TCP 固定头 20 字节完整；data offset 声明头部 {tcp_hdr_len} 字节，"
                      f"但记录在偏移 {n} 结束，选项区仅存 {available_opts}/{declared_opts} 字节"),
                option_truncation=opt_trace)
            trace.layers.append(layer)
            trace.cut_offset = n
            trace.cut_layer = "tcp_options"
            trace.cut_detail = {
                "offset_in_record": n,
                "offset_in_layer": n - l40,
                "options_start_in_record": l40 + 20,
                "declared_tcp_header_end": tcp_declared_end,
                "bytes_missing_to_complete_tcp_header": tcp_declared_end - n,
                "option_truncation": {
                    "declared_option_bytes": declared_opts,
                    "available_option_bytes": available_opts,
                    "missing_option_bytes": declared_opts - available_opts,
                    "partial_option": opt_trace.partial_option,
                },
            }
            trace.final_proven_offset = l40 + 20
            trace.payload_captured_bytes = 0
            return trace

        tcp_layer = LayerBoundary(
            layer="tcp", start=l40, fixed_header_len=20,
            declared_header_len=tcp_hdr_len, declared_header_end=tcp_declared_end,
            proven_header_end=tcp_declared_end, status="complete", fields=tcp_fields,
            note=f"TCP 头部 {tcp_hdr_len} 字节（含 {tcp_hdr_len - 20} 字节选项）全部在捕获字节内")
        trace.layers.append(tcp_layer)
        trace.final_proven_offset = tcp_declared_end
        trace.payload_captured_bytes = max(0, min(ip_payload_end, n) - tcp_declared_end)
        return trace

    if proto == IP_PROTO_UDP:
        if n - l40 < 8:
            layer = LayerBoundary(
                layer="udp", start=l40, fixed_header_len=8,
                declared_header_len=8, declared_header_end=l40 + 8,
                proven_header_end=n, status="truncated_fixed",
                fields={"src": src, "dst": dst, "protocol": "udp"})
            trace.layers.append(layer)
            trace.cut_offset = n
            trace.cut_layer = "udp_fixed"
            trace.final_proven_offset = l40
            return trace
        sport = u16be(data, l40)
        dport = u16be(data, l40 + 2)
        udp_len = u16be(data, l40 + 4)
        trace.connection = {
            "protocol": "udp", "src": src, "sport": sport,
            "dst": dst, "dport": dport,
            "tuple": f"udp:{src}:{sport}-{dst}:{dport}",
        }
        layer = LayerBoundary(
            layer="udp", start=l40, fixed_header_len=8,
            declared_header_len=8, declared_header_end=l40 + 8,
            proven_header_end=l40 + 8, status="complete",
            fields={"sport": sport, "dport": dport, "length": udp_len,
                    "src": src, "dst": dst, "protocol": "udp"},
            note="UDP 固定头 8 字节完整（无可变长选项）")
        trace.layers.append(layer)
        trace.final_proven_offset = l40 + 8
        trace.payload_captured_bytes = max(0, min(ip_payload_end, n) - (l40 + 8))
        return trace

    trace.warnings.append(f"IPv4 协议号 {proto} 不是 TCP/UDP，传输层边界未展开")
    trace.connection = {"protocol": f"ip_proto_{proto}", "src": src, "dst": dst,
                        "tuple": f"ip-{proto}:{src}->{dst}"}
    return trace
