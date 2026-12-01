"""生成本任务所需的本地小型 pcapng 对照样本。

同一条“正常报文”（带 IPv4 选项与 TCP 选项的 TCP/IPv4 连接，
五元组固定为 192.0.2.10:49152 -> 198.51.100.20:80）分别封装为：

* Ethernet II（DLT_EN10MB，链路头 14 字节）；
* Linux cooked capture v1（DLT_LINUX_SLL，链路头 16 字节）。

每种链路各三条记录，分别对应：

1. ``full`` 完整样本：caplen == pkt_len == 完整帧长，接口 snaplen 充足；
2. ``trunc_ip_options`` 截在可变长头部中：字节在 IPv4 选项区内切断，
   EPB caplen 等于该接口 snaplen，pkt_len 保留完整线上长度；
3. ``length_declaration_only`` 只有长度口径不同：块内是完整帧字节
   （所有头部可证明），但 EPB packet_len 额外声明 24 个线上字节
   （“仅声明传输时更长”）。

另外生成 ``edge_truncations.pcapng``，包含截在 TCP 选项区与
TCP 固定头的两条补充记录，用于压测边界走查器。

pcapng 块由本模块按规范直接编码（这样才能精确设置 caplen/pkt_len
与多接口 snaplen）；报文字节本身全部由 dpkt 构造，不手写协议头。
"""
from __future__ import annotations

import argparse
import struct
from datetime import datetime, timezone
from pathlib import Path
from typing import List, Optional

import dpkt

from .pcapng_index import align32

# ---- 固定的“同一条正常报文”参数（RFC5737 文档地址，无真实流量） ----
SRC_IP = bytes([192, 0, 2, 10])      # 192.0.2.10
DST_IP = bytes([198, 51, 100, 20])    # 198.51.100.20
SRC_PORT = 49152
DST_PORT = 80
SRC_MAC = b"\x02\x00\x00\x00\x00\x02"
DST_MAC = b"\x02\x00\x00\x00\x00\x01"
PAYLOAD = b"0123456789abcdefghij"  # 20 字节

# IPv4 选项 8 字节：Record Route(kind=7,len=7,ptr=4 + 10.0.0.1) + NOP
IP_OPTIONS = bytes([0x07, 0x07, 0x04]) + bytes([10, 0, 0, 1]) + bytes([0x01])
IP_IHL_BYTES = 20 + len(IP_OPTIONS)  # 28

# TCP 选项 12 字节：MSS(4) NOP(1) WSCALE(3) NOP(1) SACK_PERMITTED(2) NOP(1)
TCP_OPTIONS = (
    bytes([0x02, 0x04, 0x05, 0xB4])
    + bytes([0x01])
    + bytes([0x03, 0x03, 0x07])
    + bytes([0x01])
    + bytes([0x04, 0x02])
    + bytes([0x01])
)
TCP_HDR_BYTES = 20 + len(TCP_OPTIONS)  # 32

DECLARED_EXTRA_TAIL = 24  # 第三类样本中 packet_len 比实存帧多出的声明字节
IP_OPTIONS_CAPTURED_BYTES = 6  # 第二类样本在 IPv4 选项区内保留的字节数

# 固定时间基线 2026-12-01 10:00:00 UTC，三条记录间隔 1ms，两种链路完全一致
BASE_EPOCH = datetime(2026, 12, 1, 10, 0, 0, tzinfo=timezone.utc).timestamp()
TS_TICKS = [
    int(round(BASE_EPOCH * 1_000_000)),
    int(round((BASE_EPOCH + 0.001) * 1_000_000)),
    int(round((BASE_EPOCH + 0.002) * 1_000_000)),
]

DLT_EN10MB = 1
DLT_LINUX_SLL = 113

BT_SHB = 0x0A0D0D0A
BT_IDB = 1
BT_EPB = 6
BOM_LE_VALUE = 0x1A2B3C4D  # 以小端写入后磁盘字节为 4D 3C 2B 1A


def build_inner_ip_datagram() -> bytes:
    """用 dpkt 构造共享的 IPv4/TCP 数据报（含选项、校验和与载荷）。"""
    tcp = dpkt.tcp.TCP(
        sport=SRC_PORT,
        dport=DST_PORT,
        seq=0x11223344,
        ack=0x55667788,
        _off_flags=(TCP_HDR_BYTES // 4) << 12 | 0x0018,  # data offset=8, PSH+ACK
        win=65535,
        opts=TCP_OPTIONS,
        data=PAYLOAD,
    )
    ip = dpkt.ip.IP(
        _v_hl=0x47,  # version=4, IHL=7 -> 28 字节头部（20 固定 + 8 选项）
        src=SRC_IP,
        dst=DST_IP,
        p=dpkt.ip.IP_PROTO_TCP,
        ttl=64,
        id=0x1234,
        _flags_offset=0x4000,  # DF
        opts=IP_OPTIONS,
        data=tcp,
    )
    return bytes(ip)


def build_ethernet_frame(inner: bytes) -> bytes:
    return bytes(dpkt.ethernet.Ethernet(
        dst=DST_MAC, src=SRC_MAC, type=dpkt.ethernet.ETH_TYPE_IP, data=inner))


def build_sll_frame(inner: bytes) -> bytes:
    return bytes(dpkt.sll.SLL(
        type=0,              # PACKET_HOST
        hrd=1,               # ARPHRD_ETHER
        hlen=6,
        hdr=SRC_MAC + b"\x00\x00",  # 8 字节地址字段
        ethtype=dpkt.ethernet.ETH_TYPE_IP,
        data=inner,
    ))


# ---------------- 受控 pcapng 块编码（小端，微秒分辨率） ----------------

def _option(code: int, data: bytes) -> bytes:
    return (struct.pack("<HH", code, len(data)) + data
            + b"\x00" * (align32(len(data)) - len(data)))


def _end_options() -> bytes:
    return struct.pack("<HH", 0, 0)


def _block(block_type: int, body: bytes) -> bytes:
    """拼装完整块：type(4)+total_len(4)+body+末尾重复 total_len(4)。

    ``body`` 包含类型/长度之后的全部固定字段与选项（选项自带对齐填充）。
    """
    total_len = 8 + len(body) + 4
    return struct.pack("<II", block_type, total_len) + body + struct.pack("<I", total_len)


def build_shb(user_app: str = "header_length_audit fixture generator") -> bytes:
    # SHB 固定体：BOM(I) + major(H) + minor(H) + section_length(q, 8 字节)
    fixed = struct.pack("<IHHq", BOM_LE_VALUE, 1, 0, -1)
    opts = _option(4, user_app.encode("utf-8")) + _end_options()
    return _block(BT_SHB, fixed + opts)


def build_idb(linktype: int, snaplen: int, name: str, comment: str,
              tsresol: int = 6) -> bytes:
    # IDB 固定体：linktype(H) + reserved(H) + snaplen(I) = 8 字节
    fixed = struct.pack("<HHI", linktype, 0, snaplen)
    opts = (_option(2, name.encode("utf-8"))
            + _option(1, comment.encode("utf-8"))
            + _option(9, bytes([tsresol]))
            + _end_options())
    return _block(BT_IDB, fixed + opts)


def build_epb(iface_id: int, ts_tick: int, caplen: int, pkt_len: int,
              pkt_data: bytes, comment: Optional[str] = None) -> bytes:
    """编码 EPB；caplen/pkt_len 可独立于实际数据长度设置受控状态。"""
    assert len(pkt_data) == caplen, (len(pkt_data), caplen)
    ts_hi = (ts_tick >> 32) & 0xFFFFFFFF
    ts_lo = ts_tick & 0xFFFFFFFF
    # EPB 固定体（type/len 由 _block 加）：iface(I) tsHi(I) tsLo(I) caplen(I) pktlen(I)
    fixed = struct.pack("<IIIII", iface_id, ts_hi, ts_lo, caplen, pkt_len)
    data_padded = pkt_data + b"\x00" * (align32(caplen) - caplen)
    opts = (_option(1, comment.encode("utf-8")) if comment else b"") + _end_options()
    return _block(BT_EPB, fixed + data_padded + opts)


def write_link_fixture(out_path: Path, linktype: int, frame_builder) -> dict:
    """写出一种链路的三态对照文件，返回各样本关键偏移（供测试/文档引用）。"""
    inner = build_inner_ip_datagram()
    full_frame = frame_builder(inner)
    l2_len = 14 if linktype == DLT_EN10MB else 16
    cut_caplen = l2_len + 20 + IP_OPTIONS_CAPTURED_BYTES  # 截在 IPv4 选项区内

    filename = ("ethernet_headlen.pcapng" if linktype == DLT_EN10MB
                 else "linux_sll_headlen.pcapng")
    path = out_path / filename
    link_tag = "ethernet" if linktype == DLT_EN10MB else "linux_sll"

    blocks = [build_shb()]
    blocks.append(build_idb(
        linktype, 65535, name=f"{link_tag}-full",
        comment="完整样本所在接口：snaplen 充足"))
    blocks.append(build_idb(
        linktype, cut_caplen, name=f"{link_tag}-ipopt-trunc",
        comment=f"可变长头部截断接口：snaplen={cut_caplen}，"
                "记录在 IPv4 选项区内被采集上限截断"))
    blocks.append(build_idb(
        linktype, 65535, name=f"{link_tag}-decl-longer",
        comment="仅声明传输更长：块内字节完整，packet_len 含额外声明"))
    blocks.append(build_epb(
        0, TS_TICKS[0], len(full_frame), len(full_frame), full_frame,
        comment=f"case=full;link={link_tag};variant=complete"))
    blocks.append(build_epb(
        1, TS_TICKS[1], cut_caplen, len(full_frame), full_frame[:cut_caplen],
        comment=f"case=trunc_ip_options;link={link_tag};cut=ipv4_options;"
                f"caplen={cut_caplen};pkt_len={len(full_frame)}"))
    blocks.append(build_epb(
        2, TS_TICKS[2], len(full_frame), len(full_frame) + DECLARED_EXTRA_TAIL,
        full_frame,
        comment=f"case=length_declaration_only;link={link_tag};"
                f"caplen={len(full_frame)};pkt_len={len(full_frame) + DECLARED_EXTRA_TAIL}"))

    path.write_bytes(b"".join(blocks))
    return {
        "path": str(path),
        "linktype": linktype,
        "l2_header_bytes": l2_len,
        "full_frame_len": len(full_frame),
        "trunc_caplen": cut_caplen,
        "trunc_final_proven_offset": l2_len + 20,  # IPv4 固定头结束
        "declared_pkt_len": len(full_frame) + DECLARED_EXTRA_TAIL,
        "timestamps_utc": [datetime.fromtimestamp(t / 1_000_000, tz=timezone.utc)
                           .strftime("%Y-%m-%dT%H:%M:%S.%fZ") for t in TS_TICKS],
    }


def write_edge_fixture(out_path: Path) -> dict:
    """补充边界样本：TCP 选项区截断 + TCP 固定头截断（caplen==pkt_len 的朴素截断）。"""
    inner = build_inner_ip_datagram()
    full = build_ethernet_frame(inner)
    l2 = 14
    ip_end = l2 + IP_IHL_BYTES          # 42
    tcp_fixed_end = ip_end + 20         # 62
    tcp_opt_cut = tcp_fixed_end + 6     # 68：TCP 12 字节选项仅存 6
    fixed_cut = ip_end + 12             # 54：TCP 固定头 20 字节仅存 12

    path = out_path / "edge_truncations.pcapng"
    blocks = [build_shb("header_length_audit edge fixtures")]
    blocks.append(build_idb(DLT_EN10MB, tcp_opt_cut, "eth-tcpopt-trunc",
                            "截在 TCP 选项区内：IPv4 头完整，TCP 可变选项未读完"))
    blocks.append(build_idb(DLT_EN10MB, fixed_cut, "eth-tcpfixed-trunc",
                            "截在 TCP 固定头内（按截断缓冲直接写出，无原始长度）"))
    blocks.append(build_epb(
        0, TS_TICKS[0], tcp_opt_cut, len(full), full[:tcp_opt_cut],
        comment="case=trunc_tcp_options;link=ethernet;cut=tcp_options"))
    blocks.append(build_epb(
        1, TS_TICKS[1], fixed_cut, fixed_cut, full[:fixed_cut],
        comment="case=trunc_tcp_fixed;link=ethernet;cut=tcp_fixed;"
                "caplen_equals_pkt_len=naive_slice"))
    path.write_bytes(b"".join(blocks))
    return {
        "path": str(path),
        "tcp_options_cut_caplen": tcp_opt_cut,
        "tcp_options_cut_final_proven": tcp_fixed_end,
        "tcp_fixed_cut_caplen": fixed_cut,
        "tcp_fixed_cut_final_proven": ip_end,
    }


def build_all(out_dir: str | Path) -> List[dict]:
    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)
    return [
        write_link_fixture(out, DLT_EN10MB, build_ethernet_frame),
        write_link_fixture(out, DLT_LINUX_SLL, build_sll_frame),
        write_edge_fixture(out),
    ]


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="生成本任务的 pcapng 对照夹具")
    default_out = Path(__file__).resolve().parent.parent / "fixtures"
    parser.add_argument("--out", default=str(default_out), help="夹具输出目录")
    args = parser.parse_args(argv)
    for manifest in build_all(args.out):
        print(f"wrote {manifest['path']}")
        for key, value in manifest.items():
            if key != "path":
                print(f"  {key}: {value}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
