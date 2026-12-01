"""pcapng 块级索引（仅依赖标准库）。

dpkt 自带的 :class:`dpkt.pcapng.Reader` 只保留第一个 IDB，且迭代时
丢弃 EPB 的 ``interface_id``。本模块按 pcapng 规范
(https://pcapng.github.io/pcapng/) 独立遍历 SHB/IDB/EPB/PB/SPB，
为每条记录保留：

* 记录时间戳原始滴答与 IDB 声明的时间分辨率/偏移；
* 所属接口编号及其 linktype、snaplen、接口名；
* EPB 的 ``captured_len``（实际存入块的字节数）与
  ``packet_len``（线上声明长度）；
* 块内实际切出的报文字节与 EPB/IDB 注释选项。

该索引是长度解释与独立重算的共同事实来源，但边界判定不在这里做。
"""
from __future__ import annotations

import hashlib
import struct
from dataclasses import dataclass, field
from pathlib import Path
from typing import Dict, List, Optional, Tuple

BT_SHB = 0x0A0D0D0A
BT_IDB = 0x00000001
BT_PB = 0x00000002
BT_SPB = 0x00000003
BT_EPB = 0x00000006

OPT_END_OF_OPT = 0
OPT_COMMENT = 1
OPT_IF_NAME = 2
OPT_IF_DESCRIPTION = 3
OPT_IF_TSRESOL = 9
OPT_IF_TSOFFSET = 14

# 常用 linktype 名称（完整表见 tcpdump.org link-layer.html）
DLT_NAMES: Dict[int, str] = {
    0: "DLT_NULL",
    1: "DLT_EN10MB",
    2: "DLT_EN3MB",
    3: "DLT_AX25",
    6: "DLT_IEEE802",
    7: "DLT_ARCNET",
    8: "DLT_SLIP",
    9: "DLT_PPP",
    10: "DLT_FDDI",
    12: "DLT_RAW",
    14: "DLT_RAW",
    105: "DLT_IEEE802_11",
    108: "DLT_LOOP",
    113: "DLT_LINUX_SLL",
    117: "DLT_PFLOG",
    127: "DLT_IEEE802_11_RADIO",
    276: "DLT_LINUX_SLL2",
}

DLT_DISPLAY: Dict[int, str] = {
    1: "Ethernet II (DLT_EN10MB)",
    113: "Linux cooked capture v1 (DLT_LINUX_SLL)",
    0: "BSD loopback (DLT_NULL)",
    108: "OpenBSD loopback (DLT_LOOP)",
    12: "Raw IPv4/IPv6 (DLT_RAW)",
    14: "Raw IPv4/IPv6 (DLT_RAW)",
    276: "Linux cooked capture v2 (DLT_LINUX_SLL2)",
}


def linktype_name(linktype: int) -> str:
    return DLT_DISPLAY.get(linktype, DLT_NAMES.get(linktype, f"DLT_{linktype}"))


def align32(length: int) -> int:
    """把长度向上对齐到 4 字节边界。"""
    remainder = length % 4
    return length if remainder == 0 else length + 4 - remainder


@dataclass
class Interface:
    """一个 Interface Description Block 描述的采集接口。"""

    section_index: int
    interface_id: int  # 节内编号（按 IDB 出现顺序，从 0 开始）
    linktype: int
    snaplen: int
    ts_resolution: float = 1e-6  # 每个时间滴答对应的秒数
    ts_offset_seconds: int = 0
    name: Optional[str] = None
    description: Optional[str] = None
    comment: Optional[str] = None
    block_offset: int = 0

    @property
    def linktype_name(self) -> str:
        return linktype_name(self.linktype)


@dataclass
class Record:
    """一条分组记录（EPB / 旧版 PB / SPB）。"""

    record_index: int  # 文件内分组记录序号（从 0 开始）
    block_type: int
    section_index: int
    interface_id: int
    block_offset: int
    block_length: int
    ts_ticks: int
    caplen: int  # 记录声明的 captured length
    pkt_len: int  # 记录声明的原始线上长度
    data: bytes  # 从块中实际切出的报文字节（长度可能小于 caplen，若文件损坏）
    comment: Optional[str] = None
    data_truncated_by_file: bool = False

    def ts_epoch(self, interface: Optional[Interface] = None) -> float:
        resolution = interface.ts_resolution if interface else 1e-6
        offset = interface.ts_offset_seconds if interface else 0
        return offset + self.ts_ticks * resolution


@dataclass
class CaptureIndex:
    """整个 pcapng 文件的块级索引结果。"""

    path: str
    sha256: str
    size_bytes: int
    endian: str  # "<" 小端 / ">" 大端
    section_count: int
    interfaces: List[Interface] = field(default_factory=list)
    records: List[Record] = field(default_factory=list)
    warnings: List[str] = field(default_factory=list)

    def interface_map(self) -> Dict[Tuple[int, int], Interface]:
        return {(iface.section_index, iface.interface_id): iface
                for iface in self.interfaces}


def _decode_options(buf: bytes, start: int, end: int, endian: str
                    ) -> Tuple[Dict[int, List[bytes]], Optional[str]]:
    """解析块选项区，返回 ``{code: [data, ...]}`` 与注释（code=1 的拼接）。"""
    options: Dict[int, List[bytes]] = {}
    comment_parts: List[str] = []
    pos = start
    while pos + 4 <= end:
        code, opt_len = struct.unpack_from(endian + "HH", buf, pos)
        pos += 4
        if code == OPT_END_OF_OPT and opt_len == 0:
            break
        if opt_len < 0 or pos + opt_len > end:
            break
        raw = buf[pos:pos + opt_len]
        options.setdefault(code, []).append(raw)
        if code == OPT_COMMENT:
            try:
                comment_parts.append(raw.decode("utf-8", errors="replace").rstrip("\x00"))
            except Exception:  # pragma: no cover - 防御性解码
                comment_parts.append(repr(raw))
        pos += align32(opt_len)
    comment = "\n".join(comment_parts) or None
    return options, comment


def _ts_resolution_from_options(options: Dict[int, List[bytes]]) -> Tuple[float, int]:
    resolution = 1e-6
    offset = 0
    for raw in options.get(OPT_IF_TSRESOL, []):
        if raw:
            value = raw[0]
            if value & 0x80:
                resolution = 2.0 ** -(value & 0x7F)
            else:
                resolution = 10.0 ** -(value & 0x7F)
    for raw in options.get(OPT_IF_TSOFFSET, []):
        if len(raw) >= 8:
            offset = struct.unpack("<q", raw[:8])[0]  # 规范固定小端? 实际按节字节序
    return resolution, offset


def read_capture(path: str | Path) -> CaptureIndex:
    """读取 pcapng 文件并建立索引。

    只做结构遍历与字段提取，不做协议解码。遇到块长度越界等结构问题时
    记录 warning 并停止遍历，已解析的记录仍可用于解释。
    """
    path = Path(path)
    blob = path.read_bytes()
    digest = hashlib.sha256(blob).hexdigest()
    index = CaptureIndex(path=str(path), sha256=digest, size_bytes=len(blob),
                         endian="<", section_count=0)

    if len(blob) < 12:
        index.warnings.append("文件不足 12 字节，不是合法 pcapng")
        return index

    # 第一个块必须是 SHB，用 Byte-Order Magic 判定字节序。
    bom_bytes = blob[8:12]
    if bom_bytes == b"\x4d\x3c\x2b\x1a":
        endian = "<"
    elif bom_bytes == b"\x1a\x2b\x3c\x4d":
        endian = ">"
    else:
        index.warnings.append(f"无法识别的 SHB Byte-Order Magic: {bom_bytes.hex()}")
        return index
    index.endian = endian

    pos = 0
    section_index = -1
    idb_in_section = 0
    record_index = 0

    while pos + 8 <= len(blob):
        block_offset = pos
        block_type, block_len = struct.unpack_from(endian + "II", blob, pos)
        if block_len < 12 or block_len % 4 != 0:
            index.warnings.append(
                f"块@{block_offset} 长度非法 type=0x{block_type:08x} len={block_len}，停止遍历")
            break
        block_end = block_offset + block_len
        if block_end > len(blob):
            index.warnings.append(
                f"块@{block_offset} 声明长度 {block_len} 超出文件剩余 {len(blob) - block_offset}，停止遍历")
            break

        if block_type == BT_SHB:
            section_index += 1
            idb_in_section = 0
            index.section_count = section_index + 1
            # SHB: type(4) len(4) BOM(4) major(2) minor(2) sec_len(4)，选项起于 20
            options, _ = _decode_options(blob, block_offset + 24, block_end - 4, endian)  # SHB 固定体 24 字节
            _ = options  # SHB 选项（userapp 等）当前不参与记录解释

        elif block_type == BT_IDB:
            if section_index < 0:
                index.warnings.append("IDB 出现在任何 SHB 之前，按第 0 节处理")
                section_index = 0
                index.section_count = 1
            linktype, _reserved, snaplen = struct.unpack_from(
                endian + "HHI", blob, block_offset + 8)
            options, comment = _decode_options(
                blob, block_offset + 16, block_end - 4, endian)
            resolution, offset = _ts_resolution_from_options(options)
            name = None
            description = None
            for raw in options.get(OPT_IF_NAME, []):
                name = raw.rstrip(b"\x00").decode("utf-8", errors="replace")
            for raw in options.get(OPT_IF_DESCRIPTION, []):
                description = raw.rstrip(b"\x00").decode("utf-8", errors="replace")
            index.interfaces.append(Interface(
                section_index=section_index,
                interface_id=idb_in_section,
                linktype=linktype,
                snaplen=snaplen,
                ts_resolution=resolution,
                ts_offset_seconds=offset,
                name=name,
                description=description,
                comment=comment,
                block_offset=block_offset,
            ))
            idb_in_section += 1

        elif block_type in (BT_EPB, BT_PB):
            if section_index < 0:
                section_index = 0
                index.section_count = 1
            if block_type == BT_EPB:
                iface_id, ts_hi, ts_lo, caplen, pkt_len = struct.unpack_from(
                    endian + "IIIII", blob, block_offset + 8)
                data_start = block_offset + 28
                options_start = data_start + align32(caplen)
            else:  # 旧版 Packet Block：iface(2) drops(2) 后才是时间戳
                iface_id, _drops, ts_hi, ts_lo, caplen, pkt_len = struct.unpack_from(
                    endian + "HIIIII", blob, block_offset + 8)
                data_start = block_offset + 32
                options_start = data_start + align32(caplen)

            options_end = block_end - 4
            _options, comment = _decode_options(blob, options_start, options_end, endian) \
                if options_start <= options_end else ({}, None)

            available = max(0, block_end - 4 - data_start)
            slice_len = min(caplen, available)
            data = blob[data_start:data_start + slice_len]
            truncated_by_file = slice_len < caplen
            if truncated_by_file:
                index.warnings.append(
                    f"记录#{record_index} @{block_offset} caplen={caplen} 但块内仅有 {slice_len} 字节")

            index.records.append(Record(
                record_index=record_index,
                block_type=block_type,
                section_index=section_index,
                interface_id=iface_id,
                block_offset=block_offset,
                block_length=block_len,
                ts_ticks=(ts_hi << 32) | ts_lo,
                caplen=caplen,
                pkt_len=pkt_len,
                data=data,
                comment=comment,
                data_truncated_by_file=truncated_by_file,
            ))
            record_index += 1

        elif block_type == BT_SPB:
            if section_index < 0:
                section_index = 0
                index.section_count = 1
            (orig_len,) = struct.unpack_from(endian + "I", blob, block_offset + 8)
            data_start = block_offset + 12
            data_area = max(0, block_end - 4 - data_start)
            caplen = min(orig_len, data_area)
            data = blob[data_start:data_start + caplen]
            index.records.append(Record(
                record_index=record_index,
                block_type=block_type,
                section_index=section_index,
                interface_id=0,  # SPB 没有接口编号，规范上属于第 0 个接口
                block_offset=block_offset,
                block_length=block_len,
                ts_ticks=0,
                caplen=caplen,
                pkt_len=orig_len,
                data=data,
            ))
            record_index += 1

        # 其余块类型（NRB/ISB 等）直接跳过
        pos = block_end

    return index
