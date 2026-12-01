"""从原始 pcapng 独立重算并核对审计报告。

本模块刻意不导入 :mod:`header_length_audit.pcapng_index` /
:mod:`header_length_audit.boundaries` / :mod:`header_length_audit.explain`，
而是用一份独立的、紧凑的块遍历与边界重算实现，回答验收要求的三件事：

1. 记录时间（时间戳滴答 + IDB 分辨率）能否从原捕获重算；
2. 记录所属接口（iface_id / linktype / snaplen）能否重算；
3. 最终可读出的头部边界能否按字节独立重算并与报告一致。

此外用后端同款 ``dpkt.pcapng.Reader`` 普通入口重读全文件，
核对字节与时间，并对完整记录做 dpkt 解码交叉验证。
"""
from __future__ import annotations

import hashlib
import json
import struct
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

import dpkt


# ---------------- 独立的 pcapng 块解析（与审计索引分开实现） ----------------

def _parse_options_standalone(buf: bytes, start: int, end: int, endian: str
                              ) -> Dict[int, bytes]:
    opts: Dict[int, bytes] = {}
    p = start
    while p + 4 <= end:
        code, length = struct.unpack_from(endian + "HH", buf, p)
        p += 4
        if code == 0:
            break
        opts[code] = buf[p:p + length]
        p += (length + 3) & ~3
    return opts


def standalone_parse(path: str | Path) -> Dict[str, Any]:
    """返回 ``{sha256, endian, interfaces: [...], records: [...]}``。"""
    blob = Path(path).read_bytes()
    sha = hashlib.sha256(blob).hexdigest()
    if blob[8:12] == b"\x4d\x3c\x2b\x1a":
        e = "<"
    elif blob[8:12] == b"\x1a\x2b\x3c\x4d":
        e = ">"
    else:
        raise ValueError("not a pcapng file: bad SHB byte-order magic")

    interfaces: List[Dict[str, Any]] = []
    records: List[Dict[str, Any]] = []
    pos = 0
    section = -1
    idb_count = 0
    idx = 0
    while pos + 8 <= len(blob):
        btype, blen = struct.unpack_from(e + "II", blob, pos)
        if blen < 12 or pos + blen > len(blob):
            break
        end = pos + blen
        if btype == 0x0A0D0D0A:  # SHB
            section += 1
            idb_count = 0
        elif btype == 1:  # IDB
            linktype, _res, snaplen = struct.unpack_from(e + "HHI", blob, pos + 8)
            opts = _parse_options_standalone(blob, pos + 16, end - 4, e)
            resol = 1e-6
            if 9 in opts and opts[9]:
                v = opts[9][0]
                resol = (2.0 ** -(v & 0x7F)) if (v & 0x80) else (10.0 ** -(v & 0x7F))
            name = opts.get(2, b"").rstrip(b"\x00").decode("utf-8", "replace") or None
            interfaces.append({"section": section, "id": idb_count, "linktype": linktype,
                              "snaplen": snaplen, "resolution": resol, "name": name})
            idb_count += 1
        elif btype == 6:  # EPB
            iface, hi, lo, caplen, pktlen = struct.unpack_from(e + "IIIII", blob, pos + 8)
            data_start = pos + 28
            data = blob[data_start:data_start + caplen]
            records.append({"index": idx, "section": section, "iface": iface,
                            "ticks": (hi << 32) | lo, "caplen": caplen,
                            "pktlen": pktlen, "data": data, "block_offset": pos})
            idx += 1
        elif btype == 2:  # 旧 PB
            iface, _drops, hi, lo, caplen, pktlen = struct.unpack_from(
                e + "HIIIII", blob, pos + 8)
            data_start = pos + 32
            data = blob[data_start:data_start + caplen]
            records.append({"index": idx, "section": section, "iface": iface,
                            "ticks": (hi << 32) | lo, "caplen": caplen,
                            "pktlen": pktlen, "data": data, "block_offset": pos})
            idx += 1
        pos = end
    iface_map = {(i["section"], i["id"]): i for i in interfaces}
    for rec in records:
        rec["interface_info"] = iface_map.get((rec["section"], rec["iface"]))
    return {"sha256": sha, "endian": e, "interfaces": interfaces, "records": records}


# ---------------- 独立的边界重算（顺序 struct 读取，规则与审计引擎对照） ----------------

def _u16(b: bytes, o: int) -> int:
    return int.from_bytes(b[o:o + 2], "big")


def recompute_boundary(data: bytes, linktype: int) -> Dict[str, Any]:
    """独立重算最终可读边界与各完整层结束偏移。"""
    proven_ends: Dict[str, int] = {}
    cut_layer: Optional[str] = None
    cut_offset: Optional[int] = None
    tuple_key: Optional[str] = None
    final_offset = 0

    if linktype == 1:  # Ethernet
        if len(data) < 14:
            cut_layer, cut_offset = "ethernet_fixed", len(data)
            return {"final_offset": 0, "proven_ends": proven_ends,
                    "cut_layer": cut_layer, "cut_offset": cut_offset, "tuple": None,
                    "chain_complete": False}
        etype = _u16(data, 12)
        l2_end = 14
        proven_ends["ethernet"] = l2_end
    elif linktype == 113:  # SLL
        if len(data) < 16:
            cut_layer, cut_offset = "linux_sll_fixed", len(data)
            return {"final_offset": 0, "proven_ends": proven_ends,
                    "cut_layer": cut_layer, "cut_offset": cut_offset, "tuple": None,
                    "chain_complete": False}
        etype = _u16(data, 14)
        l2_end = 16
        proven_ends["linux_sll"] = l2_end
    elif linktype in (12, 14):
        l2_end, etype = 0, 0x0800
    else:
        return {"final_offset": 0, "proven_ends": proven_ends,
                "cut_layer": None, "cut_offset": None, "tuple": None,
                "chain_complete": False, "unsupported_linktype": linktype}

    ip0 = l2_end
    if etype != 0x0800:
        final_offset = l2_end
        return {"final_offset": final_offset, "proven_ends": proven_ends,
                "cut_layer": None, "cut_offset": None, "tuple": None,
                "chain_complete": False}

    if len(data) - ip0 < 20:
        cut_layer, cut_offset = "ipv4_fixed", len(data)
        final_offset = l2_end
        return {"final_offset": final_offset, "proven_ends": proven_ends,
                "cut_layer": cut_layer, "cut_offset": cut_offset, "tuple": None,
                "chain_complete": False}

    vhl = data[ip0]
    ihl = (vhl & 0x0F) * 4
    proto = data[ip0 + 9]
    src = ".".join(str(x) for x in data[ip0 + 12:ip0 + 16])
    dst = ".".join(str(x) for x in data[ip0 + 16:ip0 + 20])
    ip_end = ip0 + ihl

    if len(data) < ip_end:
        cut_layer, cut_offset = "ipv4_options", len(data)
        final_offset = ip0 + 20  # IPv4 固定头结束
        return {"final_offset": final_offset, "proven_ends": proven_ends,
                "cut_layer": cut_layer, "cut_offset": cut_offset, "tuple": None,
                "chain_complete": False}

    proven_ends["ipv4"] = ip_end
    l4 = ip_end

    if proto == 6:  # TCP
        if len(data) - l4 < 20:
            cut_layer, cut_offset = "tcp_fixed", len(data)
            final_offset = ip_end
            return {"final_offset": final_offset, "proven_ends": proven_ends,
                    "cut_layer": cut_layer, "cut_offset": cut_offset, "tuple": None,
                    "chain_complete": False}
        sport, dport = _u16(data, l4), _u16(data, l4 + 2)
        off = (_u16(data, l4 + 12) >> 12) * 4
        tcp_end = l4 + off
        tuple_key = f"tcp:{src}:{sport}-{dst}:{dport}"
        if len(data) < tcp_end:
            cut_layer, cut_offset = "tcp_options", len(data)
            final_offset = l4 + 20
            return {"final_offset": final_offset, "proven_ends": proven_ends,
                    "cut_layer": cut_layer, "cut_offset": cut_offset,
                    "tuple": tuple_key, "chain_complete": False}
        proven_ends["tcp"] = tcp_end
        final_offset = tcp_end
        return {"final_offset": final_offset, "proven_ends": proven_ends,
                "cut_layer": None, "cut_offset": None, "tuple": tuple_key,
                "chain_complete": True}

    if proto == 17:  # UDP
        if len(data) - l4 < 8:
            cut_layer, cut_offset = "udp_fixed", len(data)
            final_offset = ip_end
            return {"final_offset": final_offset, "proven_ends": proven_ends,
                    "cut_layer": cut_layer, "cut_offset": cut_offset, "tuple": None,
                    "chain_complete": False}
        sport, dport = _u16(data, l4), _u16(data, l4 + 2)
        proven_ends["udp"] = l4 + 8
        return {"final_offset": l4 + 8, "proven_ends": proven_ends,
                "cut_layer": None, "cut_offset": None,
                "tuple": f"udp:{src}:{sport}-{dst}:{dport}", "chain_complete": True}

    final_offset = ip_end
    return {"final_offset": final_offset, "proven_ends": proven_ends,
            "cut_layer": None, "cut_offset": None, "tuple": None,
            "chain_complete": False}


def _dpkt_reread(path: str | Path) -> List[Tuple[float, bytes]]:
    with open(path, "rb") as fh:
        reader = dpkt.pcapng.Reader(fh)
        return list(reader)


def verify_report(capture_path: str | Path, report_path: str | Path) -> Dict[str, Any]:
    """核对报告与原始捕获，返回结构化验证结果（``ok=True`` 表示全部一致）。"""
    capture_path = Path(capture_path)
    report_path = Path(report_path)
    report = json.loads(report_path.read_text(encoding="utf-8"))
    raw = standalone_parse(capture_path)

    checks: List[Dict[str, Any]] = []
    record_results: List[Dict[str, Any]] = []
    errors: List[str] = []

    def add_check(name: str, ok: bool, detail: str, record_index: Optional[int] = None) -> None:
        checks.append({"name": name, "record_index": record_index, "ok": bool(ok),
                       "detail": detail})

    add_check("capture_sha256", raw["sha256"] == report["capture"]["sha256"],
              f"raw={raw['sha256']} report={report['capture']['sha256']}")

    # dpkt 普通读取入口重读
    dpkt_packets: List[Tuple[float, bytes]] = []
    dpkt_error = None
    try:
        dpkt_packets = _dpkt_reread(capture_path)
    except Exception as exc:  # pragma: no cover
        dpkt_error = f"{type(exc).__name__}: {exc}"
        errors.append(f"dpkt.Reader 重读失败: {dpkt_error}")
    add_check("dpkt_reader_record_count",
              dpkt_error is None and len(dpkt_packets) == len(raw["records"]),
              f"dpkt={len(dpkt_packets)} raw={len(raw['records'])} error={dpkt_error}")

    report_records = {r["record_index"]: r for r in report["records"]}
    passed = 0

    for raw_rec in raw["records"]:
        idx = raw_rec["index"]
        rep = report_records.get(idx)
        mismatches: List[str] = []
        if rep is None:
            mismatches.append("报告缺少该记录")
            record_results.append({"record_index": idx, "ok": False, "mismatches": mismatches})
            continue

        iface_info = raw_rec["interface_info"] or {}
        # 1) 时间重算
        resol = iface_info.get("resolution", 1e-6)
        recomputed_epoch = raw_rec["ticks"] * resol
        rep_ticks = rep["timestamp"]["ticks"]
        rep_epoch = rep["timestamp"]["epoch_seconds"]
        time_ok = (rep_ticks == raw_rec["ticks"]
                   and abs(rep_epoch - recomputed_epoch) < 1e-9)
        if not time_ok:
            mismatches.append(f"时间不一致 raw_ticks={raw_rec['ticks']} "
                              f"recomputed={recomputed_epoch:.6f} report={rep_epoch}")

        # 2) 接口重算
        iface_ok = (rep["interface"]["interface_id"] == raw_rec["iface"]
                    and rep["interface"]["linktype"] == iface_info.get("linktype")
                    and rep["interface"]["snaplen"] == iface_info.get("snaplen"))
        if not iface_ok:
            mismatches.append(
                f"接口不一致 raw_iface={raw_rec['iface']} "
                f"linktype={iface_info.get('linktype')} snaplen={iface_info.get('snaplen')} "
                f"report=#{rep['interface']['interface_id']} "
                f"lt={rep['interface']['linktype']} snap={rep['interface']['snaplen']}")

        # 3) 长度字段与字节哈希
        lengths_ok = (rep["lengths"]["captured_len"] == raw_rec["caplen"]
                      and rep["lengths"]["declared_wire_len"] == raw_rec["pktlen"]
                      and rep["lengths"]["bytes_present_in_block"] == len(raw_rec["data"]))
        if not lengths_ok:
            mismatches.append("长度字段不一致")
        data_sha = hashlib.sha256(raw_rec["data"]).hexdigest()
        # 报告不直接存字节哈希；这里用 dpkt 重读字节做旁证
        dpkt_byte_ok = True
        dpkt_ts_ok = True
        if idx < len(dpkt_packets):
            dpkt_ts, dpkt_data = dpkt_packets[idx]
            dpkt_byte_ok = dpkt_data == raw_rec["data"]
            dpkt_ts_ok = abs(dpkt_ts - recomputed_epoch) < 1e-6
            if not dpkt_byte_ok:
                mismatches.append("dpkt 重读字节与独立块解析不一致")
            if not dpkt_ts_ok:
                mismatches.append(f"dpkt 时间 {dpkt_ts} 与重算 {recomputed_epoch} 不一致")

        # 4) 边界独立重算
        linktype = iface_info.get("linktype", -1)
        recomputed = recompute_boundary(raw_rec["data"], linktype)
        rep_final = rep["final_readable_boundary"]["offset"]
        boundary_ok = rep_final == recomputed["final_offset"]
        if not boundary_ok:
            mismatches.append(
                f"最终边界不一致 recompute={recomputed['final_offset']} report={rep_final}")
        # 完整层边界逐一核对
        rep_ends = {b["layer"]: b["proven_header_end"]
                    for b in rep["boundaries"] if b["status"] == "complete"}
        for layer, end in recomputed["proven_ends"].items():
            if rep_ends.get(layer) != end:
                boundary_ok = False
                mismatches.append(
                    f"层边界 {layer} 不一致 recompute={end} report={rep_ends.get(layer)}")
        # 截取层/位置核对
        rep_cut_layer = (rep.get("cut") or {}).get("cut_layer")
        rep_cut_offset = (rep.get("cut") or {}).get("cut_offset")
        if recomputed["cut_layer"] is not None:
            if rep_cut_layer != recomputed["cut_layer"] or rep_cut_offset != recomputed["cut_offset"]:
                boundary_ok = False
                mismatches.append(
                    f"截取点不一致 recompute=({recomputed['cut_layer']},{recomputed['cut_offset']}) "
                    f"report=({rep_cut_layer},{rep_cut_offset})")
        # 连接五元组核对
        rep_tuple = (rep.get("connection") or {}).get("tuple")
        if recomputed["tuple"] is not None and rep_tuple != recomputed["tuple"]:
            boundary_ok = False
            mismatches.append(f"连接元组不一致 recompute={recomputed['tuple']} report={rep_tuple}")

        # 5) 纳入统计判定的独立规则
        independent_eligible = recomputed["chain_complete"]
        if rep["eligibility"]["include_in_header_expansion_stats"] != independent_eligible:
            # 第三类“仅声明更长”样本：链完整且报告也应判 eligible，规则一致
            mismatches.append(
                f"纳入判定不一致 independent={independent_eligible} "
                f"report={rep['eligibility']['include_in_header_expansion_stats']}")

        record_ok = not mismatches and time_ok and iface_ok and lengths_ok and boundary_ok
        if record_ok:
            passed += 1
        record_results.append({
            "record_index": idx,
            "ok": record_ok,
            "timestamp_utc": rep["timestamp"]["utc"],
            "interface_id": raw_rec["iface"],
            "linktype": linktype,
            "caplen": raw_rec["caplen"],
            "pkt_len": raw_rec["pktlen"],
            "data_sha256": data_sha,
            "recomputed_final_boundary": recomputed["final_offset"],
            "recomputed_cut": (recomputed["cut_layer"], recomputed["cut_offset"]),
            "dpkt_byte_match": dpkt_byte_ok,
            "dpkt_timestamp_match": dpkt_ts_ok,
            "mismatches": mismatches,
        })
        add_check(f"record#{idx}_recompute", record_ok,
                  "全部一致" if record_ok else "; ".join(mismatches), record_index=idx)

    ok = passed == len(raw["records"]) and not errors
    result = {
        "schema": "header-length-verify/1",
        "capture": str(capture_path),
        "report": str(report_path),
        "capture_sha256": raw["sha256"],
        "ok": ok,
        "summary": {"records_total": len(raw["records"]), "records_verified": passed,
                    "records_failed": len(raw["records"]) - passed},
        "checks": checks,
        "record_results": record_results,
        "errors": errors,
    }
    return result


def main(argv: Optional[List[str]] = None) -> int:
    import argparse
    parser = argparse.ArgumentParser(description="独立重算并核对头部长度报告")
    parser.add_argument("capture", help="原始 pcapng 路径")
    parser.add_argument("report", help="audit 生成的 JSON 报告路径")
    parser.add_argument("-o", "--output", help="验证结果 JSON 输出路径")
    args = parser.parse_args(argv)
    result = verify_report(args.capture, args.report)
    text = json.dumps(result, ensure_ascii=False, indent=2)
    if args.output:
        Path(args.output).write_text(text + "\n", encoding="utf-8")
    print(f"verify {Path(args.capture).name}: ok={result['ok']} "
          f"{result['summary']['records_verified']}/{result['summary']['records_total']} 记录通过")
    for rr in result["record_results"]:
        flag = "PASS" if rr["ok"] else "FAIL"
        print(f"  #{rr['record_index']} {flag} ts={rr['timestamp_utc']} "
              f"iface={rr['interface_id']} lt={rr['linktype']} "
              f"cap={rr['caplen']}/{rr['pkt_len']} boundary={rr['recomputed_final_boundary']}")
        for mismatch in rr["mismatches"]:
            print(f"      - {mismatch}")
    return 0 if result["ok"] else 1


if __name__ == "__main__":
    import sys
    raise SystemExit(main(sys.argv[1:]))
