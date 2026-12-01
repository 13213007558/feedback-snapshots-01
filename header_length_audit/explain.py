"""把块索引与边界走查结果整理成按记录的长度解释报告。

输出 JSON 面向分析后端消费：每条记录给出
``lengths``（接口上限/实捕/声明三证）、``boundaries``（逐层边界证据）、
``truncation``（截取位置）、``provable`` / ``undeterminable``（文字结论）
以及 ``eligibility``（是否可纳入头部展开统计及可用的头部长度）。
"""
from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional

import dpkt

from .boundaries import BoundaryTrace, LayerBoundary, trace_boundaries, ipv4_str
from .pcapng_index import CaptureIndex, Interface, Record, linktype_name, read_capture

SCHEMA = "header-length-audit/1"

# EPB 注释中 case=<tag> 与受控样本场景的对应（仅作提示，分类以字节证据为准）
SCENARIO_TAGS: Dict[str, Dict[str, str]] = {
    "full": {"id": "complete", "label_zh": "完整样本（长度三证一致）"},
    "trunc_ip_options": {
        "id": "truncated_in_variable_header",
        "label_zh": "截在可变长头部中（IPv4 选项区内）",
    },
    "length_declaration_only": {
        "id": "length_metadata_only",
        "label_zh": "仅采集/声明长度口径不同（字节完整，线上声明更长）",
    },
    "trunc_tcp_options": {
        "id": "truncated_in_variable_header",
        "label_zh": "截在可变长头部中（TCP 选项区内）",
    },
    "trunc_tcp_fixed": {
        "id": "truncated_fixed_header",
        "label_zh": "截在传输层固定头部中",
    },
}

CLASSIFICATION_LABELS = {
    "complete": "完整且长度一致",
    "truncated_header": "捕获字节在头部内截断",
    "declared_wire_longer": "字节覆盖全部头部，仅线上声明长度更大",
    "block_inconsistent": "块结构与长度字段不一致",
    "boundary_unresolved": "边界无法完整判定",
}


def _utc_iso(epoch: float) -> str:
    return datetime.fromtimestamp(epoch, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def _scenario_hint(comment: Optional[str]) -> Optional[Dict[str, str]]:
    if not comment:
        return None
    for token in comment.replace(";", "\n").splitlines():
        token = token.strip()
        if token.startswith("case="):
            tag = token.split("=", 1)[1].strip()
            mapped = SCENARIO_TAGS.get(tag)
            if mapped:
                return {"tag": tag, **mapped}
            return {"tag": tag, "id": "unknown", "label_zh": tag}
    return None


def _layer_to_dict(layer: LayerBoundary) -> Dict[str, Any]:
    data: Dict[str, Any] = {
        "layer": layer.layer,
        "start": layer.start,
        "fixed_header_len": layer.fixed_header_len,
        "declared_header_len": layer.declared_header_len,
        "declared_header_end": layer.declared_header_end,
        "proven_header_end": layer.proven_header_end,
        "status": layer.status,
        "fields": layer.fields,
        "note": layer.note,
    }
    if layer.option_truncation is not None:
        ot = layer.option_truncation
        data["option_region"] = {
            "region": ot.region,
            "declared_option_bytes": ot.declared_option_bytes,
            "available_option_bytes": ot.available_option_bytes,
            "missing_option_bytes": ot.missing_option_bytes,
            "partial_option": ot.partial_option,
            "parsed_options": ot.parsed_options,
        }
    return data


def _dpkt_crosscheck(rec: Record, linktype: int) -> Dict[str, Any]:
    """用后端同款 dpkt 普通解码入口做对照（dpkt 对短缓冲是宽容切片）。"""
    result: Dict[str, Any] = {"dpkt_version": getattr(dpkt, "__version__", "?")}
    try:
        data = rec.data
        if linktype == 1:
            eth = dpkt.ethernet.Ethernet(data)
            result["link_layer"] = "dpkt.ethernet.Ethernet"
            result["ethertype"] = f"0x{eth.type:04x}"
            inner = eth.data
        elif linktype == 113:
            sll = dpkt.sll.SLL(data)
            result["link_layer"] = "dpkt.sll.SLL"
            result["ethertype"] = f"0x{sll.ethtype:04x}"
            inner = sll.data
        elif linktype in (12, 14):
            inner = dpkt.ip.IP(data)
            result["link_layer"] = "dpkt.ip.IP(raw)"
        else:
            result["decoded"] = False
            result["note"] = f"dpkt 对照跳过：链路类型 DLT_{linktype}"
            return result

        if isinstance(inner, dpkt.ip.IP):
            ip = inner
            result["ipv4"] = {
                "ihl_bytes": (ip._v_hl & 0x0F) * 4,
                "total_length_field": ip.len,
                "protocol": ip.p,
                "src": ipv4_str(ip.src) if len(ip.src) == 4 else ip.src.hex(),
                "dst": ipv4_str(ip.dst) if len(ip.dst) == 4 else ip.dst.hex(),
                "option_bytes_seen_by_dpkt": len(ip.opts or b""),
            }
            l4 = getattr(ip, "tcp", None) or getattr(ip, "udp", None)
            if isinstance(l4, dpkt.tcp.TCP):
                result["tcp"] = {
                    "header_bytes": (l4._off_flags >> 12) * 4,
                    "sport": l4.sport, "dport": l4.dport,
                    "option_bytes_seen_by_dpkt": len(l4.opts or b""),
                }
            elif isinstance(l4, dpkt.udp.UDP):
                result["udp"] = {"sport": l4.sport, "dport": l4.dport,
                                 "length_field": l4.len}
        result["decoded"] = True
    except Exception as exc:  # dpkt 对严重越界会抛 NeedData/UnpackError
        result["decoded"] = False
        result["error"] = f"{type(exc).__name__}: {exc}"
    return result


def _build_provable_and_unknown(trace: BoundaryTrace, rec: Record,
                                iface: Optional[Interface]) -> tuple[List[str], List[str]]:
    provable: List[str] = []
    unknown: List[str] = []

    if iface is not None:
        provable.append(
            f"接口证据：记录属于接口 #{iface.interface_id}（section {iface.section_index}），"
            f"链路类型 {iface.linktype}={iface.linktype_name}，"
            f"IDB 采集上限 snaplen={iface.snaplen} 字节"
            + (f"，接口名 {iface.name!r}" if iface.name else ""))
    provable.append(
        f"长度三证：EPB captured_len={rec.caplen}，块内实存字节={len(rec.data)}，"
        f"EPB packet_len（线上声明）={rec.pkt_len}")
    epoch = rec.ts_epoch(iface)
    provable.append(
        f"时间证据：时间戳滴答={rec.ts_ticks}，分辨率={iface.ts_resolution if iface else 1e-6:g} "
        f"秒/滴答，UTC={_utc_iso(epoch)}")

    for layer in trace.layers:
        if layer.status == "complete":
            fields = ", ".join(f"{k}={v}" for k, v in layer.fields.items()
                               if k not in ("src", "dst", "protocol"))
            provable.append(
                f"已证明边界：{layer.layer} 头部覆盖记录偏移 [{layer.start}, "
                f"{layer.proven_header_end})，共 {layer.proven_header_end - layer.start} 字节，"
                f"长度字段自洽（{fields}）")
        elif layer.status == "truncated_in_options":
            provable.append(
                f"已证明边界：{layer.layer} 固定头 {layer.fixed_header_len} 字节完整，"
                f"即偏移 [{layer.start}, {layer.proven_header_end}) 可可靠读出；"
                f"其可变长选项区从偏移 {layer.proven_header_end} 开始")
            ot = layer.option_truncation
            if ot is not None and ot.partial_option:
                po = ot.partial_option
                provable.append(
                    f"截取点定位：选项流在 {po.get('name')} 选项内中断"
                    f"（该选项声明长度 {po.get('declared_length')}，"
                    f"仅见到 {po.get('available_bytes')} 字节）")
        elif layer.status == "truncated_fixed":
            provable.append(
                f"已证明边界：{layer.layer} 仅能读到偏移 {layer.start} 起的 "
                f"{layer.proven_header_end - layer.start} 字节，固定头本身未读完")

    if trace.cut_offset is not None:
        detail = trace.cut_detail or {}
        provable.append(
            f"截取位置：记录字节在偏移 {trace.cut_offset} 处结束（cut_layer={trace.cut_layer}）；"
            f"相对截断层起点偏移 {detail.get('offset_in_layer', trace.cut_offset)} 字节")
        missing_hdr = detail.get("bytes_missing_to_complete_" +
                                 ("ip_header" if trace.cut_layer == "ipv4_options"
                                  else "tcp_header"))
        if missing_hdr and trace.cut_layer == "ipv4_options":
            unknown.append(
                f"IPv4 可变长头部按 IHL 声明应结束于记录偏移 "
                f"{detail.get('declared_ip_header_end')}，捕获在偏移 {trace.cut_offset} 结束，"
                f"尚缺 {missing_hdr} 字节；缺失的 IPv4 选项字节（含被截断选项的尾部）"
                "无法从现有字节确认")
        elif missing_hdr and trace.cut_layer == "tcp_options":
            unknown.append(
                f"TCP 可变长头部按 data offset 声明应结束于记录偏移 "
                f"{detail.get('declared_tcp_header_end')}，捕获在偏移 {trace.cut_offset} 结束，"
                f"尚缺 {missing_hdr} 字节；缺失的 TCP 选项字节无法从现有字节确认")
        elif missing_hdr:
            unknown.append(
                f"完成当前 {trace.cut_layer} 所声明头部还缺 {missing_hdr} 字节，"
                "缺失的头部字节无法从现有字节确认")
        next_start = detail.get("next_layer_start")
        if next_start is not None:
            unknown.append(
                f"上层头部（TCP/UDP）声明起点为记录偏移 {next_start}，已超出捕获长度 "
                f"{trace.cut_offset}：传输层端口、数据偏移/选项长度及载荷均无法可靠读出")
        declared_missing = max(0, rec.pkt_len - rec.caplen)
        if declared_missing > 0:
            unknown.append(
                f"记录 packet_len 声明线上 {rec.pkt_len} 字节而 captured_len={rec.caplen}，"
                f"截点之后另有 {declared_missing} 个声明字节不在块内，其内容（含被截头部/载荷）"
                "不能用协议猜测补全")
        elif rec.pkt_len == rec.caplen and trace.cut_layer:
            unknown.append(
                "该记录的 captured_len 与 packet_len 相同（像直接按截断缓冲写出），"
                "文件本身未保留原始线上长度，截断前应有多少字节只能依据协议长度字段推断")
    else:
        extra = max(0, rec.pkt_len - rec.caplen)
        if extra > 0:
            unknown.append(
                f"packet_len 比 captured_len 多声明 {extra} 个线上字节；这些尾部字节不在捕获块中，"
                "其内容（填充/FCS/额外载荷或长度元数据误差）无法判断；"
                "但全部已支持的头部边界均由现有字节完整证明")

    for warning in trace.warnings:
        unknown.append(warning)

    if trace.connection is None and not trace.cut_layer:
        unknown.append("未能从字节中还原 TCP/UDP 连接五元组，连接级头部比对无法归属该记录")

    return provable, unknown


def explain_record(rec: Record, iface: Optional[Interface]) -> Dict[str, Any]:
    """生成单条记录的长度解释字典。"""
    linktype = iface.linktype if iface is not None else -1
    trace = trace_boundaries(rec.data, linktype)

    caplen = rec.caplen
    pkt_len = rec.pkt_len
    present = len(rec.data)
    snaplen = iface.snaplen if iface is not None else None

    if caplen == pkt_len:
        cap_pkt_relation = "equal"
    elif caplen < pkt_len:
        cap_pkt_relation = "captured_shorter_than_declared_wire"
    else:
        cap_pkt_relation = "captured_longer_than_declared_wire_invalid"

    if snaplen is None:
        cap_snap_relation = "interface_unknown"
    elif caplen == snaplen:
        cap_snap_relation = "equals_interface_snaplen"
    elif caplen < snaplen:
        cap_snap_relation = "within_interface_snaplen"
    else:
        cap_snap_relation = "exceeds_interface_snaplen"

    truncated = any(layer.status.startswith("truncated") for layer in trace.layers)
    chain_layers = [l for l in trace.layers
                    if l.layer in ("ethernet", "linux_sll", "loopback", "ipv4", "tcp", "udp")]
    chain_complete = bool(trace.connection) and bool(chain_layers) and all(
        layer.status == "complete" for layer in chain_layers)

    if rec.data_truncated_by_file or present < caplen:
        classification = "block_inconsistent"
    elif truncated:
        classification = "truncated_header"
    elif pkt_len > caplen:
        classification = "declared_wire_longer"
    elif chain_complete:
        classification = "complete"
    else:
        classification = "boundary_unresolved"

    scenario = _scenario_hint(rec.comment)

    # 可信任的头部长度：只有该层完整证明时才给出确定值
    header_lengths: Dict[str, int] = {}
    for layer in trace.layers:
        if layer.status == "complete" and layer.declared_header_len is not None:
            if layer.layer in ("ethernet", "linux_sll", "loopback"):
                header_lengths["l2_header_bytes"] = layer.declared_header_len
            elif layer.layer == "ipv4":
                header_lengths["ipv4_header_bytes"] = layer.declared_header_len
                header_lengths["ipv4_ihl"] = layer.fields.get("ihl_nibble")
            elif layer.layer == "tcp":
                header_lengths["tcp_header_bytes"] = layer.declared_header_len
                header_lengths["tcp_data_offset_words"] = layer.fields.get("data_offset_nibble")
            elif layer.layer == "udp":
                header_lengths["udp_header_bytes"] = layer.declared_header_len

    provable, unknown = _build_provable_and_unknown(trace, rec, iface)

    # 纳入“头部展开统计”的判定
    if classification == "complete":
        eligible = True
        tier = "all_headers_proven"
        reasons = ["链路/网络/传输层头部（含可变长选项）的完整声明范围均在捕获字节内，"
                   "边界与长度字段互相印证"]
    elif classification == "declared_wire_longer" and chain_complete:
        eligible = True
        tier = "headers_proven_declared_tail_unverified"
        reasons = ["全部头部边界由现有字节完整证明，头部长度可纳入展开统计；"
                   f"但 packet_len 多出的 {pkt_len - caplen} 个声明尾部字节不可验证，"
                   "总帧长/载荷长度类统计不得使用 packet_len"]
    elif classification == "truncated_header":
        eligible = False
        tier = "excluded"
        reasons = ["存在头部截断：可变长头部的声明结束位置超出实际捕获字节，"
                   "或上层固定头未读完，头部长度无法从现有字节可靠证明"]
        proven_only = [f"{k}={v}" for k, v in header_lengths.items()]
        if proven_only:
            reasons.append("仅以下已完整证明的长度可单独使用：" + ", ".join(proven_only))
    elif classification == "block_inconsistent":
        eligible = False
        tier = "excluded"
        reasons = ["EPB 声明 caplen 与块内实际字节不一致，记录结构不可信"]
    else:
        eligible = False
        tier = "excluded"
        reasons = ["协议链边界未完整判定，缺少可复核的头部结束位置"]

    dpkt_view = _dpkt_crosscheck(rec, linktype)
    if classification == "truncated_header" and dpkt_view.get("decoded"):
        dpkt_view["strict_warning"] = (
            "dpkt 普通解码按长度字段切片、对短缓冲宽容，未自行报告字节缺失；"
            "是否截断必须以本报告的逐边界字节检查为准")

    epoch = rec.ts_epoch(iface)
    result: Dict[str, Any] = {
        "record_index": rec.record_index,
        "block_type": rec.block_type,
        "block_offset": rec.block_offset,
        "block_length": rec.block_length,
        "timestamp": {
            "ticks": rec.ts_ticks,
            "resolution_seconds": iface.ts_resolution if iface else 1e-6,
            "offset_seconds": iface.ts_offset_seconds if iface else 0,
            "epoch_seconds": epoch,
            "utc": _utc_iso(epoch),
        },
        "interface": {
            "section_index": rec.section_index,
            "interface_id": rec.interface_id,
            "linktype": linktype if iface else None,
            "linktype_name": iface.linktype_name if iface else None,
            "snaplen": snaplen,
            "name": iface.name if iface else None,
            "description": iface.description if iface else None,
            "block_offset": iface.block_offset if iface else None,
        },
        "lengths": {
            "captured_len": caplen,
            "bytes_present_in_block": present,
            "declared_wire_len": pkt_len,
            "interface_snaplen": snaplen,
            "caplen_vs_declared_wire": cap_pkt_relation,
            "caplen_vs_interface_snaplen": cap_snap_relation,
            "declared_extra_octets_beyond_capture": max(0, pkt_len - caplen),
        },
        "scenario_hint": scenario,
        "classification": classification,
        "classification_label_zh": CLASSIFICATION_LABELS[classification],
        "connection": trace.connection,
        "boundaries": [_layer_to_dict(layer) for layer in trace.layers],
        "final_readable_boundary": {
            "offset": trace.final_proven_offset,
            "meaning": _final_boundary_meaning(trace),
        },
        "cut": (trace.cut_detail | {"cut_offset": trace.cut_offset,
                                    "cut_layer": trace.cut_layer}) if trace.cut_detail else None,
        "header_lengths_proven": header_lengths,
        "provable": provable,
        "undeterminable": unknown,
        "eligibility": {
            "include_in_header_expansion_stats": eligible,
            "tier": tier,
            "reasons": reasons,
        },
        "dpkt_crosscheck": dpkt_view,
        "epb_comment": rec.comment,
    }
    return result


def _final_boundary_meaning(trace: BoundaryTrace) -> str:
    if not trace.layers:
        return "无任何可证明的协议边界"
    deepest = trace.layers[-1]
    if deepest.status == "complete":
        return (f"最深处完整证明的头部边界为 {deepest.layer} 结束于偏移 "
                f"{trace.final_proven_offset}（其后为同层载荷或记录结束）")
    if deepest.status == "truncated_in_options":
        return (f"最深可可靠读出的边界是 {deepest.layer} 固定头结束于偏移 "
                f"{trace.final_proven_offset}；可变长选项及更上层不可证明")
    return (f"记录在 {deepest.layer} 固定头部内截断，最后可读偏移为 "
            f"{trace.final_proven_offset}")


def interface_to_dict(iface: Interface) -> Dict[str, Any]:
    return {
        "section_index": iface.section_index,
        "interface_id": iface.interface_id,
        "linktype": iface.linktype,
        "linktype_name": iface.linktype_name,
        "snaplen": iface.snaplen,
        "timestamp_resolution_seconds": iface.ts_resolution,
        "timestamp_offset_seconds": iface.ts_offset_seconds,
        "name": iface.name,
        "description": iface.description,
        "comment": iface.comment,
        "block_offset": iface.block_offset,
    }


def audit_file(path: str | Path) -> Dict[str, Any]:
    """审计一个 pcapng 文件，返回完整报告字典。"""
    index = read_capture(path)
    iface_map = index.interface_map()
    records = [
        explain_record(rec, iface_map.get((rec.section_index, rec.interface_id)))
        for rec in index.records
    ]

    classification_counts: Dict[str, int] = {}
    eligible = 0
    scenario_counts: Dict[str, int] = {}
    excluded: List[int] = []
    for rec in records:
        classification_counts[rec["classification"]] = classification_counts.get(
            rec["classification"], 0) + 1
        hint = rec.get("scenario_hint")
        if hint:
            scenario_counts[hint["id"]] = scenario_counts.get(hint["id"], 0) + 1
        if rec["eligibility"]["include_in_header_expansion_stats"]:
            eligible += 1
        else:
            excluded.append(rec["record_index"])

    return {
        "schema": SCHEMA,
        "tool": "header_length_audit",
        "generated_at_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ"),
        "dpkt_version": getattr(dpkt, "__version__", "?"),
        "capture": {
            "path": str(path),
            "sha256": index.sha256,
            "size_bytes": index.size_bytes,
            "endian": "little" if index.endian == "<" else "big",
            "section_count": index.section_count,
            "parse_warnings": index.warnings,
        },
        "interfaces": [interface_to_dict(i) for i in index.interfaces],
        "records": records,
        "summary": {
            "records_total": len(records),
            "records_eligible_for_header_stats": eligible,
            "records_excluded": excluded,
            "classification_counts": classification_counts,
            "scenario_counts": scenario_counts,
        },
    }


def build_connection_compare(reports: List[Dict[str, Any]]) -> Dict[str, Any]:
    """汇总多份报告中相同连接的头部长度观测，服务两段流量对照。"""
    observations: List[Dict[str, Any]] = []
    for report in reports:
        capture_path = report["capture"]["path"]
        link_label = Path(capture_path).name
        for rec in report["records"]:
            conn = rec.get("connection")
            if not conn:
                continue
            observations.append({
                "capture": link_label,
                "capture_path": capture_path,
                "record_index": rec["record_index"],
                "scenario": (rec.get("scenario_hint") or {}).get("tag"),
                "classification": rec["classification"],
                "eligible": rec["eligibility"]["include_in_header_expansion_stats"],
                "tuple": conn["tuple"],
                "protocol": conn["protocol"],
                "l2_header_bytes": rec["header_lengths_proven"].get("l2_header_bytes"),
                "ipv4_header_bytes": rec["header_lengths_proven"].get("ipv4_header_bytes"),
                "l4_header_bytes": (rec["header_lengths_proven"].get("tcp_header_bytes")
                                    or rec["header_lengths_proven"].get("udp_header_bytes")),
                "final_readable_boundary": rec["final_readable_boundary"]["offset"],
            })

    grouped: Dict[str, List[Dict[str, Any]]] = {}
    for obs in observations:
        grouped.setdefault(obs["tuple"], []).append(obs)

    connections = []
    for tuple_key, obs_list in sorted(grouped.items()):
        captures = sorted({o["capture"] for o in obs_list})
        eligible_obs = [o for o in obs_list if o["eligible"]]
        inner_matches = True
        inner_lengths = {
            "ipv4": sorted({o["ipv4_header_bytes"] for o in eligible_obs
                            if o["ipv4_header_bytes"] is not None}),
            "l4": sorted({o["l4_header_bytes"] for o in eligible_obs
                          if o["l4_header_bytes"] is not None}),
            "l2": sorted({o["l2_header_bytes"] for o in eligible_obs
                          if o["l2_header_bytes"] is not None}),
        }
        if len(inner_lengths["ipv4"]) > 1 or len(inner_lengths["l4"]) > 1:
            inner_matches = False

        # 每个捕获段（流量文件）内，仅用 eligible 记录归纳规范头部长度
        by_capture: Dict[str, Any] = {}
        for capture in captures:
            cap_obs = [o for o in eligible_obs if o["capture"] == capture]
            cap_lengths = {}
            within_consistent = True
            for key in ("l2_header_bytes", "ipv4_header_bytes", "l4_header_bytes"):
                values = sorted({o[key] for o in cap_obs if o[key] is not None})
                if len(values) > 1:
                    within_consistent = False
                cap_lengths[key] = values[0] if len(values) == 1 else (values or None)
            by_capture[capture] = {
                "l2_header_bytes": cap_lengths.get("l2_header_bytes"),
                "ipv4_header_bytes": cap_lengths.get("ipv4_header_bytes"),
                "l4_header_bytes": cap_lengths.get("l4_header_bytes"),
                "source_record_indices": [o["record_index"] for o in cap_obs],
                "lengths_consistent_within_capture": within_consistent,
            }

        cap_maps = list(by_capture.values())
        l3_values = {c["ipv4_header_bytes"] for c in cap_maps if c["ipv4_header_bytes"] is not None}
        l4_values = {c["l4_header_bytes"] for c in cap_maps if c["l4_header_bytes"] is not None}
        l2_values = {c["l2_header_bytes"] for c in cap_maps if c["l2_header_bytes"] is not None}
        cross_comparison = {
            "inner_ipv4_header_match_across_segments": len(l3_values) <= 1,
            "inner_l4_header_match_across_segments": len(l4_values) <= 1,
            "l2_header_differs_due_to_link_encapsulation": len(l2_values) > 1,
            "usable_for_header_expansion_stats": (
                bool(eligible_obs) and inner_matches
                and all(c["lengths_consistent_within_capture"] for c in by_capture.values())),
            "conclusion_zh": (
                "同一连接的内层 IPv4/TCP 头部长度在各捕获段一致，可纳入头部展开比较；"
                "L2 头长差异来自链路封装（Ethernet 14 / Linux SLL 16），比较时需分层处理"
                if len(captures) > 1 and inner_matches
                else "存在头部长度不可比或段内不一致的记录，需按记录解释逐条排除后再比较"),
        }

        connections.append({
            "tuple": tuple_key,
            "protocol": obs_list[0]["protocol"],
            "captures": captures,
            "cross_link_control": len(captures) > 1,
            "observations": obs_list,
            "eligible_observation_count": len(eligible_obs),
            "header_length_by_capture": by_capture,
            "cross_segment_header_comparison": cross_comparison,
            "proven_header_lengths": inner_lengths,
            "inner_header_length_consistent_across_links": inner_matches,
            "note": ("同一内层连接在不同链路封装下：L2 头长随链路类型变化"
                     "（Ethernet=14 / Linux SLL=16），IPv4/TCP 头长应一致；"
                     "统计只采用 eligible=true 的记录") if len(captures) > 1 else None,
        })

    return {
        "schema": "header-length-connection-compare/1",
        "generated_at_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ"),
        "report_count": len(reports),
        "connections": connections,
    }


def render_markdown(report: Dict[str, Any]) -> str:
    """把单份报告渲染成中文 Markdown，便于人工复核。"""
    cap = report["capture"]
    lines: List[str] = []
    lines.append(f"# 头部长度按记录解释 — `{Path(cap['path']).name}`")
    lines.append("")
    lines.append(f"- 工具：`header_length_audit`（dpkt {report.get('dpkt_version')}）")
    lines.append(f"- 文件 SHA-256：`{cap['sha256']}`")
    lines.append(f"- 大小：{cap['size_bytes']} 字节；字节序：{cap['endian']}；节数：{cap['section_count']}")
    if cap.get("parse_warnings"):
        lines.append(f"- 解析告警：{'; '.join(cap['parse_warnings'])}")
    lines.append("")
    lines.append("## 接口")
    lines.append("")
    lines.append("| 节 | 接口# | linktype | 名称 | snaplen | 时间分辨率 |")
    lines.append("| --- | --- | --- | --- | --- | --- |")
    for iface in report["interfaces"]:
        lines.append(
            f"| {iface['section_index']} | {iface['interface_id']} | "
            f"{iface['linktype']} {iface['linktype_name']} | {iface['name'] or ''} | "
            f"{iface['snaplen']} | {iface['timestamp_resolution_seconds']:g} s/tick |")
    lines.append("")
    lines.append("## 记录结论")
    lines.append("")
    lines.append("| # | UTC 时间 | 接口 | caplen | pkt_len | 分类 | 最终可读边界 | 纳入统计 |")
    lines.append("| --- | --- | --- | --- | --- | --- | --- | --- |")
    for rec in report["records"]:
        lines.append(
            f"| {rec['record_index']} | {rec['timestamp']['utc']} | "
            f"#{rec['interface']['interface_id']} ({rec['interface']['linktype']}) | "
            f"{rec['lengths']['captured_len']} | {rec['lengths']['declared_wire_len']} | "
            f"{rec['classification_label_zh']} | "
            f"{rec['final_readable_boundary']['offset']} | "
            f"{'是' if rec['eligibility']['include_in_header_expansion_stats'] else '否'} |")
    lines.append("")
    for rec in report["records"]:
        lines.append(f"## 记录 #{rec['record_index']} — {rec['classification_label_zh']}")
        lines.append("")
        hint = rec.get("scenario_hint")
        if hint:
            lines.append(f"- 受控样本标签：`{hint['tag']}`（{hint['label_zh']}）")
        conn = rec.get("connection")
        if conn:
            lines.append(f"- 连接：`{conn['tuple']}`")
        lines.append(f"- 时间：{rec['timestamp']['utc']}（ticks={rec['timestamp']['ticks']}）")
        lines.append(f"- 接口：#{rec['interface']['interface_id']} "
                     f"{rec['interface']['linktype_name']}，snaplen={rec['interface']['snaplen']}")
        lengths = rec["lengths"]
        lines.append(
            f"- 长度三证：captured_len={lengths['captured_len']}，"
            f"块内实存={lengths['bytes_present_in_block']}，"
            f"declared_wire_len={lengths['declared_wire_len']}，"
            f"snaplen={lengths['interface_snaplen']}；"
            f"caplen↔pkt_len={lengths['caplen_vs_declared_wire']}，"
            f"caplen↔snaplen={lengths['caplen_vs_interface_snaplen']}")
        lines.append(f"- 最终可读出边界：偏移 {rec['final_readable_boundary']['offset']} "
                     f"（{rec['final_readable_boundary']['meaning']}）")
        if rec.get("cut"):
            cut = rec["cut"]
            lines.append(f"- **截取位置**：偏移 {cut.get('cut_offset')}，层={cut.get('cut_layer')}")
        lines.append("")
        lines.append("**现有字节可证明的边界**")
        for item in rec["provable"]:
            lines.append(f"- {item}")
        lines.append("")
        lines.append("**无法可靠判断的内容**")
        for item in rec["undeterminable"] or ["（无）"]:
            lines.append(f"- {item}")
        lines.append("")
        elig = rec["eligibility"]
        lines.append(f"**统计纳入判定**：`{elig['tier']}` → "
                     f"{'可纳入头部展开统计' if elig['include_in_header_expansion_stats'] else '不纳入'}")
        for reason in elig["reasons"]:
            lines.append(f"- {reason}")
        if rec["header_lengths_proven"]:
            lines.append(f"- 已证明头部长度：`{json.dumps(rec['header_lengths_proven'], ensure_ascii=False)}`")
        lines.append("")
    lines.append("## 汇总")
    lines.append("")
    lines.append(f"- 记录总数：{report['summary']['records_total']}")
    lines.append(f"- 可纳入头部展开统计：{report['summary']['records_eligible_for_header_stats']}")
    lines.append(f"- 排除记录序号：{report['summary']['records_excluded']}")
    lines.append(f"- 分类计数：`{json.dumps(report['summary']['classification_counts'], ensure_ascii=False)}`")
    lines.append("")
    return "\n".join(lines)
