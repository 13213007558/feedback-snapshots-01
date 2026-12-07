"""Render the two handoff path-evidence bundles and the run report.

Outputs (under ``release-checks/evidence/``):

* ``path-evidence-01-old-sampler.json/.md`` -- the address the old sampler
  actually used (first-stage captured traffic + SDK resolved endpoints).
* ``path-evidence-02-next-request.json/.md`` -- where the next new request
  is routed under the final approved configuration, plus the one-end-at-a
  -time guard matrix.
* ``run-report.json`` -- full machine-readable stage/matrix/assertion report.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Dict, List

from .fixture import utc_now_iso

EVIDENCE_01_JSON = "path-evidence-01-old-sampler.json"
EVIDENCE_01_MD = "path-evidence-01-old-sampler.md"
EVIDENCE_02_JSON = "path-evidence-02-next-request.json"
EVIDENCE_02_MD = "path-evidence-02-next-request.md"
REPORT_JSON = "run-report.json"

CODE_REFERENCES = [
    {"file": "aws_xray_sdk/core/daemon_config.py", "lines": "20-31",
     "fact": "AWS_XRAY_DAEMON_ADDRESS is read from the process environment; tcp:/udp: two-role form parsed into tcp_ip/tcp_port and udp_ip/udp_port."},
    {"file": "aws_xray_sdk/core/emitters/udp_emitter.py", "lines": "45-63",
     "fact": "UDPEmitter resolves the UDP address and sends the X-Ray protocol header + serialized segment via socket.sendto to (udp_ip, udp_port)."},
    {"file": "aws_xray_sdk/core/sampling/connector.py", "lines": "101-156",
     "fact": "ServiceConnector builds the botocore X-Ray client with endpoint_url=http://<tcp_ip>:<tcp_port> (unsigned; the daemon TCP role signs/proxies GetSamplingRules/GetSamplingTargets)."},
    {"file": "aws_xray_sdk/core/sampling/sampler.py", "lines": "83-96",
     "fact": "DefaultSampler.load_settings wires the connector client to DaemonConfig.tcp_ip/tcp_port; pollers issue sampling requests through it."},
    {"file": "aws_xray_sdk/core/recorder.py", "lines": "153-184",
     "fact": "configure() pushes the daemon address to both the UDP emitter and the DefaultSampler connector; the environment variable wins over arguments."},
]


def write_json(path: Path, payload: Dict[str, Any]) -> None:
    path.write_text(json.dumps(payload, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")


def _events_for_role(stage: Dict[str, Any], role: str) -> List[Dict[str, Any]]:
    return [e for e in stage.get("traffic", []) if e.get("role") == role]


def _destination_text(event: Dict[str, Any]) -> str:
    dest = event.get("destination") or event.get("receiver_bind") or {}
    ip = dest.get("ip", "?")
    port = dest.get("port", "?")
    if event.get("kind") == "sampling-request":
        return event.get("url") or f"http://{ip}:{port}{event.get('path', '/')}"
    return f"udp://{ip}:{port}"


def _compact_sampling_event(event: Dict[str, Any]) -> Dict[str, Any]:
    return {
        "observed_at_utc": event.get("observed_at_utc"),
        "capture": event.get("capture"),
        "receiver_id": event.get("receiver_id"),
        "method": event.get("method"),
        "path": event.get("path"),
        "url": event.get("url"),
        "destination": event.get("destination") or event.get("receiver_bind"),
        "action": (event.get("path") or "").strip("/"),
        "request_body": event.get("request_body"),
        "response_status": event.get("response_status"),
        "response_rule_names": event.get("response_rule_names"),
        "peer": event.get("peer") or event.get("source"),
    }


def _compact_segment_event(event: Dict[str, Any]) -> Dict[str, Any]:
    seg = event.get("segment") or {}
    return {
        "observed_at_utc": event.get("observed_at_utc"),
        "capture": event.get("capture"),
        "receiver_id": event.get("receiver_id"),
        "destination": event.get("destination") or event.get("receiver_bind"),
        "source": event.get("source") or event.get("peer"),
        "bytes": event.get("bytes"),
        "sha256": event.get("sha256"),
        "protocol_header": event.get("protocol_header"),
        "segment_name": seg.get("name"),
        "trace_id": seg.get("trace_id"),
        "segment_id": seg.get("id"),
        "sampled": seg.get("sampled") if seg.get("sampled") is not None else event.get("recorder_sampled"),
        "recorder_sampled": event.get("recorder_sampled"),
        "annotations": seg.get("annotations"),
    }


def build_bundle_01(report: Dict[str, Any]) -> Dict[str, Any]:
    stages = {s["stage_id"]: s for s in report["stages"]}
    old = stages["01-old-sampler-baseline"]
    plan = report["plan"]
    receivers = plan["receivers"]
    old_tcp = receivers["sampling-tcp-old"]
    old_udp = receivers["segment-udp-approved"]

    sampling_events = [_compact_sampling_event(e) for e in _events_for_role(old, "sampling-control")]
    segment_events = [_compact_segment_event(e) for e in _events_for_role(old, "segment-emission")]

    return {
        "evidence_id": "PATH-EVIDENCE-01-OLD-SAMPLER",
        "title": "证据一：旧采样器已经实际使用过的接收地址",
        "generated_at_utc": report["generated_at_utc"],
        "run_id": report["run_id"],
        "gate": report["gate"],
        "capture_mode": report["capture_mode"],
        "capture_mode_note": report["mode_detection"].get("note"),
        "capture_mode_note_zh": report["mode_detection"].get("note_zh"),
        "headline": {
            "old_sampler_sampling_request_address": old_tcp["url"] + "/GetSamplingRules",
            "old_sampling_role": "sampling-control / TCP HTTP (DaemonConfig.tcp_*) -- GetSamplingRules、GetSamplingTargets 经 daemon TCP 代理签名转发",
            "old_segment_address": f"{old_udp['address']} (UDP)",
            "old_segment_role": "segment-emission / UDP datagram (DaemonConfig.udp_*) -- 片段与子片段文档",
            "env_configuration": old["env_address"],
        },
        "process_hygiene": {
            "configuration_channel": "AWS_XRAY_DAEMON_ADDRESS provided in the fresh probe process environment only",
            "secrets_persisted": False,
            "redaction": "Authorization / X-Amz-Security-Token / Cookie headers are redacted in captured records",
        },
        "sdk_resolved_destinations": old["probe"].get("resolved"),
        "sampling_rules_loaded": old["probe"].get("rules_status"),
        "realized_request": old["probe"].get("realized_request"),
        "observed_sampling_requests": sampling_events,
        "observed_segment_datagrams": segment_events,
        "matrix_row_old_stage": report["matrix"].get("01-old-sampler-baseline"),
        "reproduction": {
            "command": "./release-checks/run.sh",
            "note": "在允许本地绑定的发布/验收机上运行时自动使用真实 TCP+UDP 替身；本证据生成于禁止 socket 系统调用的沙箱，故为传输缝记录模式，地址解析与 SDK 调用路径完全相同。",
        },
        "code_references": CODE_REFERENCES,
        "raw_stage_record": "evidence/raw/01-old-sampler-baseline.json",
    }


def build_bundle_02(report: Dict[str, Any]) -> Dict[str, Any]:
    stages = {s["stage_id"]: s for s in report["stages"]}
    sampling_only = stages["02-change-sampling-only"]
    segment_only = stages["03-change-segment-only"]
    plan = report["plan"]
    receivers = plan["receivers"]
    new_tcp = receivers["sampling-tcp-new"]
    new_udp = receivers["segment-udp-new"]
    approved_udp = receivers["segment-udp-approved"]
    final_probe = segment_only["probe"]

    final_sampling = [_compact_sampling_event(e) for e in _events_for_role(segment_only, "sampling-control")]
    final_segments = [_compact_segment_event(e) for e in _events_for_role(segment_only, "segment-emission")]

    def _count(stage: Dict[str, Any], receiver_id: str) -> int:
        return report["matrix"].get(stage["stage_id"], {}).get(receiver_id, 0)

    route_table = [
        {
            "role": "sampling-control",
            "configuration_token": f"tcp:{new_tcp['address']}",
            "resolved_by_sdk": final_probe.get("resolved", {}).get("sampling_client", {}).get("endpoint_url"),
            "transport": "HTTP POST rest-json -> daemon TCP role",
            "receiver": new_tcp["receiver_id"] if "receiver_id" in new_tcp else "sampling-tcp-new",
            "final_stage_observed_events": _count(segment_only, "sampling-tcp-new"),
            "status": "PASS" if _count(segment_only, "sampling-tcp-new") > 0 else "FAIL",
        },
        {
            "role": "segment-emission",
            "configuration_token": f"udp:{new_udp['address']}",
            "resolved_by_sdk": f"{final_probe.get('resolved', {}).get('emitter', {}).get('ip')}:{final_probe.get('resolved', {}).get('emitter', {}).get('port')}",
            "transport": "UDP datagram (X-Ray JSON envelope) -> daemon UDP role",
            "receiver": "segment-udp-new",
            "final_stage_observed_events": _count(segment_only, "segment-udp-new"),
            "status": "PASS" if _count(segment_only, "segment-udp-new") > 0 else "FAIL",
        },
    ]

    guard = {
        "step_1_change_sampling_end_only": {
            "env": sampling_only["env_address"],
            "sampling_requests_at_new_tcp": _count(sampling_only, "sampling-tcp-new"),
            "sampling_requests_at_old_tcp": _count(sampling_only, "sampling-tcp-old"),
            "segments_at_approved_udp": _count(sampling_only, "segment-udp-approved"),
            "segments_at_new_udp": _count(sampling_only, "segment-udp-new"),
            "segment_side_kept_approved_setting": (
                _count(sampling_only, "segment-udp-approved") > 0
                and _count(sampling_only, "segment-udp-new") == 0
            ),
        },
        "step_2_change_segment_end_only": {
            "env": segment_only["env_address"],
            "sampling_requests_at_new_tcp": _count(segment_only, "sampling-tcp-new"),
            "sampling_requests_at_old_tcp": _count(segment_only, "sampling-tcp-old"),
            "segments_at_new_udp": _count(segment_only, "segment-udp-new"),
            "segments_at_approved_udp": _count(segment_only, "segment-udp-approved"),
            "sampling_side_kept_new_setting": (
                _count(segment_only, "sampling-tcp-new") > 0
                and _count(segment_only, "sampling-tcp-old") == 0
            ),
        },
    }

    return {
        "evidence_id": "PATH-EVIDENCE-02-NEXT-REQUEST",
        "title": "证据二：最终配置下一次新请求的地址选择",
        "generated_at_utc": report["generated_at_utc"],
        "run_id": report["run_id"],
        "gate": report["gate"],
        "capture_mode": report["capture_mode"],
        "capture_mode_note": report["mode_detection"].get("note"),
        "capture_mode_note_zh": report["mode_detection"].get("note_zh"),
        "headline": {
            "next_request_sampling_address": new_tcp["url"] + "/GetSamplingRules",
            "next_request_segment_address": f"{new_udp['address']} (UDP)",
            "final_env_configuration": segment_only["env_address"],
        },
        "next_request_decision_preview": final_probe.get("next_request_decision"),
        "realized_next_request": {
            "request": final_probe.get("realized_request"),
            "sampling_events": final_sampling,
            "segment_events": final_segments,
        },
        "route_table": route_table,
        "one_end_at_a_time_guard": guard,
        "full_receiver_matrix": report["matrix"],
        "release_handoff_checklist": [
            "在发布机以真实 AWS_XRAY_DAEMON_ADDRESS（tcp: 与 udp: 两角色）运行 ./release-checks/run.sh，确认 GATE: PASS。",
            "先只切换 tcp 采样接收端并复跑，确认 UDP 片段仍落在获准的 udp 地址（本证据 guard 已演示该不变量）。",
            "再只切换 udp 片段接收端并复跑，确认采样请求仍落在已切换的 tcp 地址。",
            "真实环境中采样请求由 X-Ray daemon 的 TCP 代理签名转发；片段发往 daemon UDP 端口；地址与角色以本套件的 route_table 为准。",
            "任何凭证/端点敏感配置只通过运行进程环境或密钥管理注入，不写入本目录证据。",
        ],
        "code_references": CODE_REFERENCES,
        "raw_stage_record": "evidence/raw/03-change-segment-only.json",
    }


def _md_table(headers: List[str], rows: List[List[Any]]) -> str:
    out = ["| " + " | ".join(headers) + " |",
           "| " + " | ".join(["---"] * len(headers)) + " |"]
    for row in rows:
        out.append("| " + " | ".join(str(cell).replace("\n", " ") for cell in row) + " |")
    return "\n".join(out)


def render_bundle_01_markdown(bundle: Dict[str, Any], report: Dict[str, Any]) -> str:
    h = bundle["headline"]
    lines = [
        "# 路径证据一：旧采样器已经使用过的地址",
        "",
        f"- 证据编号：`{bundle['evidence_id']}`",
        f"- 运行 ID：`{bundle['run_id']}`",
        f"- 生成时间（UTC）：{bundle['generated_at_utc']}",
        f"- 验收闸门：**{bundle['gate']}**",
        f"- 采集方式：`{bundle['capture_mode']}`",
        "",
        "## 结论",
        "",
        f"- 旧采样器（变更前获准配置）的**采样请求**实际发往：`{h['old_sampler_sampling_request_address']}`",
        f"  - 角色：{h['old_sampling_role']}",
        f"- 同一轮的**追踪片段**实际发往：`{h['old_segment_address']}`",
        f"  - 角色：{h['old_segment_role']}",
        f"- 当时进程环境配置：`{h['env_configuration']}`（仅存在于探针进程环境，未写入任何文件）",
        "",
        "## 替身记录到的实际请求",
        "",
    ]
    sp_rows = []
    for e in bundle["observed_sampling_requests"]:
        sp_rows.append([
            e.get("observed_at_utc"),
            e.get("action"),
            e.get("method"),
            f"`{e.get('url')}`",
            e.get("response_status"),
            ", ".join(e.get("response_rule_names") or []),
            e.get("capture"),
        ])
    lines.append(_md_table(
        ["时间 UTC", "API", "方法", "实际 URL（SDK 选择）", "HTTP", "内存规则", "采集"],
        sp_rows or [["-", "-", "-", "（无采样请求记录）", "-", "-", "-"]],
    ))
    lines += ["", "## 替身记录到的片段数据报", ""]
    udp_rows = []
    for e in bundle["observed_segment_datagrams"]:
        udp_rows.append([
            e.get("observed_at_utc"),
            f"`udp://{(e.get('destination') or {}).get('ip')}:{(e.get('destination') or {}).get('port')}`",
            e.get("segment_name"),
            e.get("trace_id"),
            e.get("sampled"),
            e.get("bytes"),
            e.get("capture"),
        ])
    lines.append(_md_table(
        ["时间 UTC", "实际 UDP 目的地址", "片段名", "Trace ID", "sampled", "字节", "采集"],
        udp_rows or [["-", "-", "-", "-", "-", "-", "-"]],
    ))
    resolved = bundle["sdk_resolved_destinations"] or {}
    lines += [
        "",
        "## SDK 进程内自报的地址解析",
        "",
        "```json",
        json.dumps(resolved, indent=2, ensure_ascii=False),
        "```",
        "",
        f"采样规则加载：`{json.dumps(bundle['sampling_rules_loaded'], ensure_ascii=False)}`",
        "",
        "## 复现方式",
        "",
        "```sh",
        "./release-checks/run.sh",
        "```",
        "",
        f"> 采集说明：{bundle.get('capture_mode_note_zh') or bundle.get('capture_mode_note') or ''}",
        "",
        "## 代码路径依据",
        "",
    ]
    for ref in CODE_REFERENCES:
        lines.append(f"- `{ref['file']}:{ref['lines']}` — {ref['fact']}")
    lines += [
        "",
        f"原始阶段记录：`{bundle['raw_stage_record']}`；完整报告：`evidence/{REPORT_JSON}`。",
        "",
    ]
    return "\n".join(lines)


def render_bundle_02_markdown(bundle: Dict[str, Any], report: Dict[str, Any]) -> str:
    h = bundle["headline"]
    guard = bundle["one_end_at_a_time_guard"]
    lines = [
        "# 路径证据二：下一次新请求的地址选择",
        "",
        f"- 证据编号：`{bundle['evidence_id']}`",
        f"- 运行 ID：`{bundle['run_id']}`",
        f"- 生成时间（UTC）：{bundle['generated_at_utc']}",
        f"- 验收闸门：**{bundle['gate']}**",
        f"- 采集方式：`{bundle['capture_mode']}`",
        "",
        "## 结论",
        "",
        f"- 最终获准配置：`{h['final_env_configuration']}`",
        f"- 下一次新请求的**采样请求**选择：`{h['next_request_sampling_address']}`",
        f"- 下一次新请求的**追踪片段**选择：`{h['next_request_segment_address']}`",
        "",
        "## 地址与角色核对表",
        "",
    ]
    rows = []
    for row in bundle["route_table"]:
        rows.append([
            row["role"],
            f"`{row['configuration_token']}`",
            f"`{row['resolved_by_sdk']}`",
            row["transport"],
            row["final_stage_observed_events"],
            f"**{row['status']}**",
        ])
    lines.append(_md_table(
        ["角色", "环境配置令牌", "SDK 解析结果", "传输/协议", "终态实测事件数", "判定"],
        rows,
    ))

    preview = bundle.get("next_request_decision_preview") or {}
    lines += [
        "",
        "## 下一次请求的采样决策预览",
        "",
        "```json",
        json.dumps(preview, indent=2, ensure_ascii=False),
        "```",
        "",
        "## 依次只改一端的不变量证据",
        "",
        "### 第一步：只改采样端（02-change-sampling-only）",
        "",
        _md_table(
            ["核对项", "实测计数"],
            [
                ["采样请求到达新 TCP 端 `sampling-tcp-new:29200`", guard["step_1_change_sampling_end_only"]["sampling_requests_at_new_tcp"]],
                ["采样请求泄漏到旧 TCP 端 `sampling-tcp-old:29100`", guard["step_1_change_sampling_end_only"]["sampling_requests_at_old_tcp"]],
                ["片段仍到达获准 UDP 端 `segment-udp-approved:29101`", guard["step_1_change_sampling_end_only"]["segments_at_approved_udp"]],
                ["片段误发到新 UDP 端 `segment-udp-new:29201`", guard["step_1_change_sampling_end_only"]["segments_at_new_udp"]],
                ["片段端沿用获准设置", "**PASS**" if guard["step_1_change_sampling_end_only"]["segment_side_kept_approved_setting"] else "**FAIL**"],
            ],
        ),
        "",
        "### 第二步：只改片段端（03-change-segment-only）",
        "",
        _md_table(
            ["核对项", "实测计数"],
            [
                ["采样请求保持在新 TCP 端 `sampling-tcp-new:29200`", guard["step_2_change_segment_end_only"]["sampling_requests_at_new_tcp"]],
                ["采样请求回退到旧 TCP 端 `sampling-tcp-old:29100`", guard["step_2_change_segment_end_only"]["sampling_requests_at_old_tcp"]],
                ["片段到达新 UDP 端 `segment-udp-new:29201`", guard["step_2_change_segment_end_only"]["segments_at_new_udp"]],
                ["片段仍发到旧获准 UDP 端 `segment-udp-approved:29101`", guard["step_2_change_segment_end_only"]["segments_at_approved_udp"]],
                ["采样端保持新设置", "**PASS**" if guard["step_2_change_segment_end_only"]["sampling_side_kept_new_setting"] else "**FAIL**"],
            ],
        ),
        "",
        "## 全阶段 × 接收端事件矩阵",
        "",
        _md_table(
            ["阶段", "sampling-tcp-old:29100", "segment-udp-approved:29101", "sampling-tcp-new:29200", "segment-udp-new:29201"],
            [
                [stage_id,
                 report["matrix"].get(stage_id, {}).get("sampling-tcp-old", 0),
                 report["matrix"].get(stage_id, {}).get("segment-udp-approved", 0),
                 report["matrix"].get(stage_id, {}).get("sampling-tcp-new", 0),
                 report["matrix"].get(stage_id, {}).get("segment-udp-new", 0)]
                for stage_id in report["matrix"].keys()
            ],
        ),
        "",
        "## 发布交接清单",
        "",
    ]
    for item in bundle["release_handoff_checklist"]:
        lines.append(f"- {item}")
    lines += [
        "",
        f"> 采集说明：{bundle.get('capture_mode_note_zh') or bundle.get('capture_mode_note') or ''}",
        "",
        "## 代码路径依据",
        "",
    ]
    for ref in CODE_REFERENCES:
        lines.append(f"- `{ref['file']}:{ref['lines']}` — {ref['fact']}")
    lines += [
        "",
        f"原始阶段记录：`{bundle['raw_stage_record']}`；完整报告：`evidence/{REPORT_JSON}`。",
        "",
    ]
    return "\n".join(lines)


def write_all_evidence(report: Dict[str, Any], evidence_dir: Path) -> Dict[str, Path]:
    evidence_dir.mkdir(parents=True, exist_ok=True)
    raw_dir = evidence_dir / "raw"
    raw_dir.mkdir(parents=True, exist_ok=True)

    bundle_01 = build_bundle_01(report)
    bundle_02 = build_bundle_02(report)

    paths = {
        "report": evidence_dir / REPORT_JSON,
        "evidence_01_json": evidence_dir / EVIDENCE_01_JSON,
        "evidence_01_md": evidence_dir / EVIDENCE_01_MD,
        "evidence_02_json": evidence_dir / EVIDENCE_02_JSON,
        "evidence_02_md": evidence_dir / EVIDENCE_02_MD,
    }
    write_json(paths["report"], report)
    write_json(paths["evidence_01_json"], bundle_01)
    write_json(paths["evidence_02_json"], bundle_02)
    paths["evidence_01_md"].write_text(render_bundle_01_markdown(bundle_01, report), encoding="utf-8")
    paths["evidence_02_md"].write_text(render_bundle_02_markdown(bundle_02, report), encoding="utf-8")
    return paths
