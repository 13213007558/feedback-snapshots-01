"""Repeatable orchestrator for the X-Ray two-path address/role acceptance.

Runs three fresh SDK processes in fixed order, changing exactly one address
end per stage:

1. ``01-old-sampler-baseline`` -- old/approved tcp+udp addresses.
2. ``02-change-sampling-only`` -- tcp moves to the new sampling receiver;
   udp stays on the approved segment receiver.
3. ``03-change-segment-only`` -- udp moves to the new segment receiver;
   tcp stays on the new sampling receiver.

Transport backend is auto-detected: real loopback TCP+UDP doubles when the
sandbox/host permits binding; otherwise the in-process seam recorder.  The
two handoff evidence bundles and ``run-report.json`` are always written.

Exit code 0 means the release gate passed; 1 means a check failed; 2 means
the harness itself could not run.
"""

from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
import time
import uuid
from pathlib import Path
from typing import Any, Dict, List, Optional

# Package layout: <repo>/release-checks/xray_path_check/orchestrator.py
PACKAGE_DIR = Path(__file__).resolve().parent
CHECK_DIR = PACKAGE_DIR.parent
REPO_ROOT = CHECK_DIR.parent
if str(CHECK_DIR) not in sys.path:
    sys.path.insert(0, str(CHECK_DIR))

from xray_path_check.doubles import DoubleFleet  # noqa: E402
from xray_path_check.evidence import write_all_evidence  # noqa: E402
from xray_path_check.fixture import IN_MEMORY_RULE_NAME, utc_now_iso  # noqa: E402
from xray_path_check.plan import (  # noqa: E402
    DAEMON_ADDRESS_ENV,
    SDK_ENABLED_ENV,
    ROLE_SAMPLING_CONTROL,
    ROLE_SEGMENT_EMISSION,
    AddressPlan,
)


def _versions() -> Dict[str, str]:
    try:
        import botocore
        from aws_xray_sdk.version import VERSION as SDK_VERSION

        return {
            "python": sys.version.split()[0],
            "aws_xray_sdk": SDK_VERSION,
            "botocore": botocore.__version__,
            "python_executable": sys.executable,
        }
    except Exception as exc:  # pragma: no cover
        return {"version_error": repr(exc)}


def _receiver_of_event(event: Dict[str, Any], plan: AddressPlan) -> str:
    rid = event.get("receiver_id")
    if isinstance(rid, str) and rid in plan.receivers:
        return rid
    dest = event.get("destination") or event.get("receiver_bind") or {}
    ip = dest.get("ip")
    port = dest.get("port")
    for receiver_id, endpoint in plan.receivers.items():
        if ip == endpoint.host and (port is None or int(port) == endpoint.port):
            return receiver_id
    return "unknown"


def _assertion(check_id: str, stage_id: str, check: str, expected: Any,
              observed: Any, passed: bool, detail: str = "") -> Dict[str, Any]:
    return {
        "id": check_id,
        "stage": stage_id,
        "check": check,
        "expected": expected,
        "observed": observed,
        "pass": bool(passed),
        "detail": detail,
    }


def _run_probe(stage, capture: str, raw_dir: Path) -> Dict[str, Any]:  # noqa: ANN001
    probe_record_path = raw_dir / f"{stage.stage_id}.probe.json"
    env = os.environ.copy()
    env[DAEMON_ADDRESS_ENV] = stage.env_address
    env[SDK_ENABLED_ENV] = "true"
    existing_pythonpath = env.get("PYTHONPATH", "")
    env["PYTHONPATH"] = str(CHECK_DIR) + (os.pathsep + existing_pythonpath if existing_pythonpath else "")
    env["PYTHONUNBUFFERED"] = "1"

    cmd = [
        sys.executable,
        "-m",
        "xray_path_check.probe",
        "--phase-id",
        stage.stage_id,
        "--request-name",
        stage.request_name,
        "--capture",
        capture,
        "--record-out",
        str(probe_record_path),
    ]
    started = time.time()
    try:
        completed = subprocess.run(
            cmd,
            cwd=str(CHECK_DIR),
            env=env,
            capture_output=True,
            text=True,
            timeout=90,
        )
        return {
            "returncode": completed.returncode,
            "stdout": completed.stdout[-4000:],
            "stderr": completed.stderr[-8000:],
            "duration_seconds": round(time.time() - started, 3),
            "probe_record_path": str(probe_record_path),
        }
    except subprocess.TimeoutExpired as exc:
        return {
            "returncode": -1,
            "stdout": (exc.stdout or "")[-4000:] if isinstance(exc.stdout, str) else "",
            "stderr": f"probe timed out after 90s: {exc.stderr!r}",
            "duration_seconds": 90,
            "probe_record_path": str(probe_record_path),
        }


def _load_probe_record(path: Path) -> Dict[str, Any]:
    if not path.exists():
        return {}
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except Exception as exc:
        return {"record_load_error": repr(exc)}


def _evaluate_stage(stage, probe_meta: Dict[str, Any], probe: Dict[str, Any],
                    traffic: List[Dict[str, Any]], matrix_row: Dict[str, int],
                    plan: AddressPlan) -> Dict[str, Any]:  # noqa: ANN001
    checks: List[Dict[str, Any]] = []
    sid = stage.stage_id
    exp_sampling = stage.expected[ROLE_SAMPLING_CONTROL]
    exp_segment = stage.expected[ROLE_SEGMENT_EMISSION]
    resolved = probe.get("resolved", {}) or {}
    dc = resolved.get("daemon_config", {}) or {}
    emitter = resolved.get("emitter", {}) or {}
    client = resolved.get("sampling_client", {}) or {}

    checks.append(_assertion(
        f"{sid}:env", sid, "子进程环境变量 AWS_XRAY_DAEMON_ADDRESS 与阶段计划一致",
        stage.env_address, resolved.get("env_daemon_address"),
        resolved.get("env_daemon_address") == stage.env_address,
    ))
    checks.append(_assertion(
        f"{sid}:daemon-tcp", sid, "DaemonConfig 解析出的 TCP 采样地址",
        f"{exp_sampling.host}:{exp_sampling.port}",
        f"{dc.get('tcp_ip')}:{dc.get('tcp_port')}",
        dc.get("tcp_ip") == exp_sampling.host and int(dc.get("tcp_port", -1)) == exp_sampling.port,
    ))
    checks.append(_assertion(
        f"{sid}:daemon-udp", sid, "DaemonConfig 解析出的 UDP 片段地址",
        f"{exp_segment.host}:{exp_segment.port}",
        f"{dc.get('udp_ip')}:{dc.get('udp_port')}",
        dc.get("udp_ip") == exp_segment.host and int(dc.get("udp_port", -1)) == exp_segment.port,
    ))
    checks.append(_assertion(
        f"{sid}:emitter-address", sid, "UDPEmitter 实际持有的发送地址",
        f"{exp_segment.host}:{exp_segment.port}",
        f"{emitter.get('ip')}:{emitter.get('port')}",
        emitter.get("ip") == exp_segment.host and int(emitter.get("port", -1)) == exp_segment.port,
    ))
    checks.append(_assertion(
        f"{sid}:sampling-client-endpoint", sid, "ServiceConnector botocore 客户端 endpoint_url",
        exp_sampling.url, client.get("endpoint_url"),
        client.get("endpoint_url") == exp_sampling.url,
    ))

    samp_events = [e for e in traffic if e.get("role") == ROLE_SAMPLING_CONTROL]
    seg_events = [e for e in traffic if e.get("role") == ROLE_SEGMENT_EMISSION]
    samp_expected = [e for e in samp_events if _receiver_of_event(e, plan) == exp_sampling.receiver_id]
    seg_expected = [e for e in seg_events if _receiver_of_event(e, plan) == exp_segment.receiver_id]

    get_rules = [e for e in samp_expected if str(e.get("path", "")).rstrip("/").endswith("/GetSamplingRules")]
    rules_ok = IN_MEMORY_RULE_NAME in (probe.get("rules_status", {}) or {}).get("rule_names", [])
    checks.append(_assertion(
        f"{sid}:sampling-request-arrived", sid,
        "至少一条 GetSamplingRules 采样请求实际到达本阶段期望的 TCP 接收端，且内存规则被真实加载",
        f"GET/POST GetSamplingRules -> {exp_sampling.url}",
        {"sampling_events_at_expected": len(samp_expected), "get_sampling_rules": len(get_rules),
         "loaded_rules": (probe.get("rules_status", {}) or {}).get("rule_names")},
        len(get_rules) >= 1 and rules_ok,
    ))

    realized = probe.get("realized_request", {}) or {}
    seg_named = [
        e for e in seg_expected
        if (e.get("segment") or {}).get("name") == stage.request_name
        or e.get("segment_name") == stage.request_name
    ]
    # Serialized X-Ray segment documents do not carry a "sampled" field; the
    # recorder only calls the emitter when the live Segment.sampled is True
    # (recorder._send_segment).  The probe reads that live attribute, and a
    # real segment document carries trace_id/id -- together they prove the
    # captured datagram is a sampled trace segment on the real send path.
    segment_document_present = any(
        (e.get("segment") or {}).get("trace_id") for e in seg_named
    )
    event_confirms_sampled = any(
        ((e.get("segment") or {}).get("sampled") is True)
        or e.get("sampled") is True
        or e.get("recorder_sampled") is True
        for e in seg_named
    )
    seg_sampled = bool(realized.get("segment_sampled")) and (
        segment_document_present or event_confirms_sampled
    )
    checks.append(_assertion(
        f"{sid}:segment-datagram-arrived", sid,
        "至少一条与本阶段请求同名、已采样的 X-Ray 片段数据报实际到达期望 UDP 接收端",
        f"segment {stage.request_name} sampled -> {exp_segment.address}",
        {"segment_events_at_expected": len(seg_expected), "matching_named": len(seg_named),
         "probe_reports_sampled": realized.get("segment_sampled")},
        len(seg_named) >= 1 and seg_sampled,
    ))

    unexpected = [
        {"kind": e.get("kind"), "receiver": _receiver_of_event(e, plan),
         "destination": e.get("destination") or e.get("receiver_bind")}
        for e in traffic
        if _receiver_of_event(e, plan) not in (exp_sampling.receiver_id, exp_segment.receiver_id)
    ]
    checks.append(_assertion(
        f"{sid}:no-cross-traffic", sid,
        "本阶段所有流量只落在计划内的两个角色接收端（单端变更纪律）",
        [exp_sampling.receiver_id, exp_segment.receiver_id],
        [_receiver_of_event(e, plan) for e in traffic],
        not unexpected,
        detail=json.dumps(unexpected, ensure_ascii=False) if unexpected else "",
    ))

    probe_errors = list(probe.get("errors", []) or [])
    if probe.get("fatal_error"):
        probe_errors.append("probe fatal_error")
    checks.append(_assertion(
        f"{sid}:probe-clean", sid, "探针进程退出码为 0 且无内部错误",
        {"returncode": 0, "errors": []},
        {"returncode": probe_meta.get("returncode"), "errors": probe_errors},
        probe_meta.get("returncode") == 0 and not probe_errors,
        detail=(probe_meta.get("stderr") or "")[-1500:],
    ))

    route_observation = {
        ROLE_SAMPLING_CONTROL: {
            "expected_receiver": exp_sampling.receiver_id,
            "expected_address": exp_sampling.address,
            "event_count": len(samp_expected),
            "actions": sorted({str(e.get("path", "")).strip("/") for e in samp_expected}),
        },
        ROLE_SEGMENT_EMISSION: {
            "expected_receiver": exp_segment.receiver_id,
            "expected_address": exp_segment.address,
            "event_count": len(seg_expected),
            "segment_names": sorted({
                (e.get("segment") or {}).get("name") or e.get("segment_name")
                for e in seg_expected
            }),
        },
    }

    return {
        "stage_id": sid,
        "title": stage.title,
        "description": stage.description,
        "env_address": stage.env_address,
        "changed_end": stage.changed_end,
        "request_name": stage.request_name,
        "expected_receivers": {
            ROLE_SAMPLING_CONTROL: exp_sampling.receiver_id,
            ROLE_SEGMENT_EMISSION: exp_segment.receiver_id,
        },
        "probe_meta": probe_meta,
        "probe": probe,
        "traffic": traffic,
        "matrix_row": matrix_row,
        "route_observation": route_observation,
        "checks": checks,
        "pass": all(c["pass"] for c in checks),
    }


def _detect_backend(mode: str, plan: AddressPlan) -> tuple[str, Optional[DoubleFleet], Dict[str, Any]]:
    detection: Dict[str, Any] = {"requested_mode": mode, "socket_bind_attempted": False}
    if mode == "seam":
        detection["note"] = "Forced seam capture via --mode seam; no local sockets are opened."
        return "in-process-seams", None, detection
    detection["socket_bind_attempted"] = True
    try:
        fleet = DoubleFleet(plan)
    except OSError as exc:
        detection["socket_error"] = repr(exc)
        detection["errno"] = exc.errno
        detection["note"] = (
            "Local TCP/UDP binding is denied in this execution sandbox "
            "(EPERM). Falling back to in-process transport-seam capture, which drives the "
            "same real SDK resolution and serialization. For the canonical UDP/TCP double "
            "evidence, run ./release-checks/run.sh in a normal shell or enable "
            "sandbox.network.allowLocalBinding in the harness settings."
        )
        detection["note_zh"] = (
            "当前执行沙箱禁止本地 TCP/UDP 端口绑定（bind/connect/sendto 返回 EPERM），"
            "因此自动降级为进程内传输缝记录：仍由真实 SDK 完成地址解析、botocore 请求序列化、"
            "采样规则加载与片段序列化，仅在 socket 边界记录实际目的地并用内存采样规则应答。"
            "在普通发布 shell 中运行 ./release-checks/run.sh（或开启 "
            "sandbox.network.allowLocalBinding）即得到真实 TCP+UDP 替身采集的证据。"
        )
        if mode == "socket":
            raise RuntimeError(
                "Requested --mode socket but binding local doubles failed: "
                f"{exc!r}. Re-run with --mode auto to use seam capture."
            ) from exc
        return "in-process-seams", None, detection
    detection["note"] = "Real loopback TCP sampling double and UDP segment double are listening."
    detection["note_zh"] = "已启动真实的回环 TCP 采样替身（HTTP）与 UDP 片段替身，流量由替身实际接收并记录。"
    return "socket-doubles", fleet, detection


def run(mode: str, evidence_dir: Path) -> int:
    started_at = utc_now_iso()
    run_id = time.strftime("%Y%m%dT%H%M%S", time.gmtime()) + "-" + uuid.uuid4().hex[:8]
    raw_dir = evidence_dir / "raw"
    raw_dir.mkdir(parents=True, exist_ok=True)

    plan = AddressPlan()
    capture_mode, fleet, detection = _detect_backend(mode, plan)
    probe_capture = "native" if capture_mode == "socket-doubles" else "seam"

    stage_results: List[Dict[str, Any]] = []
    matrix: Dict[str, Dict[str, int]] = {}

    try:
        for stage in plan.stages:
            cursors = fleet.cursors() if fleet is not None else None
            probe_meta = _run_probe(stage, probe_capture, raw_dir)
            probe = _load_probe_record(Path(probe_meta["probe_record_path"]))

            time.sleep(0.8 if fleet is not None else 0.1)
            if fleet is not None:
                new_events_by_receiver = fleet.new_events(cursors or {})
                traffic: List[Dict[str, Any]] = []
                for rid, events in new_events_by_receiver.items():
                    for event in events:
                        event.setdefault("receiver_id", rid)
                        traffic.append(event)
            else:
                traffic = list(probe.get("sampling_requests", []) or [])
                traffic += list(probe.get("segment_datagrams", []) or [])

            row = {rid: 0 for rid in plan.receivers}
            for event in traffic:
                row[_receiver_of_event(event, plan)] = row.get(_receiver_of_event(event, plan), 0) + 1
            matrix[stage.stage_id] = row

            result = _evaluate_stage(stage, probe_meta, probe, traffic, row, plan)
            stage_results.append(result)

            merged_path = raw_dir / f"{stage.stage_id}.json"
            merged_path.write_text(
                json.dumps(result, indent=2, ensure_ascii=False, default=str) + "\n",
                encoding="utf-8",
            )
            print(
                f"[{stage.stage_id}] gate={'PASS' if result['pass'] else 'FAIL'} "
                f"matrix={json.dumps(row, ensure_ascii=False)} "
                f"probe_rc={probe_meta.get('returncode')}"
            )
            for check in result["checks"]:
                if not check["pass"]:
                    print(f"    ✗ {check['id']}: {check['check']} | observed={check['observed']}")
    finally:
        if fleet is not None:
            fleet.close()

    finished_at = utc_now_iso()
    all_checks = [c for stage in stage_results for c in stage["checks"]]
    gate = "PASS" if all(c["pass"] for c in all_checks) and len(stage_results) == len(plan.stages) else "FAIL"

    report = {
        "schema": "xray-path-check/report/v1",
        "run_id": run_id,
        "started_at_utc": started_at,
        "finished_at_utc": finished_at,
        "generated_at_utc": finished_at,
        "gate": gate,
        "capture_mode": capture_mode,
        "mode_detection": detection,
        "versions": _versions(),
        "plan": plan.plan_dict(),
        "matrix": matrix,
        "assertion_count": {"total": len(all_checks), "passed": sum(1 for c in all_checks if c["pass"])},
        "stages": stage_results,
    }

    paths = write_all_evidence(report, evidence_dir)
    print("\n=== X-Ray path acceptance report ===")
    print(f"run_id      : {run_id}")
    print(f"capture     : {capture_mode}")
    print(f"gate        : {gate} ({report['assertion_count']['passed']}/{report['assertion_count']['total']} checks)")
    print("evidence    :")
    for key, path in paths.items():
        print(f"  {key:16s} {path}")
    return 0 if gate == "PASS" else 1


def main() -> int:
    parser = argparse.ArgumentParser(description="Repeatable X-Ray two-path address/role release check")
    parser.add_argument("--mode", choices=("auto", "socket", "seam"), default="auto",
                        help="socket=real TCP/UDP doubles; seam=in-process transport recording; auto=socket with seam fallback")
    parser.add_argument("--evidence-dir", default=str(CHECK_DIR / "evidence"),
                        help="Directory for the two evidence bundles and run report")
    args = parser.parse_args()
    try:
        return run(args.mode, Path(args.evidence_dir))
    except RuntimeError as exc:
        print(f"harness error: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
