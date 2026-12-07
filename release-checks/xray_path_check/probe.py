"""Fresh-process SDK probe for one acceptance stage.

The orchestrator spawns this module once per stage with the stage's
``AWS_XRAY_DAEMON_ADDRESS`` already present in the process environment, so
every stage exercises a freshly constructed global recorder, sampler and
botocore client -- matching a real release process start.

The probe drives the real ``aws_xray_sdk`` public configuration surface:
``xray_recorder.configure(context_missing="RUNTIME_ERROR")``, centralized
``DefaultSampler`` rule polling, one real segment request and one explicit
next-request sampling decision.  It writes a JSON phase record containing
the SDK's own resolved destinations and (in seam capture mode) the recorded
transport events.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
import time
import traceback
from pathlib import Path
from typing import Any, Dict

# Allow ``python release-checks/xray_path_check/probe.py`` as a script too.
_CHECK_DIR = Path(__file__).resolve().parent.parent
if str(_CHECK_DIR) not in sys.path:
    sys.path.insert(0, str(_CHECK_DIR))

from xray_path_check.fixture import IN_MEMORY_RULE_NAME, utc_now_iso  # noqa: E402
from xray_path_check.seams import RecordingHttpSession, RecordingUdpSocket  # noqa: E402


def _versions() -> Dict[str, str]:
    import botocore
    import aws_xray_sdk
    from aws_xray_sdk.version import VERSION

    return {
        "python": sys.version.split()[0],
        "aws_xray_sdk": VERSION,
        "aws_xray_sdk_file": aws_xray_sdk.__file__,
        "botocore": botocore.__version__,
    }


def _wait_for_rules(sampler: Any, timeout_s: float = 20.0) -> Dict[str, Any]:
    deadline = time.time() + timeout_s
    while time.time() < deadline:
        rules = list(getattr(sampler._cache, "rules", []))
        if rules:
            return {
                "loaded": True,
                "rule_names": [rule.name for rule in rules],
                "last_updated": sampler._cache.last_updated,
                "wait_seconds": round(timeout_s - (deadline - time.time()), 3),
            }
        time.sleep(0.05)
    return {"loaded": False, "rule_names": [], "wait_seconds": timeout_s}


def run(args: argparse.Namespace) -> Dict[str, Any]:
    started_at = utc_now_iso()
    errors: list[str] = []

    # Import after the orchestrator has set the per-stage environment.
    from aws_xray_sdk.core import xray_recorder
    from aws_xray_sdk.core.daemon_config import DaemonConfig

    seam_sampling_events: list[Dict[str, Any]] = []
    seam_segment_events: list[Dict[str, Any]] = []
    http_seam = None
    udp_seam = None

    # Configure through the public API; the env var overrides any argument
    # inside DaemonConfig, exactly as in production process startup.
    xray_recorder.configure(context_missing="RUNTIME_ERROR")

    sampler = xray_recorder.sampler
    sampler_kind = type(sampler).__name__
    if sampler_kind != "DefaultSampler":
        errors.append(
            f"Expected DefaultSampler (centralized sampling path), got {sampler_kind}"
        )

    connector = getattr(sampler, "_connector", None)
    xray_client = getattr(connector, "_xray_client", None) if connector else None

    if args.capture == "seam":
        if xray_client is None or not hasattr(xray_client, "_endpoint"):
            raise RuntimeError("Cannot install HTTP seam: real botocore X-Ray client unavailable")
        http_seam = RecordingHttpSession(seam_sampling_events)
        xray_client._endpoint.http_session = http_seam
        udp_seam = RecordingUdpSocket(seam_segment_events)
        xray_recorder.emitter._socket = udp_seam

    # Start the real poller threads.  RulePoller refreshes immediately, so
    # the first GetSamplingRules request is actually issued here.
    sampler.start()
    rules_status = _wait_for_rules(sampler)
    if not rules_status["loaded"]:
        errors.append("Centralized sampling rules were not loaded before the scenario ended")
    if IN_MEMORY_RULE_NAME not in rules_status["rule_names"]:
        errors.append(
            f"In-memory rule {IN_MEMORY_RULE_NAME!r} not in loaded rules {rules_status['rule_names']}"
        )

    # The realized request for this stage: a real segment that goes through
    # the real sampling decision and the real emitter serialization path.
    request_name = args.request_name
    segment = xray_recorder.begin_segment(request_name)
    realized_sampled = bool(getattr(segment, "sampled", False))
    segment_trace_id = getattr(segment, "trace_id", None)
    segment_id = getattr(segment, "id", None)
    try:
        if realized_sampled:
            xray_recorder.put_annotation("release_check.phase", args.phase_id)
            xray_recorder.put_annotation("release_check.capture", args.capture)
    except Exception as exc:  # pragma: no cover - annotation must not break the probe
        errors.append(f"annotation failed: {exc!r}")
    xray_recorder.end_segment()

    # The recorder only emits when the live segment was sampled; stamp the
    # captured datagram events with that recorder-side verdict so evidence
    # does not rely on a "sampled" field inside the serialized document.
    for event in seam_segment_events:
        event["recorder_sampled"] = realized_sampled

    # Explicit decision preview for the NEXT new request under the same
    # process configuration; no segment is emitted for this probe call.
    next_request = {
        "service": "release-next-request",
        "host": "release.example.internal",
        "method": "GET",
        "path": "/healthz",
    }
    next_decision = sampler.should_trace(dict(next_request))
    next_decision_result = {
        "request": next_request,
        "decision": next_decision,
        "sampled": bool(next_decision),
        "matched_rule": next_decision if isinstance(next_decision, str) else None,
    }

    # SDK's own resolved destination snapshot (the authoritative selection).
    from botocore import UNSIGNED

    signature_version = getattr(
        getattr(getattr(xray_client, "meta", None), "config", None),
        "signature_version", None,
    )
    if signature_version is UNSIGNED or getattr(signature_version, "__class__", None) is UNSIGNED.__class__:
        signature_version_text = "unsigned"
    else:
        signature_version_text = str(getattr(signature_version, "value", signature_version))
    daemon_config = DaemonConfig()
    resolved = {
        "env_daemon_address": os.environ.get("AWS_XRAY_DAEMON_ADDRESS"),
        "daemon_config": {
            "udp_ip": daemon_config.udp_ip,
            "udp_port": daemon_config.udp_port,
            "tcp_ip": daemon_config.tcp_ip,
            "tcp_port": daemon_config.tcp_port,
        },
        "emitter": {
            "ip": xray_recorder.emitter.ip,
            "port": xray_recorder.emitter.port,
        },
        "sampling_client": {
            "endpoint_url": getattr(getattr(xray_client, "meta", None), "endpoint_url", None),
            "region_name": getattr(getattr(xray_client, "meta", None), "region_name", None),
            "signature_version": signature_version_text,
        },
    }

    # Give daemon poller threads a brief moment for any trailing record.
    time.sleep(0.15)

    record = {
        "schema": "xray-path-check/phase-record/v1",
        "phase_id": args.phase_id,
        "capture": args.capture,
        "pid": os.getpid(),
        "started_at_utc": started_at,
        "finished_at_utc": utc_now_iso(),
        "versions": _versions(),
        "sampler_kind": sampler_kind,
        "rules_status": rules_status,
        "resolved": resolved,
        "realized_request": {
            "name": request_name,
            "segment_trace_id": segment_trace_id,
            "segment_id": segment_id,
            "segment_sampled": realized_sampled,
        },
        "next_request_decision": next_decision_result,
        "sampling_requests": seam_sampling_events,
        "segment_datagrams": seam_segment_events,
        "errors": errors,
    }

    out_path = Path(args.record_out)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(record, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    print(json.dumps({
        "ok": not errors,
        "phase_id": args.phase_id,
        "record_out": str(out_path),
        "rules": rules_status["rule_names"],
        "realized_sampled": realized_sampled,
        "next_decision": next_decision_result["matched_rule"],
        "errors": errors,
    }, ensure_ascii=False))
    return record


def main() -> int:
    parser = argparse.ArgumentParser(description="X-Ray path acceptance probe")
    parser.add_argument("--phase-id", required=True)
    parser.add_argument("--request-name", required=True)
    parser.add_argument("--capture", choices=("native", "seam"), default="native")
    parser.add_argument("--record-out", required=True)
    args = parser.parse_args()
    try:
        record = run(args)
    except Exception:
        traceback.print_exc()
        try:
            Path(args.record_out).write_text(
                json.dumps({
                    "schema": "xray-path-check/phase-record/v1",
                    "phase_id": args.phase_id,
                    "capture": args.capture,
                    "fatal_error": traceback.format_exc(),
                }, indent=2),
                encoding="utf-8",
            )
        except Exception:
            pass
        return 2
    return 0 if not record["errors"] else 3


if __name__ == "__main__":
    raise SystemExit(main())
