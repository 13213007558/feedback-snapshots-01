"""In-memory X-Ray sampling fixture and evidence helpers.

The sampling double (real HTTP receiver in socket mode, botocore session
seam in sandbox mode) serves these deterministic, in-memory v1 sampling
rules.  FixedRate=1.0 plus a one-per-second reservoir guarantees that the
probe's request is sampled without depending on the real X-Ray control
plane or on TargetPoller quota refreshes.
"""

from __future__ import annotations

import hashlib
import json
from datetime import datetime, timezone
from typing import Any, Dict, Iterable, Tuple

IN_MEMORY_RULE_NAME = "release-acceptance-in-memory-v1"

SENSITIVE_HEADER_KEYS = {
    "authorization",
    "proxy-authorization",
    "x-amz-security-token",
    "x-amz-access-token",
    "cookie",
    "set-cookie",
}


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"


def sampling_rules_response() -> Dict[str, Any]:
    """Body for ``POST /GetSamplingRules`` (rest-json protocol)."""
    return {
        "SamplingRuleRecords": [
            {
                "SamplingRule": {
                    "RuleName": IN_MEMORY_RULE_NAME,
                    "ResourceARN": "*",
                    "Priority": 1,
                    "FixedRate": 1.0,
                    "ReservoirSize": 1,
                    "ServiceName": "*",
                    "ServiceType": "release-check",
                    "Host": "*",
                    "HTTPMethod": "*",
                    "URLPath": "*",
                    "Version": 1,
                }
            }
        ]
    }


def sampling_targets_response(now_epoch: int | None = None) -> Dict[str, Any]:
    """Body for ``POST /SamplingTargets``."""
    if now_epoch is None:
        now_epoch = int(datetime.now(timezone.utc).timestamp())
    return {
        "SamplingTargetDocuments": [
            {
                "RuleName": IN_MEMORY_RULE_NAME,
                "FixedRate": 1.0,
                "ReservoirQuota": 1,
                "ReservoirQuotaTTL": now_epoch + 3600,
                "Interval": 10,
            }
        ],
        "LastRuleModification": now_epoch - 60,
        "UnprocessedStatistics": [],
    }


def response_for_path(path: str) -> Tuple[int, Dict[str, Any]]:
    """Route an X-Ray rest-json request path to a fixture response."""
    if path.rstrip("/") == "/GetSamplingRules":
        return 200, sampling_rules_response()
    if path.rstrip("/") == "/SamplingTargets":
        return 200, sampling_targets_response()
    return 404, {
        "__type": "InvalidRequestException",
        "message": f"release-check sampling double has no route for {path!r}",
    }


def redact_headers(headers: Any) -> Dict[str, str]:
    """Return a JSON-safe copy of headers with credential material removed."""
    redacted: Dict[str, str] = {}
    items: Iterable[Tuple[Any, Any]]
    if hasattr(headers, "items"):
        items = headers.items()
    else:
        items = headers or []
    for key, value in items:
        key_s = str(key)
        if key_s.lower() in SENSITIVE_HEADER_KEYS:
            redacted[key_s] = "<redacted-in-process-only>"
        else:
            redacted[key_s] = str(value)
    return redacted


def safe_json_bytes(body: Any) -> Any:
    """Best-effort JSON decode of a request/response body for evidence."""
    if body is None:
        return None
    if isinstance(body, (bytes, bytearray)):
        raw = bytes(body)
    elif isinstance(body, str):
        raw = body.encode("utf-8")
    else:
        return body
    try:
        return json.loads(raw.decode("utf-8"))
    except Exception:
        return {"_raw_b64_sha256": hashlib.sha256(raw).hexdigest(), "bytes": len(raw)}


def parse_xray_udp_datagram(data: bytes) -> Dict[str, Any]:
    """Parse the X-Ray daemon UDP wire envelope used by UDPEmitter.

    Wire format: ``<protocol header json>\\n<segment json>``.
    """
    text = data.decode("utf-8", errors="replace")
    header: Any = None
    segment: Any = None
    newline = text.find("\n")
    if newline >= 0:
        try:
            header = json.loads(text[:newline])
        except Exception:
            header = {"raw_prefix": text[:newline][:200]}
        try:
            segment = json.loads(text[newline + 1 :])
        except Exception:
            segment = {"raw_payload_prefix": text[newline + 1 :][:500]}
    else:
        try:
            segment = json.loads(text)
        except Exception:
            segment = {"raw_payload_prefix": text[:500]}
    summary: Dict[str, Any] = {
        "bytes": len(data),
        "sha256": hashlib.sha256(data).hexdigest(),
        "protocol_header": header,
    }
    if isinstance(segment, dict):
        summary["segment"] = {
            key: segment.get(key)
            for key in ("name", "trace_id", "id", "parent_id", "sampled", "origin", "service")
            if key in segment
        }
        if "annotations" in segment:
            summary["segment"]["annotations"] = segment["annotations"]
    else:
        summary["segment"] = segment
    return summary
