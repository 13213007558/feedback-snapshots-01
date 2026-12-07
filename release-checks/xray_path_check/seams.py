"""In-process transport seams used when local socket binding is blocked.

The Seatbelt sandbox of this verification environment denies ``bind``,
``connect`` and ``sendto`` with EPERM, so the real loopback doubles cannot
be started here.  The release kit still needs evidence from the *real* SDK
code paths; these seams sit at the SDK's own transport boundaries and
record the exact destination the SDK selected:

* ``RecordingUdpSocket`` replaces ``UDPEmitter._socket``.  The real
  ``UDPEmitter.send_entity`` serializes the genuine segment document and
  calls ``sendto(payload, (self._ip, self._port))``; the seam records that
  destination and payload without issuing a socket syscall.
* ``RecordingHttpSession`` replaces the botocore client's
  ``_endpoint.http_session``.  Botocore still performs full request
  serialization against the real client ``endpoint_url`` (the address
  derived from ``DaemonConfig.tcp_*``); the seam records the prepared
  request URL/headers/body and returns the in-memory fixture response, so
  the real connector parses rules and the real RuleCache loads them.

In a normal release environment ``orchestrator`` uses the socket doubles
instead; both backends produce the same phase-record schema and run the
same assertions.
"""

from __future__ import annotations

from typing import Any, Dict, List

from botocore.awsrequest import AWSResponse

from .fixture import (
    parse_xray_udp_datagram,
    redact_headers,
    response_for_path,
    safe_json_bytes,
    utc_now_iso,
)


class _FakeRawResponse:
    def __init__(self, payload: bytes):
        self._payload = payload

    def stream(self):
        yield self._payload

    def read(self) -> bytes:
        return self._payload


class RecordingUdpSocket:
    """Drop-in for the subset of ``socket.socket`` used by UDPEmitter."""

    def __init__(self, events: List[Dict[str, Any]]):
        self._events = events
        self._seq = 0

    def setblocking(self, _flag: bool) -> None:
        return None

    def sendto(self, data: bytes, address: tuple) -> int:
        self._seq += 1
        parsed = parse_xray_udp_datagram(bytes(data))
        event = {
            "observed_at_utc": utc_now_iso(),
            "seq": self._seq,
            "kind": "segment-datagram",
            "capture": "in-process-udp-seam",
            "role": "segment-emission",
            "receiver_id": "in-process-udp-seam",
            "destination": {"ip": address[0], "port": address[1]},
            "source": {"ip": "in-process", "port": None},
            **parsed,
        }
        self._events.append(event)
        return len(data)

    def close(self) -> None:
        return None


class RecordingHttpSession:
    """Botocore HTTP session stand-in that records and answers locally."""

    def __init__(self, events: List[Dict[str, Any]]):
        self._events = events
        self._seq = 0

    def send(self, request: Any) -> AWSResponse:
        self._seq += 1
        url = str(getattr(request, "url", ""))
        path = url.split("?", 1)[0]
        if "://" in path:
            path = "/" + path.split("://", 1)[1].split("/", 1)[1] if "/" in path.split("://", 1)[1] else "/"
        body = getattr(request, "body", None)
        status, payload = response_for_path(path)
        event = {
            "observed_at_utc": utc_now_iso(),
            "seq": self._seq,
            "kind": "sampling-request",
            "capture": "in-process-http-seam",
            "role": "sampling-control",
            "receiver_id": "in-process-http-seam",
            "destination": _destination_from_url(url),
            "url": url,
            "method": str(getattr(request, "method", "POST")),
            "path": path,
            "headers": redact_headers(getattr(request, "headers", {})),
            "request_body": safe_json_bytes(body),
            "response_status": status,
            "response_rule_names": [
                record["SamplingRule"]["RuleName"]
                for record in payload.get("SamplingRuleRecords", [])
            ],
        }
        self._events.append(event)
        import json

        raw = json.dumps(payload).encode("utf-8")
        return AWSResponse(
            url=url,
            status_code=status,
            headers={"Content-Type": "application/json"},
            raw=_FakeRawResponse(raw),
        )

    def close(self) -> None:
        return None


def _destination_from_url(url: str) -> Dict[str, Any]:
    """Extract ``{ip, port}`` from ``http://host:port/path``."""
    rest = url.split("://", 1)[-1]
    authority = rest.split("/", 1)[0]
    if ":" in authority:
        host, port = authority.rsplit(":", 1)
        try:
            return {"ip": host, "port": int(port)}
        except ValueError:
            return {"ip": host, "port": None}
    return {"ip": authority, "port": 80}
