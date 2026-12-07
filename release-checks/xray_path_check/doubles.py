"""Real loopback receiver doubles for the release path check.

* ``SamplingTcpDouble`` is an HTTP server that emulates the X-Ray daemon's
  TCP role: the SDK's botocore X-Ray client posts rest-json requests to it
  (``/GetSamplingRules``, ``/SamplingTargets``).  It serves the in-memory
  rule fixture and records every request with the receiver bind address.
* ``SegmentUdpDouble`` is a UDP listener that emulates the X-Ray daemon's
  UDP role and records every X-Ray protocol datagram (segment document).

Both doubles run in daemon threads inside the orchestrator process.  They
are only used when the sandbox/host permits binding local ports; otherwise
the orchestrator falls back to the transport-seam capture in ``seams.py``
which drives the same real SDK code without socket syscalls.
"""

from __future__ import annotations

import json
import socket
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any, Dict, List, Optional

from .fixture import (
    parse_xray_udp_datagram,
    redact_headers,
    response_for_path,
    safe_json_bytes,
    utc_now_iso,
)


class EventLog:
    """Thread-safe ordered capture log with stage cursors."""

    def __init__(self, receiver_id: str):
        self.receiver_id = receiver_id
        self._events: List[Dict[str, Any]] = []
        self._lock = threading.Lock()

    def add(self, event: Dict[str, Any]) -> Dict[str, Any]:
        event["seq"] = len(self._events) + 1
        with self._lock:
            self._events.append(event)
        return event

    def cursor(self) -> int:
        with self._lock:
            return len(self._events)

    def since(self, cursor: int) -> List[Dict[str, Any]]:
        with self._lock:
            return [dict(event) for event in self._events[cursor:]]

    def all(self) -> List[Dict[str, Any]]:
        return self.since(0)


class _SamplingHandler(BaseHTTPRequestHandler):
    server_version = "XrayPathCheckSamplingDouble/1.0"
    protocol_version = "HTTP/1.1"

    # Silence default access logging; the event log is the evidence.
    def log_message(self, fmt: str, *args: Any) -> None:  # noqa: D401
        return

    def _handle(self) -> None:
        length = int(self.headers.get("Content-Length") or 0)
        body_raw = self.rfile.read(length) if length > 0 else b""
        status, payload = response_for_path(self.path)
        event = {
            "observed_at_utc": utc_now_iso(),
            "kind": "sampling-request",
            "capture": "socket-double",
            "role": "sampling-control",
            "receiver_id": self.server.receiver_id,  # type: ignore[attr-defined]
            "receiver_bind": {"ip": self.server.server_address[0],
                              "port": self.server.server_address[1]},  # type: ignore[attr-defined]
            "peer": {"ip": self.client_address[0], "port": self.client_address[1]},
            "method": self.command,
            "path": self.path,
            "url": f"http://{self.server.server_address[0]}:{self.server.server_address[1]}{self.path}",  # type: ignore[attr-defined]
            "headers": redact_headers(self.headers),
            "request_body": safe_json_bytes(body_raw),
            "response_status": status,
            "response_rule_names": [
                record["SamplingRule"]["RuleName"]
                for record in payload.get("SamplingRuleRecords", [])
            ],
        }
        self.server.event_log.add(event)  # type: ignore[attr-defined]
        data = json.dumps(payload).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(data)

    def do_POST(self) -> None:  # noqa: N802
        try:
            self._handle()
        except Exception as exc:  # pragma: no cover - defensive
            self.server.event_log.add({  # type: ignore[attr-defined]
                "observed_at_utc": utc_now_iso(),
                "kind": "double-error",
                "receiver_id": getattr(self.server, "receiver_id", "?"),
                "error": repr(exc),
            })
            try:
                self.send_response(500)
                self.send_header("Content-Length", "0")
                self.end_headers()
            except Exception:
                pass

    def do_GET(self) -> None:  # noqa: N802
        # Health/identity probe for operators.
        body = json.dumps({
            "double": "sampling-control",
            "receiver_id": self.server.receiver_id,  # type: ignore[attr-defined]
            "listening": list(self.server.server_address),  # type: ignore[attr-defined]
        }).encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


class SamplingTcpDouble:
    """HTTP receiver standing in for the X-Ray daemon TCP sampling proxy."""

    def __init__(self, receiver_id: str, host: str, port: int):
        self.receiver_id = receiver_id
        self.host = host
        self.port = port
        self.event_log = EventLog(receiver_id)
        self._server = ThreadingHTTPServer((host, port), _SamplingHandler)
        self._server.receiver_id = receiver_id  # type: ignore[attr-defined]
        self._server.event_log = self.event_log  # type: ignore[attr-defined]
        self._thread = threading.Thread(
            target=self._server.serve_forever,
            name=f"sampling-double-{receiver_id}",
            daemon=True,
        )
        self._thread.start()

    @property
    def bind_address(self) -> Dict[str, Any]:
        return {"ip": self._server.server_address[0], "port": self._server.server_address[1]}

    def close(self) -> None:
        try:
            self._server.shutdown()
        finally:
            self._server.server_close()


class SegmentUdpDouble:
    """UDP receiver standing in for the X-Ray daemon UDP segment endpoint."""

    def __init__(self, receiver_id: str, host: str, port: int):
        self.receiver_id = receiver_id
        self.host = host
        self.port = port
        self.event_log = EventLog(receiver_id)
        self._sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self._sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self._sock.bind((host, port))
        self._sock.settimeout(0.5)
        self._stop = threading.Event()
        self._thread = threading.Thread(
            target=self._recv_loop,
            name=f"udp-double-{receiver_id}",
            daemon=True,
        )
        self._thread.start()

    @property
    def bind_address(self) -> Dict[str, Any]:
        return {"ip": self._sock.getsockname()[0], "port": self._sock.getsockname()[1]}

    def _recv_loop(self) -> None:
        while not self._stop.is_set():
            try:
                data, source = self._sock.recvfrom(65535)
            except socket.timeout:
                continue
            except OSError:
                return
            parsed = parse_xray_udp_datagram(data)
            event = {
                "observed_at_utc": utc_now_iso(),
                "kind": "segment-datagram",
                "capture": "socket-double",
                "role": "segment-emission",
                "receiver_id": self.receiver_id,
                "receiver_bind": self.bind_address,
                "source": {"ip": source[0], "port": source[1]},
                **parsed,
            }
            self.event_log.add(event)

    def close(self) -> None:
        self._stop.set()
        try:
            self._sock.close()
        except OSError:
            pass
        self._thread.join(timeout=2)


class DoubleFleet:
    """All four receivers for the fixed address plan."""

    def __init__(self, plan) -> None:  # noqa: ANN001
        self.sampling_old = SamplingTcpDouble(
            plan.sampling_old.receiver_id, plan.sampling_old.host, plan.sampling_old.port
        )
        self.segment_approved = SegmentUdpDouble(
            plan.segment_approved.receiver_id,
            plan.segment_approved.host,
            plan.segment_approved.port,
        )
        self.sampling_new = SamplingTcpDouble(
            plan.sampling_new.receiver_id, plan.sampling_new.host, plan.sampling_new.port
        )
        self.segment_new = SegmentUdpDouble(
            plan.segment_new.receiver_id, plan.segment_new.host, plan.segment_new.port
        )
        self.by_id: Dict[str, Any] = {
            plan.sampling_old.receiver_id: self.sampling_old,
            plan.segment_approved.receiver_id: self.segment_approved,
            plan.sampling_new.receiver_id: self.sampling_new,
            plan.segment_new.receiver_id: self.segment_new,
        }

    def cursors(self) -> Dict[str, int]:
        return {rid: double.event_log.cursor() for rid, double in self.by_id.items()}

    def new_events(self, cursors: Dict[str, int]) -> Dict[str, List[Dict[str, Any]]]:
        return {
            rid: double.event_log.since(cursors[rid])
            for rid, double in self.by_id.items()
        }

    def close(self) -> None:
        for double in self.by_id.values():
            double.close()
