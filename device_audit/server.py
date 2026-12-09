"""Optional stdlib HTTP front door for :class:`DeviceAuditService`.

This lets an external black-box driver exercise the same long-lived service
PID over HTTP (enable/revoke scoped audit, accept requests, query numbers,
inject slow output, reconcile).  The core guarantees do not depend on HTTP;
the in-process API and the pytest/drill entry points are the primary
verification surface.

Run::

    python -m device_audit.server --host 127.0.0.1 --port 8765 \
        --state-dir /tmp/device-audit-state
"""

from __future__ import annotations

import argparse
import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Optional
from urllib.parse import parse_qs, urlparse

from .service import (
    DEST_PUBLIC,
    DEST_STANDING,
    DEST_TEMP,
    DeviceAuditService,
)

DESTINATIONS = (DEST_PUBLIC, DEST_STANDING, DEST_TEMP)


class AuditHTTPServer(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True

    def __init__(self, address, handler_cls, service: DeviceAuditService, owns_service: bool):
        super().__init__(address, handler_cls)
        self.service = service
        self.owns_service = owns_service
        self._thread: Optional[threading.Thread] = None

    def start_in_thread(self) -> None:
        self._thread = threading.Thread(target=self.serve_forever, name="device-audit-http", daemon=True)
        self._thread.start()

    def stop(self) -> None:
        self.shutdown()
        self.server_close()
        if self._thread is not None:
            self._thread.join(timeout=5.0)
        if self.owns_service:
            self.service.close()


def make_handler(server: AuditHTTPServer):
    class Handler(BaseHTTPRequestHandler):
        server_version = "DeviceAudit/1.0"

        def log_message(self, fmt, *args):  # quiet by default; tests do not need access logs
            return

        def _send_json(self, status: int, payload: dict) -> None:
            body = json.dumps(payload, ensure_ascii=False, default=str).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def _read_json(self) -> dict:
            length = int(self.headers.get("Content-Length", 0) or 0)
            if length <= 0:
                return {}
            raw = self.rfile.read(length)
            try:
                data = json.loads(raw.decode("utf-8"))
            except json.JSONDecodeError as exc:
                raise ValueError("invalid JSON body: %s" % exc) from exc
            if not isinstance(data, dict):
                raise ValueError("JSON body must be an object")
            return data

        def _query_params(self) -> dict:
            parsed = urlparse(self.path)
            return {key: values[-1] for key, values in parse_qs(parsed.query).items()}

        def do_GET(self) -> None:  # noqa: N802
            service: DeviceAuditService = self.server.service
            path = urlparse(self.path).path.rstrip("/") or "/health"
            params = self._query_params()
            try:
                if path == "/health":
                    self._send_json(200, {"ok": True, "pid": service.pid})
                elif path == "/status":
                    self._send_json(200, service.status())
                elif path == "/query":
                    result = service.query(
                        destination=params.get("destination") or None,
                        group=params.get("group") or None,
                        request_id=params.get("request_id") or None,
                    )
                    self._send_json(200, {"count": result.count, "entries": result.to_dicts()})
                elif path == "/numbers":
                    destination = params.get("destination", DEST_PUBLIC)
                    if destination not in DESTINATIONS:
                        self._send_json(400, {"error": "unknown destination %r" % destination})
                        return
                    pairs = service.numbers(destination, params.get("group") or None)
                    self._send_json(200, {"destination": destination, "numbers": pairs})
                elif path == "/reconcile":
                    self._send_json(200, service.reconcile().to_dict())
                else:
                    self._send_json(404, {"error": "not found", "path": path})
            except Exception as exc:  # noqa: BLE001
                self._send_json(500, {"error": repr(exc)})

        def do_POST(self) -> None:  # noqa: N802
            service: DeviceAuditService = self.server.service
            path = urlparse(self.path).path.rstrip("/")
            try:
                data = self._read_json()
                if path == "/accept":
                    outcome = service.accept(
                        data["group"],
                        data.get("message"),
                        request_id=data.get("request_id"),
                        payload=data.get("payload"),
                    )
                    self._send_json(200, {
                        "request_id": outcome.request_id,
                        "global_seq": outcome.global_seq,
                        "group": outcome.group,
                        "group_seq": outcome.group_seq,
                        "rule_version": outcome.rule_version,
                        "planned": list(outcome.planned),
                        "pid": outcome.pid,
                    })
                elif path == "/audit/enable":
                    scope = service.enable_temporary_audit(data["group"])
                    self._send_json(200, {
                        "group": scope.group,
                        "handler_id": scope.handler_id,
                        "rule_version": scope.rule_version,
                        "pid": scope.pid,
                    })
                elif path == "/audit/revoke":
                    result = service.revoke_temporary_audit()
                    self._send_json(200, None if result is None else {
                        "group": result.group,
                        "handler_id": result.handler_id,
                        "rule_version": result.rule_version,
                        "pid": result.pid,
                        "drained": result.drained,
                    })
                elif path == "/slow":
                    destination = data.get("destination", DEST_PUBLIC)
                    if destination not in DESTINATIONS:
                        self._send_json(400, {"error": "unknown destination %r" % destination})
                        return
                    if "block" in data:
                        if data["block"]:
                            service.block_output(destination)
                        else:
                            service.release_output(destination)
                    if "delay_ms" in data:
                        service.set_output_delay(destination, float(data["delay_ms"]) / 1000.0)
                    self._send_json(200, service.status())
                elif path == "/drain":
                    service.drain(timeout=float(data.get("timeout", 30.0)))
                    self._send_json(200, {"drained": True, "status": service.status()})
                elif path == "/close":
                    self._send_json(200, {"closed": True})
                    threading.Thread(target=self.server.stop, daemon=True).start()
                else:
                    self._send_json(404, {"error": "not found", "path": path})
            except (KeyError, ValueError) as exc:
                self._send_json(400, {"error": str(exc)})
            except Exception as exc:  # noqa: BLE001
                self._send_json(500, {"error": repr(exc)})

    return Handler


def build_server(
    *,
    host: str = "127.0.0.1",
    port: int = 0,
    service: Optional[DeviceAuditService] = None,
    state_dir: Optional[str] = None,
    standing_groups=(),
) -> AuditHTTPServer:
    owns = service is None
    if service is None:
        service = DeviceAuditService(state_dir=state_dir, standing_groups=standing_groups)
    server = AuditHTTPServer((host, port), make_handler(None), service, owns)
    # The handler factory needs the server instance; rebind via class closure is
    # unnecessary because handlers access ``self.server``.
    return server


def serve_forever_cli(argv=None) -> int:
    parser = argparse.ArgumentParser(description="Device audit HTTP service")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8765)
    parser.add_argument("--state-dir", default=None)
    parser.add_argument("--standing-groups", default="", help="comma-separated permanent audit groups")
    args = parser.parse_args(argv)

    standing = [group.strip() for group in args.standing_groups.split(",") if group.strip()]
    state_dir = args.state_dir or str(Path.cwd() / "device-audit-state")
    service = DeviceAuditService(state_dir=state_dir, standing_groups=standing)
    server = AuditHTTPServer((args.host, args.port), make_handler(None), service, True)
    print("device-audit listening on http://%s:%d (pid=%d, state=%s)" % (
        args.host, server.server_address[1], service.pid, state_dir), flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.stop()
    return 0


if __name__ == "__main__":
    raise SystemExit(serve_forever_cli())
