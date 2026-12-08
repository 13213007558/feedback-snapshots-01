"""Threaded HTTP service exposing reads and an online refresh endpoint."""
from __future__ import annotations

import json
import os
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

from sqlalchemy import text

from .dynamic_engine import DynamicEngine, RefreshInProgress, SessionConfig
from .schema import MARKER_TABLE


class RefreshController:
    """Coordinates refresh and records an auditable event timeline."""

    def __init__(self, dyn: DynamicEngine, schemas: dict[int, str]) -> None:
        self.dyn = dyn
        self.schemas = schemas
        self.events: list[dict] = []
        self._lock = threading.Lock()

    def refresh(self, generation: int) -> dict:
        schema = self.schemas[generation]
        config = SessionConfig(generation=generation, search_path=schema)
        try:
            stale = self.dyn.refresh(config)
        except RefreshInProgress as exc:
            return {"status": "busy", "error": str(exc)}
        event = {
            "event": "refresh",
            "generation": generation,
            "schema": schema,
            "stale_in_flight": stale,
            "pid": threading.current_thread().native_id,
        }
        with self._lock:
            self.events.append(event)
        return {"status": "ok", **event}

    def snapshot_events(self) -> list[dict]:
        with self._lock:
            return list(self.events)

    def reap_idle(self) -> dict:
        remaining = self.dyn.reap_idle()
        return {"status": "ok", "stale_remaining": remaining}


class _Handler(BaseHTTPRequestHandler):
    controller: RefreshController

    def log_message(self, fmt, *args):  # quiet, structured logging instead
        return

    def _send(self, payload: dict, status: int = 200) -> None:
        body = json.dumps(payload).encode()
        try:
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        except (BrokenPipeError, ConnectionResetError):
            # Client timed out and went away; nothing to do but stop handling.
            self.close_connection = True

    def do_GET(self) -> None:  # noqa: N802 (stdlib naming)
        parsed = urlparse(self.path)
        params = parse_qs(parsed.query)
        dyn = self.controller.dyn

        if parsed.path == "/health":
            self._send({"status": "ok", "generation": dyn.generation})
            return

        if parsed.path == "/pid":
            self._send({"pid": os.getpid(), "generation": dyn.generation})
            return

        if parsed.path == "/events":
            self._send({"events": self.controller.snapshot_events()})
            return

        if parsed.path == "/read":
            # Optional server-side pause keeps the transaction (and its
            # snapshot/GUCs) open while a cutover happens underneath it.
            hold = float(params.get("hold", ["0"])[0])
            req_id = params.get("id", [""])[0]
            with dyn.connect() as conn:
                before = conn.execute(text("show search_path")).scalar_one()
                gen_before = conn.execute(
                    text(f"select generation from {MARKER_TABLE} limit 1")
                ).scalar_one()
                if hold:
                    threading.Event().wait(hold)
                gen_after = conn.execute(
                    text(f"select generation from {MARKER_TABLE} limit 1")
                ).scalar_one()
                app_name = conn.execute(
                    text("select current_setting('application_name')")
                ).scalar_one()
            self._send(
                {
                    "id": req_id,
                    "search_path": before,
                    "resolved_generation": gen_before,
                    "stable_after_hold": gen_before == gen_after,
                    "backend_tag": app_name,
                    "pool_generation": dyn.generation,
                }
            )
            return

        if parsed.path == "/refresh":
            generation = int(params["generation"][0])
            result = self.controller.refresh(generation)
            self._send(result, 200 if result.get("status") == "ok" else 409)
            return

        if parsed.path == "/reap":
            result = self.controller.reap_idle()
            self._send(result)
            return

        self._send({"error": "not found"}, 404)


def build_server(
    dyn: DynamicEngine,
    schemas: dict[int, str],
    *,
    host: str = "127.0.0.1",
    port: int = 0,
) -> tuple[ThreadingHTTPServer, RefreshController]:
    controller = RefreshController(dyn, schemas)

    class Handler(_Handler):
        pass

    Handler.controller = controller
    httpd = ThreadingHTTPServer((host, port), Handler)
    httpd.daemon_threads = True
    return httpd, controller
