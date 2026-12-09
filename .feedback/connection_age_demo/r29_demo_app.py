"""ASGI app for the R29 connection-max-age acceptance demo.

Same application is served by the h11 and httptools backends. It records a
JSONL timeline (with the server-side client port as the connection id) and
provides a fast endpoint, a streaming slow endpoint whose head and tail are
sent around a delay, and a pid endpoint used to prove the setting changes in
the original process.
"""

from __future__ import annotations

import json
import os
import time
from urllib.parse import parse_qs, urlparse

EVENT_LOG = os.environ.get("R29_EVENT_LOG")


def _record(event: str, scope: dict, **extra: object) -> None:
    if not EVENT_LOG:
        return
    client = scope.get("client") or ("?", 0)
    row = {
        "event": event,
        "monotonic": round(time.monotonic(), 6),
        "wall": round(time.time(), 6),
        "pid": os.getpid(),
        "client_host": client[0],
        "client_port": client[1],
        "path": scope.get("path"),
        "method": scope.get("method"),
        **extra,
    }
    try:
        with open(EVENT_LOG, "a", encoding="utf-8") as handle:
            handle.write(json.dumps(row, ensure_ascii=False) + "\n")
    except OSError:
        pass


def _json_bytes(payload: dict) -> bytes:
    return json.dumps(payload, ensure_ascii=False).encode("utf-8")


async def app(scope, receive, send):
    if scope["type"] != "http":
        return

    parsed = urlparse(scope["path"])
    path = parsed.path
    query_string = scope.get("query_string", b"")
    if isinstance(query_string, bytes):
        query_string = query_string.decode("ascii", errors="replace")
    query = parse_qs(query_string)
    _record("request_start", scope, query=query_string)

    if path == "/pid":
        body = _json_bytes({"pid": os.getpid()})
        await send(
            {
                "type": "http.response.start",
                "status": 200,
                "headers": [
                    (b"content-type", b"application/json"),
                    (b"content-length", str(len(body)).encode()),
                ],
            }
        )
        await send({"type": "http.response.body", "body": body, "more_body": False})
        _record("response_complete", scope, bytes=len(body))
        return

    if path == "/fast":
        body = b"fast-ok"
        await send(
            {
                "type": "http.response.start",
                "status": 200,
                "headers": [
                    (b"content-type", b"text/plain"),
                    (b"content-length", str(len(body)).encode()),
                ],
            }
        )
        await send({"type": "http.response.body", "body": body, "more_body": False})
        _record("response_complete", scope, bytes=len(body))
        return

    if path == "/slow":
        delay = float(query.get("delay", ["0.8"])[0])
        tag = query.get("tag", ["untagged"])[0]
        head = f"HEAD:{tag}:".encode()
        tail = f":TAIL:{tag}".encode()
        # No content-length: the server frames this with chunked encoding and
        # flushes the head chunk before the deliberate delay.
        await send(
            {
                "type": "http.response.start",
                "status": 200,
                "headers": [(b"content-type", b"text/plain")],
            }
        )
        await send({"type": "http.response.body", "body": head, "more_body": True})
        _record("slow_head_sent", scope, tag=tag, head=head.decode())
        await _sleep(delay)
        await send({"type": "http.response.body", "body": tail, "more_body": False})
        _record("slow_tail_sent", scope, tag=tag, tail=tail.decode())
        return

    body = b"not-found"
    await send(
        {
            "type": "http.response.start",
            "status": 404,
            "headers": [
                (b"content-type", b"text/plain"),
                (b"content-length", str(len(body)).encode()),
            ],
        }
    )
    await send({"type": "http.response.body", "body": body, "more_body": False})
    _record("response_complete", scope, status=404)


async def _sleep(seconds: float) -> None:
    import asyncio

    await asyncio.sleep(seconds)
