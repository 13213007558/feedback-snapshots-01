"""ASGI app for the deployment-generation acceptance demo.

The lifespan startup registers one generation (``version`` 0) and installs a
*release hook* on Uvicorn's generation registry. Every request reads
``scope["state"]["version"]`` and uses the resource cached for that version:

* ``/fast`` - short JSON response with ``version``, ``resource`` and ``pid``.
* ``/stream`` - a slow response whose ``head`` and ``tail`` chunks each report
  the state observed at that moment, so a switch during the stream is visible.
* ``/release`` - the release log (every resource closed by the registry).
* ``/events`` - the admit/segment log with monotonic timestamps.

Resources are real files under ``LIFESPAN_DEMO_DIR``; one is opened per version
and closed exactly when the registry drops that version's generation.
"""

from __future__ import annotations

import asyncio
import json
import os
import time
from typing import Any

RELEASED: list[dict[str, Any]] = []
EVENTS: list[dict[str, Any]] = []
RESOURCES: dict[int, Resource] = {}
DIRECTORY = os.environ.get("LIFESPAN_DEMO_DIR", "/tmp/lifespan-demo-resources")


def now() -> dict[str, Any]:
    return {"wall": time.time(), "mono": time.monotonic()}


class Resource:
    """A stand-in for a database handle / pool belonging to one generation."""

    def __init__(self, version: int) -> None:
        os.makedirs(DIRECTORY, exist_ok=True)
        self.version = version
        self.path = os.path.join(DIRECTORY, f"resource-{version}.json")
        with open(self.path, "w", encoding="utf-8") as handle:
            json.dump({"version": version, "pid": os.getpid()}, handle)
        self.handle = open(self.path, encoding="utf-8")
        self.closed = False

    def close(self) -> None:
        if self.closed:
            return
        self.closed = True
        try:
            self.handle.close()
        except Exception:  # pragma: no cover
            pass
        record = {"kind": "release", "version": self.version, "path": self.path, **now()}
        RELEASED.append(record)


def resource_for(version: int) -> Resource:
    resource = RESOURCES.get(version)
    if resource is None:
        resource = Resource(version)
        RESOURCES[version] = resource
    return resource


def close_generation(state: dict[str, Any]) -> None:
    """Registry release hook: closes the resource for a dropped generation."""
    version = state.get("version")
    if isinstance(version, int):
        resource = RESOURCES.get(version)
        if resource is not None and not resource.closed:
            resource.close()


def record(kind: str, scope: dict[str, Any], **fields: Any) -> None:
    event = {"kind": kind, **now(), **fields}
    event["version"] = scope.get("state", {}).get("version")
    EVENTS.append(event)


def pid() -> int:
    return os.getpid()


class GenerationApp:
    def __init__(self) -> None:
        self.server = None  # set to the Uvicorn Server by the driver when available

    async def __call__(self, scope, receive, send) -> None:
        if scope["type"] == "lifespan":
            while True:
                message = await receive()
                if message["type"] == "lifespan.startup":
                    scope["state"].setdefault("version", 0)
                    resource_for(0)
                    registry = getattr(scope["state"], "_registry", None)
                    if registry is not None:
                        registry.release_hook = close_generation
                    await send({"type": "lifespan.startup.complete"})
                elif message["type"] == "lifespan.shutdown":
                    for resource in list(RESOURCES.values()):
                        resource.close()
                    await send({"type": "lifespan.shutdown.complete"})
                    return
            return
        path = scope["path"]
        if path == "/stream":
            await self.stream(scope, receive, send)
        elif path == "/release":
            await self.json(send, 200, RELEASED)
        elif path == "/events":
            await self.json(send, 200, EVENTS)
        else:
            await self.fast(scope, receive, send)

    async def json(self, send, status: int, payload: Any) -> None:
        body = json.dumps(payload, default=str).encode()
        await send(
            {
                "type": "http.response.start",
                "status": status,
                "headers": [(b"content-type", b"application/json"), (b"content-length", str(len(body)).encode())],
            }
        )
        await send({"type": "http.response.body", "body": body})

    def view(self, scope) -> dict[str, Any]:
        state = scope["state"]
        version = state.get("version")
        resource = resource_for(int(version)) if isinstance(version, int) else None
        return {
            "version": version,
            "resource": None if resource is None else resource.version,
            "resource_path": None if resource is None else resource.path,
            "pid": pid(),
        }

    async def fast(self, scope, receive, send) -> None:
        record("fast_admit", scope)
        await self.json(send, 200, self.view(scope))
        record("fast_done", scope)

    async def stream(self, scope, receive, send) -> None:
        delay = 0.8
        for part in scope["query_string"].decode().split("&"):
            if part.startswith("delay="):
                delay = float(part.split("=", 1)[1])
        head = self.view(scope)
        record("stream_admit", scope, delay=delay, part="head", view=head)
        await send({"type": "http.response.start", "status": 200, "headers": [(b"content-type", b"application/json")]})
        await send({"type": "http.response.body", "body": (json.dumps(head) + "\n").encode(), "more_body": True})
        await asyncio.sleep(delay)
        tail = self.view(scope)
        record("stream_tail", scope, delay=delay, part="tail", view=tail)
        await send({"type": "http.response.body", "body": (json.dumps(tail) + "\n").encode(), "more_body": False})


app = GenerationApp()
