"""aio-pika clients and RabbitMQ Management HTTP helpers for the cutover lab."""
from __future__ import annotations

import asyncio
import base64
import json
import os
import urllib.error
import urllib.parse
import urllib.request
from typing import Any

EXCHANGE = "files.tasks"
QUEUE = "files.import"
ROUTE = "files.new"
RETIRED_ROUTE = "files.retired"


def endpoints() -> dict[str, dict[str, Any]]:
    user = os.environ.get("LAB_USER", "lab")
    password = os.environ.get("LAB_PASSWORD", "lab")
    mgmt_port = int(os.environ.get("CUTOVER_MGMT_PORT", "15672"))
    result: dict[str, dict[str, Any]] = {}
    for side in ("old", "new"):
        host = os.environ[f"LAB_{side.upper()}_HOST"]
        port = int(os.environ.get("LAB_{}_PORT".format(side.upper()), "5672"))
        result[side] = {
            "host": host,
            "port": port,
            "mgmt_port": mgmt_port,
            "user": user,
            "password": password,
        }
    return result


def amqp_url(endpoint: dict[str, Any], **query: Any) -> str:
    params = "&".join(f"{k}={v}" for k, v in query.items())
    suffix = f"?{params}" if params else ""
    return (
        f"amqp://{endpoint['user']}:{endpoint['password']}"
        f"@{endpoint['host']}:{endpoint['port']}/{suffix}"
    )


class Management:
    """Minimal RabbitMQ Management API client using only the stdlib."""

    def __init__(self, endpoint: dict[str, Any], timeout: float = 2.0) -> None:
        token = base64.b64encode(
            f"{endpoint['user']}:{endpoint['password']}".encode()
        ).decode()
        self.base = (
            f"http://{endpoint['host']}:{endpoint['mgmt_port']}"
        )
        self.headers = {"Authorization": f"Basic {token}"}
        self.timeout = timeout

    def _get(self, path: str) -> Any:
        request = urllib.request.Request(self.base + path, headers=self.headers)
        with urllib.request.urlopen(request, timeout=self.timeout) as response:
            return json.loads(response.read().decode("utf-8"))

    async def get(self, path: str) -> Any:
        return await asyncio.to_thread(self._get, path)

    async def wait_ready(self) -> dict[str, Any]:
        for _ in range(120):
            try:
                overview = await self.get("/api/overview")
                if overview.get("rabbitmq_version"):
                    return overview
            except (
                urllib.error.URLError,
                OSError,
                TimeoutError,
                json.JSONDecodeError,
            ):
                pass
            await asyncio.sleep(0.25)
        raise RuntimeError(f"management API not ready at {self.base}")

    async def queue(self, queue: str = QUEUE) -> dict[str, Any] | None:
        vhost = urllib.parse.quote("/", safe="")
        path = f"/api/queues/{vhost}/{urllib.parse.quote(queue, safe='')}"
        try:
            return await self.get(path)
        except (
            urllib.error.HTTPError,
            urllib.error.URLError,
            OSError,
            TimeoutError,
            json.JSONDecodeError,
        ):
            return None

    async def bindings(self, queue: str = QUEUE) -> list[dict[str, Any]]:
        vhost = urllib.parse.quote("/", safe="")
        path = (
            f"/api/bindings/{vhost}/e/"
            f"{urllib.parse.quote(EXCHANGE, safe='')}/q/"
            f"{urllib.parse.quote(queue, safe='')}"
        )
        try:
            return await self.get(path)
        except (
            urllib.error.HTTPError,
            urllib.error.URLError,
            OSError,
            TimeoutError,
            json.JSONDecodeError,
        ):
            return []

    async def queues(self) -> list[dict[str, Any]]:
        vhost = urllib.parse.quote("/", safe="")
        try:
            pages = await self.get(f"/api/queues/{vhost}")
            return pages if isinstance(pages, list) else []
        except (
            urllib.error.HTTPError,
            urllib.error.URLError,
            OSError,
            TimeoutError,
            json.JSONDecodeError,
        ):
            return []

    async def queue_metrics(self, queue: str = QUEUE) -> dict[str, Any]:
        snapshot = await self.queue(queue)
        if not snapshot:
            return {
                "ready": None,
                "unacked": None,
                "consumers": None,
                "publish": None,
                "deliver": None,
                "ack": None,
            }
        stats = snapshot.get("message_stats") or {}
        return {
            "ready": int(snapshot.get("messages_ready") or 0),
            "unacked": int(snapshot.get("messages_unacknowledged") or 0),
            "consumers": int(
                snapshot.get("consumers", snapshot.get("consumer_count")) or 0
            ),
            "publish": int(stats.get("publish") or 0),
            "deliver": int(stats.get("deliver") or 0),
            "ack": int(stats.get("ack") or 0),
        }
