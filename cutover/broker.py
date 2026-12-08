"""Connection wrapper for one real JetStream domain broker."""

from __future__ import annotations

import asyncio
import contextlib
from typing import Optional

import nats

from .config import Endpoint
from .util import get_logger

log = get_logger("broker")


class Broker:
    """A NATS connection to one broker/domain pair."""

    def __init__(self, endpoint: Endpoint, role: str = "app", error_sink: Optional[list[str]] = None):
        self.endpoint = endpoint
        self.role = role
        self.error_sink = error_sink if error_sink is not None else []
        self._nc: Optional[nats.NATS] = None

    @property
    def side(self) -> str:
        return self.endpoint.side

    async def connect(self) -> "Broker":
        async def error_cb(exc: Exception) -> None:
            message = f"{self.role}/{self.side}: {type(exc).__name__}: {exc}"
            log.warning("nats error callback: %s", message)
            self.error_sink.append(message)

        async def disconnected_cb() -> None:
            log.warning("%s/%s connection disconnected", self.role, self.side)

        async def reconnected_cb() -> None:
            log.info("%s/%s reconnected", self.role, self.side)

        self._nc = await nats.connect(
            self.endpoint.url,
            name=f"cutover-{self.role}-{self.side}",
            connect_timeout=8.0,
            allow_reconnect=True,
            reconnect_time_wait=0.5,
            max_reconnect_attempts=60,
            error_cb=error_cb,
            disconnected_cb=disconnected_cb,
            reconnected_cb=reconnected_cb,
        )
        log.info("connected %s -> %s (domain=%s)", self.role, self.endpoint.url, self.endpoint.domain)
        return self

    def js(self):
        if self._nc is None:
            raise RuntimeError(f"broker {self.side} not connected")
        return self._nc.jetstream(domain=self.endpoint.domain, timeout=10.0)

    @property
    def nc(self):
        return self._nc

    async def close(self) -> None:
        if self._nc is not None:
            try:
                await self._nc.close()
            except Exception:
                pass
            self._nc = None


async def wait_tcp(host: str, port: int, timeout_s: float = 30.0) -> None:
    deadline = asyncio.get_running_loop().time() + timeout_s
    while asyncio.get_running_loop().time() < deadline:
        try:
            _reader, writer = await asyncio.wait_for(asyncio.open_connection(host, port), timeout=2.0)
            writer.close()
            with contextlib.suppress(Exception):
                await writer.wait_closed()
            return
        except OSError:
            await asyncio.sleep(0.25)
    raise TimeoutError(f"broker {host}:{port} not reachable within {timeout_s}s")
