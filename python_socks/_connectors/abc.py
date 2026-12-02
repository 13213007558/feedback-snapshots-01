from __future__ import annotations

from typing import Any

from .._abc import AsyncSocketStream, SyncSocketStream
from .._resolution import ResolutionPlan
from .._types import ProxyType


class SyncConnector:
    def __init__(self, proxy_type: ProxyType) -> None:
        self._proxy_type = proxy_type

    def connect(
        self,
        stream: SyncSocketStream,
        host: str,
        port: int,
        resolution: ResolutionPlan | None = None,
    ) -> Any:
        raise NotImplementedError


class AsyncConnector:
    def __init__(self, proxy_type: ProxyType) -> None:
        self._proxy_type = proxy_type

    async def connect(
        self,
        stream: AsyncSocketStream,
        host: str,
        port: int,
        resolution: ResolutionPlan | None = None,
    ) -> Any:
        raise NotImplementedError
