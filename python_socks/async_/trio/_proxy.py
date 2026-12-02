from __future__ import annotations

from collections.abc import Callable
from typing import Any

import trio

from ..._connectors.factory_async import create_connector
from ..._errors import (
    IncompleteReadError,
    ProxyConnectionError,
    ProxyError,
    ProxyTimeoutError,
)
from ..._helpers import parse_proxy_url
from ..._protocols.errors import ReplyError
from ..._resolution import ResolutionPlan, plan_resolution
from ..._types import ProxyType
from ._connect import connect_tcp
from ._resolver import Resolver
from ._stream import TrioSocketStream

DEFAULT_TIMEOUT = 60


class TrioProxy:
    def __init__(  # noqa: PLR0913, PLR0917
        self,
        proxy_type: ProxyType,
        host: str,
        port: int,
        username: str | None = None,
        password: str | None = None,
        rdns: bool | None = None,  # noqa: FBT001
        forward: TrioProxy | None = None,
        resolve_locally: bool | None = None,  # noqa: FBT001
        on_resolution: Callable[[ResolutionPlan], None] | None = None,
    ) -> None:
        self._proxy_type = proxy_type
        self._proxy_host = host
        self._proxy_port = port
        self._password = password
        self._username = username
        self._rdns = rdns
        self._forward = forward
        self._resolve_locally = resolve_locally
        self._on_resolution = on_resolution

        self._resolver = Resolver()

    async def connect(
        self,
        dest_host: str,
        dest_port: int,
        timeout: float | None = None,
        resolve_locally: bool | None = None,  # noqa: FBT001
        **kwargs: Any,
    ) -> trio.socket.SocketType:
        if timeout is None:
            timeout = DEFAULT_TIMEOUT

        local_addr = kwargs.get("local_addr")
        try:
            with trio.fail_after(timeout):
                return await self._connect(
                    dest_host=dest_host,
                    dest_port=dest_port,
                    local_addr=local_addr,
                    resolve_locally=resolve_locally,
                )
        except trio.TooSlowError as e:
            raise ProxyTimeoutError(f"Proxy connection timed out: {timeout}") from e

    async def _connect(
        self,
        dest_host: str,
        dest_port: int,
        local_addr: tuple[str, int] | None = None,
        resolve_locally: bool | None = None,  # noqa: FBT001
    ) -> trio.socket.SocketType:
        if self._forward is not None:
            sock = await self._forward.connect(
                dest_host=self._proxy_host,
                dest_port=self._proxy_port,
                timeout=None,
            )
        else:
            try:
                sock = await connect_tcp(
                    host=self._proxy_host,
                    port=self._proxy_port,
                    local_addr=local_addr,
                )
            except OSError as e:
                msg = (
                    f"Could not connect to proxy "
                    f"{self._proxy_host}:{self._proxy_port} [{e.strerror}]"
                )
                raise ProxyConnectionError(e.errno, msg) from e

        stream = TrioSocketStream(sock=sock)

        try:
            connector = create_connector(
                proxy_type=self._proxy_type,
                username=self._username,
                password=self._password,
                rdns=self._rdns,
                resolver=self._resolver,
            )
            plan = plan_resolution(
                proxy_type=self._proxy_type,
                host=dest_host,
                rdns=self._rdns,
                resolve_locally=(
                    self._resolve_locally if resolve_locally is None else resolve_locally
                ),
            )
            if self._on_resolution is not None:
                self._on_resolution(plan)

            await connector.connect(
                stream=stream,
                host=dest_host,
                port=dest_port,
                resolution=plan,
            )
            return sock

        except ReplyError as e:
            await stream.close()
            raise ProxyError(e, error_code=e.error_code) from e
        except IncompleteReadError as e:
            await stream.close()
            raise ProxyError(e) from e
        except BaseException:  # trio.Cancelled...
            with trio.CancelScope(shield=True):
                await stream.close()
            raise

    def resolution_plan(
        self,
        dest_host: str,
        resolve_locally: bool | None = None,  # noqa: FBT001
    ) -> ResolutionPlan:
        return plan_resolution(
            proxy_type=self._proxy_type,
            host=dest_host,
            rdns=self._rdns,
            resolve_locally=(
                self._resolve_locally if resolve_locally is None else resolve_locally
            ),
        )

    @classmethod
    def create(
        cls, *args: Any, **kwargs: Any
    ) -> TrioProxy:  # for backward compatibility
        return cls(*args, **kwargs)

    @classmethod
    def from_url(cls, url: str, **kwargs: Any) -> TrioProxy:
        url_args = parse_proxy_url(url)
        return cls(*url_args, **kwargs)
