from __future__ import annotations

import asyncio
import ssl
import sys
import warnings
from typing import Any

from ...._connectors.factory_async import create_connector
from ...._diagnostics import (
    FAILURE_CANCELLED,
    FAILURE_CONNECT,
    FAILURE_ERROR,
    FAILURE_PROTOCOL,
    FAILURE_REJECTED,
    FAILURE_TIMEOUT,
    ChainDiagnostics,
    ChainPhase,
    HopLabel,
    HopTrace,
    NullHopTrace,
)
from ...._errors import (
    IncompleteReadError,
    ProxyConnectionError,
    ProxyError,
    ProxyTimeoutError,
)
from ...._helpers import parse_proxy_url
from ...._protocols.errors import ReplyError
from ...._types import ProxyType
from .._resolver import Resolver
from ._connect import connect_tcp
from ._stream import AsyncioSocketStream

if sys.version_info >= (3, 11):
    import asyncio as async_timeout
else:
    import async_timeout


DEFAULT_TIMEOUT = 60


async def _close_owned_stream(
    stream: AsyncioSocketStream,
    hop: HopTrace,
    label: HopLabel,
) -> None:
    """Close a stream still owned by ``label`` and record the ownership."""
    hop.note_closed(owner=label)
    await stream.close()


class AsyncioProxy:
    def __init__(  # noqa: PLR0913, PLR0917
        self,
        proxy_type: ProxyType,
        host: str,
        port: int,
        username: str | None = None,
        password: str | None = None,
        rdns: bool | None = None,  # noqa: FBT001
        proxy_ssl: ssl.SSLContext | None = None,
        forward: AsyncioProxy | None = None,
        loop: asyncio.AbstractEventLoop | None = None,
    ) -> None:
        if loop is not None:  # pragma: no cover
            warnings.warn(
                "The loop argument is deprecated "
                "and scheduled for removal in the future.",
                DeprecationWarning,
                stacklevel=2,
            )

        if loop is None:
            loop = asyncio.get_event_loop()

        self._loop = loop

        self._proxy_type = proxy_type
        self._proxy_host = host
        self._proxy_port = port
        self._username = username
        self._password = password
        self._rdns = rdns

        self._proxy_ssl = proxy_ssl
        self._forward = forward

        self._resolver = Resolver(loop=loop)

    async def connect(
        self,
        dest_host: str,
        dest_port: int,
        dest_ssl: ssl.SSLContext | None = None,
        timeout: float | None = None,
        *,
        diagnostics: ChainDiagnostics | None = None,
        _hop_label: HopLabel | None = None,
        **kwargs: Any,
    ) -> AsyncioSocketStream:
        if timeout is None:
            timeout = DEFAULT_TIMEOUT

        is_root_call = _hop_label is None
        if diagnostics is not None and is_root_call:
            diagnostics.begin_root(chain=self._forward is not None)

        label = _hop_label or (
            HopLabel.SECOND if self._forward is not None else HopLabel.FIRST
        )
        hop: HopTrace = (
            diagnostics.hop(label) if diagnostics is not None else NullHopTrace()
        )

        local_addr = kwargs.get("local_addr")
        try:
            try:
                async with async_timeout.timeout(timeout):
                    stream = await self._connect(
                        dest_host=dest_host,
                        dest_port=dest_port,
                        dest_ssl=dest_ssl,
                        local_addr=local_addr,
                        hop=hop,
                        diagnostics=diagnostics,
                        label=label,
                    )
            except asyncio.TimeoutError as e:
                raise ProxyTimeoutError(f"Proxy connection timed out: {timeout}") from e
        except BaseException as exc:
            if diagnostics is not None and is_root_call:
                diagnostics.finalize(exc)
            raise

        if diagnostics is not None and is_root_call:
            diagnostics.finalize(None)
        return stream

    async def _connect(  # noqa: PLR0912, C901
        self,
        dest_host: str,
        dest_port: int,
        *,
        dest_ssl: ssl.SSLContext | None = None,
        local_addr: tuple[str, int] | None = None,
        hop: HopTrace,
        diagnostics: ChainDiagnostics | None,
        label: HopLabel,
    ) -> AsyncioSocketStream:
        if self._forward is None:
            hop.start_phase(ChainPhase.CONNECT)
            try:
                stream = await connect_tcp(
                    host=self._proxy_host,
                    port=self._proxy_port,
                    loop=self._loop,
                    local_addr=local_addr,
                )
            except OSError as e:
                hop.fail_phase(ChainPhase.CONNECT, e, kind=FAILURE_CONNECT)
                raise ProxyConnectionError(
                    e.errno,
                    "Couldn't connect to proxy"
                    f" {self._proxy_host}:{self._proxy_port} [{e.strerror}]",
                ) from e
            hop.complete_phase(ChainPhase.CONNECT)
            hop.acquire_stream(stream)
        else:
            stream = await self._forward.connect(
                dest_host=self._proxy_host,
                dest_port=self._proxy_port,
                diagnostics=diagnostics,
                _hop_label=HopLabel.FIRST,
            )
            hop.receive_handoff(stream)
            if diagnostics is not None:
                diagnostics.record_handoff(HopLabel.FIRST, label, stream)

        try:
            if self._proxy_ssl is not None:
                hop.start_phase(ChainPhase.PROXY_TLS)
                stream = await stream.start_tls(
                    hostname=self._proxy_host,
                    ssl_context=self._proxy_ssl,
                )
                hop.complete_phase(ChainPhase.PROXY_TLS)
                hop.acquire_stream(stream)

            connector = create_connector(
                proxy_type=self._proxy_type,
                username=self._username,
                password=self._password,
                rdns=self._rdns,
                resolver=self._resolver,
            )
            hop.start_phase(ChainPhase.NEGOTIATE)

            await connector.connect(
                stream=stream,
                host=dest_host,
                port=dest_port,
            )
            hop.complete_phase(ChainPhase.NEGOTIATE)

            if dest_ssl is not None:
                hop.start_phase(ChainPhase.DEST_TLS)
                stream = await stream.start_tls(
                    hostname=dest_host,
                    ssl_context=dest_ssl,
                )
                hop.complete_phase(ChainPhase.DEST_TLS)
                hop.acquire_stream(stream)

            hop.complete()
            return stream
        except ReplyError as e:
            hop.fail_current(
                e,
                kind=FAILURE_REJECTED,
                error_code=e.error_code,
            )
            await _close_owned_stream(stream, hop, label)
            raise ProxyError(e, error_code=e.error_code) from e
        except IncompleteReadError as e:
            hop.fail_current(e, kind=FAILURE_PROTOCOL)
            await _close_owned_stream(stream, hop, label)
            raise ProxyError(e) from e
        except (asyncio.CancelledError, Exception) as e:
            if isinstance(e, asyncio.CancelledError):
                kind = FAILURE_CANCELLED
            elif isinstance(e, (asyncio.TimeoutError, TimeoutError)):
                kind = FAILURE_TIMEOUT
            else:
                kind = FAILURE_ERROR
            hop.fail_current(e, kind=kind)
            await _close_owned_stream(stream, hop, label)
            raise

    @classmethod
    def create(
        cls, *args: Any, **kwargs: Any
    ) -> AsyncioProxy:  # for backward compatibility
        return cls(*args, **kwargs)

    @classmethod
    def from_url(cls, url: str, **kwargs: Any) -> AsyncioProxy:
        url_args = parse_proxy_url(url)
        return cls(*url_args, **kwargs)
