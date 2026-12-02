from __future__ import annotations

import socket
import ssl
from typing import Any

from ..._connectors.factory_sync import create_connector
from ..._diagnostics import (
    FAILURE_CONNECT,
    FAILURE_PROTOCOL,
    FAILURE_REJECTED,
    FAILURE_TIMEOUT,
    ChainDiagnostics,
    ChainPhase,
    HopLabel,
    HopTrace,
    NullHopTrace,
)
from ..._errors import (
    IncompleteReadError,
    ProxyConnectionError,
    ProxyError,
    ProxyTimeoutError,
)
from ..._helpers import parse_proxy_url
from ..._protocols.errors import ReplyError
from ..._types import ProxyType
from .._resolver import SyncResolver
from ._connect import connect_tcp
from ._stream import SyncSocketStream

DEFAULT_TIMEOUT = 60


def _close_owned_stream(
    stream: SyncSocketStream,
    hop: HopTrace,
    label: HopLabel,
) -> None:
    """Close a stream still owned by ``label`` and record the ownership."""
    hop.note_closed(owner=label)
    stream.close()


class SyncProxy:
    def __init__(
        self,
        proxy_type: ProxyType,
        host: str,
        port: int,
        username: str | None = None,
        password: str | None = None,
        rdns: bool | None = None,  # noqa: FBT001
        proxy_ssl: ssl.SSLContext | None = None,
        forward: SyncProxy | None = None,
    ) -> None:
        self._proxy_type = proxy_type
        self._proxy_host = host
        self._proxy_port = port
        self._username = username
        self._password = password
        self._rdns = rdns
        self._proxy_ssl = proxy_ssl
        self._forward = forward

        self._resolver = SyncResolver()

    def connect(
        self,
        dest_host: str,
        dest_port: int,
        dest_ssl: ssl.SSLContext | None = None,
        timeout: float | None = None,
        *,
        diagnostics: ChainDiagnostics | None = None,
        _hop_label: HopLabel | None = None,
        **kwargs: Any,
    ) -> SyncSocketStream:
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

        try:
            stream = self._connect(
                dest_host=dest_host,
                dest_port=dest_port,
                dest_ssl=dest_ssl,
                timeout=timeout,
                local_addr=kwargs.get("local_addr"),
                hop=hop,
                diagnostics=diagnostics,
                label=label,
            )
        except BaseException as exc:
            if diagnostics is not None and is_root_call:
                diagnostics.finalize(exc)
            raise

        if diagnostics is not None and is_root_call:
            diagnostics.finalize(None)
        return stream

    def _connect(  # noqa: PLR0913
        self,
        dest_host: str,
        dest_port: int,
        *,
        dest_ssl: ssl.SSLContext | None,
        timeout: float,
        local_addr: tuple[str, int] | None,
        hop: HopTrace,
        diagnostics: ChainDiagnostics | None,
        label: HopLabel,
    ) -> SyncSocketStream:
        if self._forward is None:
            hop.start_phase(ChainPhase.CONNECT)
            try:
                stream = connect_tcp(
                    host=self._proxy_host,
                    port=self._proxy_port,
                    timeout=timeout,
                    local_addr=local_addr,
                )
            except OSError as e:
                hop.fail_phase(ChainPhase.CONNECT, e, kind=FAILURE_CONNECT)
                msg = (
                    f"Could not connect to proxy "
                    f"{self._proxy_host}:{self._proxy_port} [{e.strerror}]"
                )
                raise ProxyConnectionError(e.errno, msg) from e
            hop.complete_phase(ChainPhase.CONNECT)
            hop.acquire_stream(stream)
        else:
            stream = self._forward.connect(
                dest_host=self._proxy_host,
                dest_port=self._proxy_port,
                timeout=timeout,
                diagnostics=diagnostics,
                _hop_label=HopLabel.FIRST,
            )
            hop.receive_handoff(stream)
            if diagnostics is not None:
                diagnostics.record_handoff(HopLabel.FIRST, label, stream)

        try:
            if self._proxy_ssl is not None:
                hop.start_phase(ChainPhase.PROXY_TLS)
                stream = stream.start_tls(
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
            connector.connect(
                stream=stream,
                host=dest_host,
                port=dest_port,
            )
            hop.complete_phase(ChainPhase.NEGOTIATE)

            if dest_ssl is not None:
                hop.start_phase(ChainPhase.DEST_TLS)
                stream = stream.start_tls(
                    hostname=dest_host,
                    ssl_context=dest_ssl,
                )
                hop.complete_phase(ChainPhase.DEST_TLS)
                hop.acquire_stream(stream)

            hop.complete()
            return stream

        except socket.timeout as e:
            hop.fail_current(e, kind=FAILURE_TIMEOUT)
            _close_owned_stream(stream, hop, label)
            raise ProxyTimeoutError(f"Proxy connection timed out: {timeout}") from e
        except ReplyError as e:
            hop.fail_current(
                e,
                kind=FAILURE_REJECTED,
                error_code=e.error_code,
            )
            _close_owned_stream(stream, hop, label)
            raise ProxyError(e, error_code=e.error_code) from e
        except IncompleteReadError as e:
            hop.fail_current(e, kind=FAILURE_PROTOCOL)
            _close_owned_stream(stream, hop, label)
            raise ProxyError(e) from e
        except Exception as e:
            hop.fail_current(e)
            _close_owned_stream(stream, hop, label)
            raise

    @classmethod
    def create(
        cls, *args: Any, **kwargs: Any
    ) -> SyncProxy:  # for backward compatibility
        return cls(*args, **kwargs)

    @classmethod
    def from_url(cls, url: str, **kwargs: Any) -> SyncProxy:
        url_args = parse_proxy_url(url)
        return cls(*url_args, **kwargs)
