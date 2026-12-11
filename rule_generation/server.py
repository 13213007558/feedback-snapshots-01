"""Run the rule-generation Falcon ASGI service under Uvicorn.

Programmatic helper used by the acceptance runner and tests::

    async with start_server(app) as (base_url, port, server):
        ...

Standalone terminal service::

    python -m rule_generation.server --host 127.0.0.1 --port 8765

The standalone process prints a ``RULE_GENERATION_READY`` line once the
listening socket is bound, then streams attribution trace lines to stderr.
"""

from __future__ import annotations

import argparse
import asyncio
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from contextlib import suppress

import uvicorn

from .service import RuleSwitchService


@asynccontextmanager
async def start_server(
    app: object,
    *,
    host: str = '127.0.0.1',
    port: int = 0,
    log_level: str = 'warning',
) -> AsyncIterator[tuple[str, int, uvicorn.Server]]:
    """Start Uvicorn on an ephemeral (or given) port and yield base URL."""
    config = uvicorn.Config(
        app,  # type: ignore[arg-type]
        host=host,
        port=port,
        log_level=log_level,
        ws='websockets',
    )
    server = uvicorn.Server(config)
    serve_task = asyncio.create_task(server.serve())
    try:
        actual_port = await _wait_for_socket(server, serve_task)
        base_url = f'http://{host}:{actual_port}'
        yield base_url, actual_port, server
    finally:
        server.should_exit = True
        try:
            await asyncio.wait_for(serve_task, timeout=10.0)
        except (asyncio.TimeoutError, asyncio.CancelledError, Exception):
            serve_task.cancel()
            with suppress(asyncio.CancelledError, Exception):
                await serve_task


async def _wait_for_socket(
    server: uvicorn.Server, serve_task: asyncio.Task[None], *, attempts: int = 500
) -> int:
    """Wait until Uvicorn bound its listening socket and return the port."""
    for _ in range(attempts):
        if server.started and server.servers:
            sockets = server.servers[0].sockets
            if sockets:
                return int(sockets[0].getsockname()[1])
        if serve_task.done():
            await serve_task  # re-raise startup failure
        await asyncio.sleep(0.02)
    raise RuntimeError('uvicorn server did not bind a listening socket')


def build_argument_parser() -> argparse.ArgumentParser:
    """Build the standalone server CLI parser."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--host', default='127.0.0.1')
    parser.add_argument('--port', type=int, default=8765)
    parser.add_argument('--tick-interval', type=float, default=0.02)
    parser.add_argument('--trace-file', default=None)
    parser.add_argument('--no-echo-trace', action='store_true')
    return parser


async def _amain(args: argparse.Namespace) -> int:
    service = RuleSwitchService(
        tick_interval=args.tick_interval,
        echo_trace=not args.no_echo_trace,
        trace_path=args.trace_file,
    )
    app = service.create_app()
    service.hub.start_feed()
    try:
        async with start_server(
            app, host=args.host, port=args.port, log_level='info'
        ) as (base_url, actual_port, server):
            print(
                'RULE_GENERATION_READY '
                f'host={args.host} port={actual_port} base={base_url} '
                f'ws_producer=ws://{args.host}:{actual_port}/ws/producer '
                f'ws_console=ws://{args.host}:{actual_port}/ws/console',
                flush=True,
            )
            while not server.should_exit:
                await asyncio.sleep(0.2)
    finally:
        await service.hub.stop_feed()
        service.trace.close()
    return 0


def main(argv: list[str] | None = None) -> int:
    """Entry point for ``python -m rule_generation.server``."""
    args = build_argument_parser().parse_args(argv)
    try:
        return asyncio.run(_amain(args))
    except KeyboardInterrupt:
        return 0


if __name__ == '__main__':
    raise SystemExit(main())
