"""Service entry point.

Environment:
  DATABASE_URL   psycopg:// connection string (required)
  POOL_SIZE      QueuePool pool_size (default 8)
  MAX_OVERFLOW   QueuePool max_overflow (default 8)
  REFRESH_OVERFLOW  extra backends allowed during a cutover (default 4)
  HTTP_HOST / HTTP_PORT
"""
from __future__ import annotations

import os
import sys

from .dynamic_engine import DynamicEngine, SessionConfig
from .schema import bootstrap
from .service import build_server

SCHEMAS = {1: "app_v1", 2: "app_v2", 3: "app_v3"}


def main() -> int:
    url = os.environ["DATABASE_URL"]
    pool_size = int(os.environ.get("POOL_SIZE", "8"))
    max_overflow = int(os.environ.get("MAX_OVERFLOW", "8"))
    refresh_overflow = int(os.environ.get("REFRESH_OVERFLOW", "4"))
    host = os.environ.get("HTTP_HOST", "127.0.0.1")
    port = int(os.environ.get("HTTP_PORT", "8080"))

    bootstrap_engine = DynamicEngine(
        url,
        SessionConfig(generation=0, search_path="public"),
        pool_size=2,
        max_overflow=0,
    )
    bootstrap(bootstrap_engine.engine, SCHEMAS)
    bootstrap_engine.dispose()

    dyn = DynamicEngine(
        url,
        SessionConfig(generation=1, search_path=SCHEMAS[1]),
        pool_size=pool_size,
        max_overflow=max_overflow,
        refresh_overflow=refresh_overflow,
    )
    httpd, _controller = build_server(dyn, SCHEMAS, host=host, port=port)
    actual_host, actual_port = httpd.server_address
    print(
        f"service pid={os.getpid()} listening={actual_host}:{actual_port} "
        f"pool_size={pool_size} max_overflow={max_overflow} "
        f"refresh_overflow={refresh_overflow}",
        flush=True,
    )
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        httpd.server_close()
        dyn.dispose()
    return 0


if __name__ == "__main__":
    sys.exit(main())
