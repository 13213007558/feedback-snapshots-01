"""Reader/mirror container: cross-domain watcher maintaining a local mirror.

Runs a MirrorWatcher over both brokers and applies every de-duplicated,
ordered logical change to an in-process mirror. On shutdown it prints the
highest logical version per key so several independent reader containers can be
compared for convergence after full catch-up.

Env:
  OLD_NATS, NEW_NATS, BUCKET, DURATION_SECONDS
"""

from __future__ import annotations

import asyncio
import json
import os

from kv_migration.backends.nats_backend import open_backend
from kv_migration.watcher import MirrorWatcher


async def main() -> None:
    old = await open_backend(epoch=0, servers=os.environ["OLD_NATS"], bucket=os.environ.get("BUCKET", "QUOTA"))
    new = await open_backend(epoch=1, servers=os.environ["NEW_NATS"], bucket=os.environ.get("BUCKET", "QUOTA"))
    duration = float(os.environ.get("DURATION_SECONDS", "15"))
    name = os.environ.get("WATCHER_NAME", "watcher")

    watcher = MirrorWatcher([old, new])
    mirror: dict[str, dict] = {}
    await watcher.start()
    try:
        async with asyncio.timeout(duration):
            async for event in _events(watcher):
                mirror[event.key] = {
                    "version": event.version,
                    "epoch": event.epoch,
                    "tombstone": event.is_tombstone,
                }
    except (TimeoutError, asyncio.TimeoutError):
        pass
    finally:
        await watcher.stop()

    print("WATCHER_DONE", name, json.dumps(watcher.latest_versions(), sort_keys=True))


async def _events(watcher: MirrorWatcher):
    while True:
        yield await watcher.next_event(timeout=1.0)


if __name__ == "__main__":
    asyncio.run(main())
