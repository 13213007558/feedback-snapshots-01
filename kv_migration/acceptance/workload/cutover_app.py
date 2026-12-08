"""Cut-over driver container: freeze, catch up, then promote the new domain.

Waits for a trigger (a fixed delay by default), then runs the staged
CutoverCoordinator against two real brokers and prints the report. Writers
observe the barrier as CutoverError and re-resolve to the new epoch.
"""

from __future__ import annotations

import asyncio
import dataclasses
import os

from kv_migration.backends.nats_backend import open_backend
from kv_migration.client import MigrationKV
from kv_migration.coordinator import CutoverCoordinator


async def main() -> None:
    bucket = os.environ.get("BUCKET", "QUOTA")
    old = await open_backend(epoch=0, servers=os.environ["OLD_NATS"], bucket=bucket)
    new = await open_backend(epoch=1, servers=os.environ["NEW_NATS"], bucket=bucket)
    kv = MigrationKV(old=old, new=new, active_epoch=0)
    coordinator = CutoverCoordinator(kv=kv, old=old, new=new)

    delay = float(os.environ.get("CUTOVER_DELAY_SECONDS", "3"))
    await asyncio.sleep(delay)

    report = await coordinator.start_cutover()
    print("CUTOVER_DONE", dataclasses.asdict(report))


if __name__ == "__main__":
    asyncio.run(main())
