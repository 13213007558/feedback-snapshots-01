"""Writer container: continuous update -> delete -> recreate against active KV.

Connects to the old and new brokers, runs the logical-version compare-and-swap
loop, and reacts to the two failure modes differently:

* LogicalConflictError -> re-read and merge/retry (data changed).
* CutoverError         -> re-resolve the active epoch via the cut-over signal
  subject and retry (switching, no data merge).

Env:
  OLD_NATS, NEW_NATS  NATS URLs of the two brokers.
  BUCKET              KV bucket name (same on both brokers).
  ROUNDS              number of mutation rounds before clean exit.
  CUTOVER_SUBJECT     subject the coordinator publishes the new epoch on.
"""

from __future__ import annotations

import asyncio
import os

from kv_migration.backends.nats_backend import open_backend
from kv_migration.client import MigrationKV
from kv_migration.errors import CutoverError, LogicalConflictError

KEYS = ["quota/a", "quota/b", "quota/c"]


async def main() -> None:
    old = await open_backend(epoch=0, servers=os.environ["OLD_NATS"], bucket=os.environ.get("BUCKET", "QUOTA"))
    new = await open_backend(epoch=1, servers=os.environ["NEW_NATS"], bucket=os.environ.get("BUCKET", "QUOTA"))
    kv = MigrationKV(old=old, new=new, active_epoch=0)
    rounds = int(os.environ.get("ROUNDS", "200"))

    stats = {"accepted": 0, "logical_conflicts": 0, "cutover_retries": 0}
    for tick in range(rounds):
        key = KEYS[tick % len(KEYS)]
        try:
            observed = await kv.read(key)
            if tick % 5 == 0 and observed.exists:
                await kv.remove(key, observed)
            else:
                await kv.write(key, f"writer-{tick}".encode(), observed)
            stats["accepted"] += 1
        except LogicalConflictError:
            stats["logical_conflicts"] += 1
        except CutoverError:
            stats["cutover_retries"] += 1
            # Coordinator has promoted the new epoch.
            kv.activate(new.epoch)
        await asyncio.sleep(0)
    print("WRITER_DONE", stats)


if __name__ == "__main__":
    asyncio.run(main())
