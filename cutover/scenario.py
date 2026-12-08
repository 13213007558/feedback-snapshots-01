"""Self-contained one-process acceptance scenario.

Runs the same controller timeline and three writer workers used by the
multi-container lab entry, so ``python -m cutover.cli scenario`` exercises the
full online cutover + rollback + reconciliation against the two real brokers
without needing multiple containers.
"""

from __future__ import annotations

import asyncio
from typing import Optional

from .config import RunConfig, RunPaths
from .coordinator import CutoverController
from .publisher import WriterWorker
from .util import get_logger

log = get_logger("scenario")


async def run_scenario(cfg: Optional[RunConfig] = None) -> dict:
    cfg = cfg or RunConfig.from_env()
    paths = RunPaths(cfg.run_dir).ensure()
    log.info("scenario experiment=%s run_dir=%s", cfg.experiment, paths.root)

    workers = [WriterWorker(cfg, paths, peer=peer) for peer in range(cfg.writer_count)]
    writer_tasks = [asyncio.create_task(worker.run(), name=f"writer-w{peer}") for peer, worker in enumerate(workers)]

    controller = CutoverController(cfg, paths)
    verdict: dict
    try:
        verdict = await controller.run_timeline()
    finally:
        results = await asyncio.gather(*writer_tasks, return_exceptions=True)
        for peer, result in enumerate(results):
            if isinstance(result, BaseException):
                log.error("writer w%s crashed: %r", peer, result)
        for worker in workers:
            if worker.stats.failed:
                log.error("writer %s reported %s failed events", worker.writer_id, worker.stats.failed)
    return verdict
