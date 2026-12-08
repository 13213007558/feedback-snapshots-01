"""Entry point for the Linux lab's multi-peer container launch.

Canonical invocations (from the repository root on the host):

    python3 .feedback/lab.py --peers 3 --seconds 200 -- \\
        python -m cutover.lab_entry
    # peers 0..2 are the three independent writer containers; peer 0 also
    # runs the cutover controller (the migration application process).

    python3 .feedback/lab.py --peers 4 --seconds 200 -- \\
        python -m cutover.lab_entry
    # peers 0..2 are writers; peer 3 is the dedicated controller container.

A single-peer launch runs the whole scenario in one process:

    python3 .feedback/lab.py --seconds 200 -- python -m cutover.cli scenario
"""

from __future__ import annotations

import asyncio
import os
import sys
from typing import Optional

from .config import RunConfig, RunPaths
from .coordinator import CutoverController
from .publisher import WriterWorker
from .scenario import run_scenario
from .util import get_logger

log = get_logger("lab-entry")


def _role_from_env() -> Optional[str]:
    return os.environ.get("CUTOVER_ROLE", "").strip().lower() or None


async def _run_writer(cfg: RunConfig, paths: RunPaths, peer: int) -> int:
    worker = WriterWorker(cfg, paths, peer=peer)
    stats = await worker.run()
    return 0 if stats.failed == 0 and stats.planned > 0 else 2


async def _run_controller(cfg: RunConfig, paths: RunPaths) -> int:
    verdict = await CutoverController(cfg, paths).run_timeline()
    return 0 if verdict.get("ok") else 2


async def _run_embedded(cfg: RunConfig, paths: RunPaths, peer: int) -> int:
    """Writer container that also hosts the controller timeline."""
    worker = WriterWorker(cfg, paths, peer=peer)
    writer_task = asyncio.create_task(worker.run(), name=f"writer-w{peer}")
    controller = CutoverController(cfg, paths)
    try:
        verdict = await controller.run_timeline()
    finally:
        writer_stats = await writer_task
    writer_ok = writer_stats.failed == 0 and writer_stats.planned > 0
    return 0 if verdict.get("ok") and writer_ok else 2


def main() -> int:
    cfg = RunConfig.from_env()
    paths = RunPaths(cfg.run_dir).ensure()
    role = _role_from_env()
    peers = int(os.environ.get("LAB_PEERS", "1") or 1)
    peer = int(os.environ.get("LAB_PEER", "0") or 0)
    log.info(
        "lab_entry role=%s peers=%s peer=%s experiment=%s run_dir=%s", role, peers, peer, cfg.experiment, paths.root
    )

    if role == "scenario":
        verdict = asyncio.run(run_scenario(cfg))
        return 0 if verdict.get("ok") else 2
    if role == "controller":
        return asyncio.run(_run_controller(cfg, paths))
    if role == "writer":
        return asyncio.run(_run_writer(cfg, paths, peer))

    if peers <= 1:
        verdict = asyncio.run(run_scenario(cfg))
        return 0 if verdict.get("ok") else 2

    if peers == 3:
        if peer == 0:
            return asyncio.run(_run_embedded(cfg, paths, peer))
        if peer in (1, 2):
            return asyncio.run(_run_writer(cfg, paths, peer))
        print(f"lab_entry: unexpected peer {peer} for --peers 3", file=sys.stderr)
        return 3

    if peers == 4:
        if peer in (0, 1, 2):
            return asyncio.run(_run_writer(cfg, paths, peer))
        if peer == 3:
            return asyncio.run(_run_controller(cfg, paths))
        print(f"lab_entry: unexpected peer {peer} for --peers 4", file=sys.stderr)
        return 3

    print(
        f"lab_entry: unsupported --peers={peers} for role dispatch; use --peers 1 (scenario), "
        "--peers 3 (three writer containers + embedded controller) or --peers 4 "
        "(three writers + dedicated controller)",
        file=sys.stderr,
    )
    return 3


if __name__ == "__main__":
    raise SystemExit(main())
