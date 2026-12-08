"""Small shared helpers."""

from __future__ import annotations

import asyncio
import logging
import sys
import time
from pathlib import Path

LOG_FORMAT = "%(asctime)s %(levelname)s %(name)s | %(message)s"


def get_logger(name: str, level: str = "INFO") -> logging.Logger:
    logger = logging.getLogger(f"cutover.{name}")
    if not logger.handlers:
        handler = logging.StreamHandler(sys.stdout)
        handler.setFormatter(logging.Formatter(LOG_FORMAT, datefmt="%H:%M:%S"))
        logger.addHandler(handler)
        logger.propagate = False
    logger.setLevel(getattr(logging, level.upper(), logging.INFO))
    return logger


async def wait_for_file(path: Path, timeout_s: float, interval_s: float = 0.05) -> bool:
    deadline = time.monotonic() + timeout_s
    while time.monotonic() < deadline:
        if path.exists():
            return True
        await asyncio.sleep(interval_s)
    return path.exists()


async def sleep_or_stop(stop_check, interval_s: float) -> bool:
    """Sleep one interval; return False if stop_check() becomes true."""
    await asyncio.sleep(interval_s)
    return not stop_check()
