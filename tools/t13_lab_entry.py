#!/usr/bin/env python3
"""Lab-container entry point for the T13 verification.

The feedback Linux image mounts the agent worktree at /work and its
``linux_entry.py`` overlays the worktree's asyncpg *source* with the
prebuilt cp313/aarch64 extension from the image into ``/tmp/lab-import``
and prepends that overlay to PYTHONPATH.  Running ``python -m ...`` from
/work would put /work (with the macOS-built .so suffix) ahead of the
overlay, so this script runs as a plain file under /work/tools and pins the
overlay first before importing the readafterwrite package.

Usage:
    python tools/t13_lab_entry.py pytest [pytest args...]
    python tools/t13_lab_entry.py experiment [experiment args...]
"""

from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
OVERLAY = Path("/tmp/lab-import")

if (OVERLAY / "asyncpg").is_dir() and str(OVERLAY) not in sys.path:
    sys.path.insert(0, str(OVERLAY))
if str(ROOT) not in sys.path:
    sys.path.append(str(ROOT))

# Pin the compiled driver before any test module inserts /work at sys.path[0].
try:
    import asyncpg  # noqa: E402

    print(f"T13_ENTRY_ASYNCPG {asyncpg.__version__} {asyncpg.__file__}", flush=True)
except Exception as exc:  # noqa: BLE001
    print(f"T13_ENTRY_ASYNCPG_IMPORT_FAIL {type(exc).__name__}: {exc}", flush=True)
    raise


def main(argv: list[str]) -> int:
    if not argv:
        print(__doc__)
        return 2
    command, rest = argv[0], argv[1:]
    if command == "experiment":
        from readafterwrite.experiment import main as experiment_main

        return experiment_main(rest)
    if command == "pytest":
        import pytest

        if not rest:
            rest = ["tests/test_t13_readafterwrite.py", "-q", "-p", "no:cacheprovider"]
        return int(pytest.main(rest))
    print(f"unknown t13 lab command: {command!r}")
    return 2


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
