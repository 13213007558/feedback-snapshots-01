from __future__ import annotations

import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))


def pytest_configure(config) -> None:
    # Stay self-contained when collected together with the upstream test tree,
    # where this directory's pytest.ini is no longer the governing config.
    config.option.asyncio_mode = "auto"
    for marker in ("windows", "sla", "atomic", "attribution"):
        config.addinivalue_line("markers", f"{marker}: stop-loss verification")
