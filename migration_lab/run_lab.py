"""Convenience script: ``python3 /work/migration_lab/run_lab.py``.

Bootstraps the repository root on ``sys.path`` so the package imports work
when the script is invoked by absolute path.
"""
from __future__ import annotations

import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from migration_lab.run import main  # noqa: E402

if __name__ == "__main__":
    raise SystemExit(main())
