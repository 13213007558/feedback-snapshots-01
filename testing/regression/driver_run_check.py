"""Process entry point for the interrupted release-machine check.

This runs the real ``pre-commit run`` command inside the fixture repository.
The regression supervisor starts it in a new process group and sends SIGKILL
after the configured hook has durably written its file, so no ``finally``
block of the staged-restoration context can run.
"""
from __future__ import annotations

import os
import sys


def _bootstrap_repo_root() -> str:
    here = os.path.dirname(os.path.abspath(__file__))
    repo_root = os.path.abspath(os.path.join(here, '..', '..'))
    if repo_root not in sys.path:
        sys.path.insert(0, repo_root)
    return repo_root


def main() -> int:
    _bootstrap_repo_root()
    from pre_commit.main import main as pre_commit_main

    return pre_commit_main(['run', '--color', 'never'])


if __name__ == '__main__':
    raise SystemExit(main())
