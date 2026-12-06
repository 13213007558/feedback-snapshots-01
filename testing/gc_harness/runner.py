"""Subprocess entry point for the garbage-collection concurrency tests.

It registers the offline ``fake`` language before pre-commit validates the
configuration, then dispatches a ``run`` or ``gc`` command against a shared
``PRE_COMMIT_HOME``.
"""
from __future__ import annotations

import os
import sys

# make the harness package importable regardless of the subprocess cwd
_WORKSPACE = os.path.dirname(  # testing/
    os.path.dirname(  # gc_harness/
        os.path.dirname(os.path.abspath(__file__)),  # runner.py
    ),
)
if _WORKSPACE not in sys.path:
    sys.path.insert(0, _WORKSPACE)

from testing.gc_harness import fake_language  # noqa: E402
from pre_commit.all_languages import language_names  # noqa: E402
from pre_commit.all_languages import languages  # noqa: E402

if 'fake' not in languages:
    languages['fake'] = fake_language
if 'fake' not in language_names:
    language_names.append('fake')

from pre_commit.commands.gc import gc  # noqa: E402
from pre_commit.commands.run import run  # noqa: E402
from pre_commit.store import Store  # noqa: E402
from testing.util import run_opts  # noqa: E402


def main() -> int:
    mode = sys.argv[1]
    store = Store(os.environ['PRE_COMMIT_HOME'])
    if mode == 'run':
        return run(
            os.environ.get('PRE_COMMIT_CONFIG', '.pre-commit-config.yaml'),
            store,
            run_opts(all_files=True),
        )
    elif mode == 'gc':
        return gc(store)
    raise SystemExit(f'unknown mode: {mode}')


if __name__ == '__main__':
    raise SystemExit(main())
