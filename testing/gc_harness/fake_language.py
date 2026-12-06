from __future__ import annotations

import contextlib
import os
from collections.abc import Sequence

from pre_commit import lang_base
from pre_commit.prefix import Prefix

ENVIRONMENT_DIR = 'fake_env'


def get_default_version() -> str:
    return 'default'


def health_check(prefix: Prefix, version: str) -> str | None:
    return None


def install_environment(
        prefix: Prefix,
        version: str,
        additional_dependencies: Sequence[str],
) -> None:
    envdir = lang_base.environment_dir(prefix, ENVIRONMENT_DIR, version)
    os.makedirs(envdir, exist_ok=True)
    with open(os.path.join(envdir, 'deps.txt'), 'w') as deps_file:
        deps_file.write('|'.join(additional_dependencies))

    build_log = os.environ['PRE_COMMIT_FAKE_BUILD_LOG']
    with open(build_log, 'a') as f:
        f.write(
            f'BUILD {os.path.basename(prefix.prefix_dir)} '
            f'{",".join(additional_dependencies)}\n',
        )


@contextlib.contextmanager
def in_env(prefix: Prefix, version: str):
    with contextlib.chdir(prefix.prefix_dir):
        yield


def run_hook(
        prefix: Prefix,
        entry: str,
        args: Sequence[str],
        file_args: Sequence[str],
        *,
        is_local: bool,
        require_serial: bool,
        color: bool,
):
    # the test releases this file to let the hook finish -- this gives a
    # deterministic synchronization point in the middle of hook execution
    barrier = os.environ['PRE_COMMIT_FAKE_BARRIER']
    while not os.path.exists(barrier):
        pass
    return lang_base.basic_run_hook(
        prefix, entry, args, file_args,
        is_local=is_local, require_serial=require_serial, color=color,
    )
