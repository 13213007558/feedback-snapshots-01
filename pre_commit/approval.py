from __future__ import annotations

import hashlib
import json
import os.path
import tempfile
from typing import Any

import pre_commit.constants as C
from pre_commit import git
from pre_commit.clientlib import load_config
from pre_commit.clientlib import LOCAL
from pre_commit.clientlib import META
from pre_commit.util import cmd_output_b

APPROVAL_FILE = '.pre-commit-approvals.json'


def approval_path(config_file: str) -> str:
    return os.path.join(
        os.path.dirname(os.path.abspath(config_file)), APPROVAL_FILE,
    )


def load_approvals(config_file: str) -> dict[str, Any]:
    with open(approval_path(config_file)) as f:
        return json.load(f)


def write_approvals(config_file: str, approvals: dict[str, Any]) -> None:
    with open(approval_path(config_file), 'w') as f:
        json.dump(approvals, f, indent=2, sort_keys=True)
        f.write('\n')


def record_approval(
        config_file: str,
        repo: str,
        rev: str,
        manifest_sha256: str,
) -> None:
    try:
        approvals = load_approvals(config_file)
    except FileNotFoundError:
        approvals = {'version': 1, 'repos': {}}
    approvals['repos'][repo] = {
        'rev': rev,
        'manifest_sha256': manifest_sha256,
    }
    write_approvals(config_file, approvals)


def manifest_sha256(repo: str, rev: str) -> str:
    """Return the sha256 of the manifest blob at `rev` of `repo`."""
    with tempfile.TemporaryDirectory() as tmp:
        _git = ('git', *git.NO_FS_MONITOR, '-C', tmp)
        git.init_repo(tmp, repo)
        cmd_output_b(*_git, 'fetch', 'origin', 'HEAD', '--quiet', '--tags')
        out = cmd_output_b(*_git, 'show', f'{rev}:{C.MANIFEST_FILE}')[1]
        return hashlib.sha256(out).hexdigest()


def verify_approvals(config_file: str) -> list[str]:
    """Validate the config against recorded approvals.

    Only repos with a recorded approval are verified.  Returns a list of
    problems, empty when every approved repo still matches its approval
    (or when no approvals have been recorded at all).
    """
    try:
        approvals = load_approvals(config_file)
    except FileNotFoundError:
        return []

    errors = []
    for repo_config in load_config(config_file)['repos']:
        repo = repo_config['repo']
        if repo in (LOCAL, META):
            continue
        record = approvals['repos'].get(repo)
        if record is None:
            continue
        if repo_config['rev'] != record['rev']:
            errors.append(
                f'[{repo}] approval invalidated: config uses '
                f'{repo_config["rev"]} but {record["rev"]} was approved',
            )
            continue
        actual = manifest_sha256(repo, repo_config['rev'])
        if actual != record['manifest_sha256']:
            errors.append(
                f'[{repo}] approval invalidated: manifest at '
                f'{repo_config["rev"]} does not match the approved manifest',
            )
    return errors
