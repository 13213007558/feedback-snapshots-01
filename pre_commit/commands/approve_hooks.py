from __future__ import annotations

import hashlib
import json
import os.path
from collections.abc import Iterable
from typing import Any

import pre_commit.constants as C
from pre_commit import output
from pre_commit.clientlib import load_config
from pre_commit.clientlib import load_manifest
from pre_commit.clientlib import LOCAL
from pre_commit.clientlib import META
from pre_commit.repository import all_hooks
from pre_commit.store import Store

APPROVAL_FILE = '.pre-commit-approval.json'


def _approval_path(config_file: str) -> str:
    return os.path.join(
        os.path.dirname(os.path.abspath(config_file)), APPROVAL_FILE,
    )


def _definition_sha256(definition: dict[str, Any]) -> str:
    canonical = json.dumps(definition, sort_keys=True, separators=(',', ':'))
    return hashlib.sha256(canonical.encode()).hexdigest()


def _participating_definitions(
        root_config: dict[str, Any],
        store: Store,
) -> list[dict[str, Any]]:
    """The hook definitions taking part in the current config.

    Definitions are loaded from the clones of the repositories named by the
    current config -- even when the store still contains clones of other
    (for example pre-migration) mirrors of the same hooks.  The repository
    url and rev are intentionally not part of a definition's identity so
    that moving to a mirror with identical contents stays approved.
    """
    definitions = {}
    for repo_config in root_config['repos']:
        if repo_config['repo'] in {LOCAL, META}:
            continue
        manifest_path = os.path.join(
            store.clone(repo_config['repo'], repo_config['rev']),
            C.MANIFEST_FILE,
        )
        by_id = {hook['id']: hook for hook in load_manifest(manifest_path)}
        for hook in repo_config['hooks']:
            definition = by_id[hook['id']]
            key = (hook['id'], _definition_sha256(definition))
            definitions[key] = definition
    return [
        {'id': hook_id, 'sha256': sha256, 'definition': definition}
        for (hook_id, sha256), definition in sorted(definitions.items())
    ]


def _write_record(path: str, definitions: list[dict[str, Any]]) -> None:
    record = {'version': 1, 'hooks': definitions}
    with open(path, 'w', encoding='UTF-8') as f:
        json.dump(record, f, indent=2, sort_keys=True)
        f.write('\n')


def _by_id(pairs: Iterable[tuple[str, str]]) -> dict[str, set[str]]:
    ret: dict[str, set[str]] = {}
    for hook_id, sha256 in pairs:
        ret.setdefault(hook_id, set()).add(sha256)
    return ret


def approve_hooks(config_file: str, store: Store) -> int:
    config = load_config(config_file)
    # validates that the configured hook ids exist in the manifests
    all_hooks(config, store)

    definitions = _participating_definitions(config, store)
    path = _approval_path(config_file)
    _write_record(path, definitions)

    output.write_line(
        f'Recorded approval of {len(definitions)} hook definition(s) '
        f'in {path}:',
    )
    for definition in definitions:
        output.write_line(
            f'- {definition["id"]}: {definition["sha256"]}',
        )
    return 0


def approval_still_applies(
        config_file: str,
        root_config: dict[str, Any],
        store: Store,
) -> bool:
    """Whether the recorded hook approval still covers the current config.

    Projects which have not recorded an approval are not checked.
    """
    path = _approval_path(config_file)
    if not os.path.exists(path):
        return True

    with open(path, encoding='UTF-8') as f:
        record = json.load(f)

    approved = _by_id(
        {(hook['id'], hook['sha256']) for hook in record['hooks']},
    )
    current = _by_id(
        (hook['id'], hook['sha256'])
        for hook in _participating_definitions(root_config, store)
    )

    if current == approved:
        return True

    output.write_line(
        f'The hook definitions approved in {path} no longer match the '
        f'current configuration:',
    )
    for hook_id in sorted(approved.keys() | current.keys()):
        approved_shas = approved.get(hook_id, set())
        current_shas = current.get(hook_id, set())
        if approved_shas == current_shas:
            continue
        elif not approved_shas:
            output.write_line(f'- added: {hook_id}')
        elif not current_shas:
            output.write_line(f'- removed: {hook_id}')
        else:
            output.write_line(f'- changed: {hook_id}')
    output.write_line(
        'Review the changes and record a new approval with '
        '`pre-commit approve-hooks`.',
    )
    return False
