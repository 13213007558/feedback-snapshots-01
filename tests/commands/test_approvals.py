from __future__ import annotations

import contextlib
import json
import os
import sys
import types
from pathlib import Path
from typing import Any

import pytest

from pre_commit.approvals import ApprovalEntry
from pre_commit.approvals import ApprovalLedger
from pre_commit.approvals import ApprovalPolicy
from pre_commit.approvals import environment_identity
from pre_commit.approvals import execution_counts
from pre_commit.approvals import load_approval_file
from pre_commit.clientlib import load_config
from pre_commit.commands.approval_check import approval_check
from pre_commit.commands.run import run
from pre_commit.hook import Hook
from pre_commit.main import main
from pre_commit.prefix import Prefix
from pre_commit.store import Store
from pre_commit.util import cmd_output
from testing.fixtures import git_dir
from testing.fixtures import write_config
from testing.util import run_opts


COUNTER_HOOK = """\
from __future__ import annotations

import json
import os
import sys

with open(os.environ['APPROVAL_TEST_COUNT'], 'a', encoding='utf-8') as f:
    f.write(json.dumps({'hook': sys.argv[1], 'pid': os.getpid()}) + '\\n')
"""


def _make_hook(hook_id: str = 'hook-a', **overrides: object) -> Hook:
    values: dict[str, object] = dict(
        src='local',
        prefix=Prefix('/tmp/project'),
        id=hook_id,
        name=hook_id,
        entry='true',
        language='system',
        alias='',
        files='',
        exclude='',
        types=(),
        types_or=(),
        exclude_types=(),
        additional_dependencies=(),
        args=(),
        always_run=True,
        fail_fast=False,
        pass_filenames=False,
        description='',
        language_version='default',
        log_file='',
        minimum_pre_commit_version='0',
        require_serial=False,
        stages=('pre-commit',),
        verbose=False,
    )
    values.update(overrides)
    return Hook(**values)  # type: ignore[arg-type]


def _counter_counts(count_file: Path) -> dict[str, int]:
    if not count_file.exists():
        return {}
    counts: dict[str, int] = {}
    for line in count_file.read_text().splitlines():
        row = json.loads(line)
        counts[row['hook']] = counts.get(row['hook'], 0) + 1
    return counts


def _make_approval_project(
        tempdir_factory: pytest.TempdirFactory,
        approvals: list[dict[str, str]],
) -> tuple[str, Path, Path]:
    path = git_dir(tempdir_factory)
    script = Path(path) / 'count_hook.py'
    script.write_text(COUNTER_HOOK, encoding='utf-8')
    script.chmod(0o755)
    count_file = Path(path) / 'hook-executions.jsonl'
    config = {
        'repos': [
            {
                'repo': 'local',
                'hooks': [
                    {
                        'id': 'hook-a',
                        'name': 'Hook A',
                        'entry': f'"{sys.executable}" "{script}" hook-a',
                        'language': 'system',
                        'always_run': True,
                        'pass_filenames': False,
                    },
                    {
                        'id': 'hook-b',
                        'name': 'Hook B',
                        'entry': f'"{sys.executable}" "{script}" hook-b',
                        'language': 'system',
                        'always_run': True,
                        'pass_filenames': False,
                    },
                ],
            },
        ],
        'approvals': approvals,
    }
    write_config(path, config)
    cmd_output('git', 'add', '.', cwd=path)
    return path, count_file, Path(path) / 'approval-audit.jsonl'


def test_policy_inactive_without_entries() -> None:
    policy = ApprovalPolicy.from_sources([], None, None, {})
    assert policy.active is False
    assert policy.purpose == 'default'


def test_policy_allows_matching_id_and_purpose() -> None:
    policy = ApprovalPolicy(
        [ApprovalEntry(hook='hook-a', purpose='ci')], purpose='ci',
    )
    allowed, reason, entry = policy.authorize(
        _make_hook('hook-a'), env_path='/x', fingerprint='fp',
    )
    assert allowed is True
    assert entry is not None and entry.hook == 'hook-a'
    assert 'approved' in reason


def test_policy_denies_purpose_mismatch() -> None:
    policy = ApprovalPolicy(
        [ApprovalEntry(hook='hook-a', purpose='ci')], purpose='release',
    )
    allowed, reason, _entry = policy.authorize(
        _make_hook('hook-a'), env_path='/x', fingerprint='fp',
    )
    assert allowed is False
    assert 'purpose' in reason and 'release' in reason


def test_policy_wildcard_purpose_matches() -> None:
    policy = ApprovalPolicy(
        [ApprovalEntry(hook='hook-a', purpose='*')], purpose='anything',
    )
    allowed, _, _ = policy.authorize(
        _make_hook('hook-a'), env_path='/x', fingerprint='fp',
    )
    assert allowed is True


def test_policy_denies_missing_approval_cache_is_not_authorization() -> None:
    policy = ApprovalPolicy(
        [ApprovalEntry(hook='other', purpose='ci')], purpose='ci',
    )
    allowed, reason, entry = policy.authorize(
        _make_hook('hook-a'), env_path='/cached/env', fingerprint='fp',
    )
    assert allowed is False
    assert entry is None
    assert 'not an execution authorization' in reason


def test_policy_matches_alias() -> None:
    policy = ApprovalPolicy(
        [ApprovalEntry(hook='aliased', purpose='ci')], purpose='ci',
    )
    allowed, _, _ = policy.authorize(
        _make_hook('hook-a', alias='aliased'),
        env_path='/x', fingerprint='fp',
    )
    assert allowed is True


def test_environment_identity_binds_python_env() -> None:
    hook = _make_hook(
        language='python',
        language_version='python3.12',
        prefix=Prefix('/store/repo123'),
    )
    env_path, fingerprint = environment_identity(hook)
    assert env_path.endswith(os.path.join('repo123', 'py_env-python3.12'))
    assert len(fingerprint) == 16

    policy = ApprovalPolicy(
        [ApprovalEntry(hook='hook-a', purpose='ci', environment=fingerprint)],
        purpose='ci',
    )
    allowed, _, _ = policy.authorize(
        hook, env_path=env_path, fingerprint=fingerprint,
    )
    assert allowed is True

    denied_policy = ApprovalPolicy(
        [ApprovalEntry(hook='hook-a', purpose='ci', environment='0' * 16)],
        purpose='ci',
    )
    allowed, reason, _ = denied_policy.authorize(
        hook, env_path=env_path, fingerprint=fingerprint,
    )
    assert allowed is False
    assert 'environment binding' in reason


def test_load_approval_file_list_and_mapping(tmp_path: Path) -> None:
    list_file = tmp_path / 'list.yaml'
    list_file.write_text(
        '- id: hook-a\n  purpose: ci\n- id: hook-b\n', encoding='utf-8',
    )
    entries = load_approval_file(str(list_file))
    assert entries == (
        ApprovalEntry('hook-a', 'ci', ''),
        ApprovalEntry('hook-b', 'default', ''),
    )

    map_file = tmp_path / 'map.yaml'
    map_file.write_text(
        'version: 1\napprovals:\n  - id: hook-c\n    environment: abcd\n',
        encoding='utf-8',
    )
    entries = load_approval_file(str(map_file))
    assert entries[0].hook == 'hook-c'
    assert entries[0].environment == 'abcd'


def test_config_schema_accepts_approvals(tmp_path: Path) -> None:
    config = tmp_path / '.pre-commit-config.yaml'
    config.write_text(
        'repos: []\n'
        'approvals:\n'
        '  - id: hook-a\n'
        '    purpose: ci\n'
        '  - id: hook-b\n',
        encoding='utf-8',
    )
    loaded = load_config(str(config))
    assert loaded['approvals'] == [
        {'id': 'hook-a', 'purpose': 'ci', 'environment': ''},
        {'id': 'hook-b', 'purpose': 'default', 'environment': ''},
    ]


def test_ledger_records_executions_and_denials(tmp_path: Path) -> None:
    ledger_path = tmp_path / 'audit.jsonl'
    ledger = ApprovalLedger(str(ledger_path))
    hook = _make_hook('hook-a')
    ledger.record_decision(
        hook=hook, purpose='ci', env_path='/env', fingerprint='fp',
        allowed=False, reason='no approval',
    )
    ledger.record_execution(
        hook=hook, purpose='ci', env_path='/env', fingerprint='fp',
    )
    assert execution_counts(str(ledger_path)) == {'hook-a': 1}


def test_run_gate_blocks_unapproved_hook_before_execution(
        cap_out: Any,
        store: Store,
        tempdir_factory: Any,
        monkeypatch: pytest.MonkeyPatch,
) -> None:
    path, count_file, audit_file = _make_approval_project(
        tempdir_factory,
        [
            {'id': 'hook-a', 'purpose': 'ci'},
            {'id': 'hook-b', 'purpose': 'ci'},
        ],
    )
    monkeypatch.setenv('APPROVAL_TEST_COUNT', str(count_file))
    monkeypatch.setenv('PRE_COMMIT_PURPOSE', 'ci')
    monkeypatch.setenv('PRE_COMMIT_APPROVAL_AUDIT', str(audit_file))

    with contextlib.chdir(path):
        ret = run(
            '.pre-commit-config.yaml', store,
            run_opts(all_files=True, color=False),
        )
    printed = cap_out.get()
    assert ret == 0, printed
    assert 'Approval Denied' not in printed
    assert _counter_counts(count_file) == {'hook-a': 1, 'hook-b': 1}
    assert execution_counts(str(audit_file)) == {'hook-a': 1, 'hook-b': 1}

    # Second job: identical hooks/environment, one approval missing.
    script_path = Path(path) / 'count_hook.py'
    entry_a = f'"{sys.executable}" "{script_path}" hook-a'
    entry_b = f'"{sys.executable}" "{script_path}" hook-b'
    write_config(
        path,
        {
            'repos': [
                {
                    'repo': 'local',
                    'hooks': [
                        {
                            'id': 'hook-a',
                            'name': 'Hook A',
                            'entry': entry_a,
                            'language': 'system',
                            'always_run': True,
                            'pass_filenames': False,
                        },
                        {
                            'id': 'hook-b',
                            'name': 'Hook B',
                            'entry': entry_b,
                            'language': 'system',
                            'always_run': True,
                            'pass_filenames': False,
                        },
                    ],
                },
            ],
            'approvals': [{'id': 'hook-a', 'purpose': 'ci'}],
        },
    )
    cmd_output('git', 'add', '.pre-commit-config.yaml', cwd=path)

    with contextlib.chdir(path):
        ret = run(
            '.pre-commit-config.yaml', store,
            run_opts(all_files=True, color=False),
        )
    printed = cap_out.get()
    assert ret == 1, printed
    assert 'Approval Denied' in printed
    assert 'hook-b' in printed
    # The unapproved hook process never launches; the approved sibling runs.
    assert _counter_counts(count_file) == {'hook-a': 2, 'hook-b': 1}
    assert execution_counts(str(audit_file)) == {'hook-a': 2, 'hook-b': 1}

    denials = [
        json.loads(line) for line in audit_file.read_text().splitlines()
        if json.loads(line).get('event') == 'approval_decision'
        and not json.loads(line).get('allowed')
    ]
    assert len(denials) == 1
    assert denials[0]['hook_id'] == 'hook-b'


def test_approval_check_command_reports_denial(
        cap_out: Any,
        store: Store,
        tempdir_factory: Any,
        monkeypatch: pytest.MonkeyPatch,
) -> None:
    path, _count_file, _audit = _make_approval_project(
        tempdir_factory, [{'id': 'hook-a', 'purpose': 'ci'}],
    )
    monkeypatch.setenv('PRE_COMMIT_PURPOSE', 'ci')
    args = types.SimpleNamespace(
        hook=None, hook_stage='pre-commit', approval_file=None,
        purpose='ci', as_json=False,
    )
    with contextlib.chdir(path):
        ret = approval_check('.pre-commit-config.yaml', store, args)
    printed = cap_out.get()
    assert ret == 1
    assert '[DENIED  ] hook-b' in printed
    assert 'cached=' in printed


def test_approval_check_json_output(
        cap_out: Any,
        store: Store,
        tempdir_factory: Any,
        monkeypatch: pytest.MonkeyPatch,
) -> None:
    path, _count_file, _audit = _make_approval_project(
        tempdir_factory, [
            {'id': 'hook-a', 'purpose': 'ci'},
            {'id': 'hook-b', 'purpose': 'ci'},
        ],
    )
    args = types.SimpleNamespace(
        hook=None, hook_stage='pre-commit', approval_file=None,
        purpose='ci', as_json=True,
    )
    with contextlib.chdir(path):
        ret = approval_check('.pre-commit-config.yaml', store, args)
    payload = json.loads(cap_out.get())
    assert ret == 0
    assert {row['hook_id']: row['approved'] for row in payload['rows']} == {
        'hook-a': True, 'hook-b': True,
    }


def test_approval_check_cli_dispatch(
        cap_out: Any,
        tempdir_factory: Any,
        mock_store_dir: str,
        monkeypatch: pytest.MonkeyPatch,
) -> None:
    path, _count_file, _audit = _make_approval_project(
        tempdir_factory, [{'id': 'hook-a', 'purpose': 'ci'}],
    )
    monkeypatch.chdir(path)
    ret = main(['approval-check', '--purpose', 'ci'])
    printed = cap_out.get()
    assert ret == 1
    assert '[DENIED  ] hook-b' in printed
