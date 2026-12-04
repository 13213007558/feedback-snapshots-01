"""End-to-end regression for FB-20261205-WORK-57250.

Runs the standalone scenario script as a real subprocess: the check is
SIGKILLed after the hook has written its file, the next-startup state is read
in a fresh process and fences the stale recovery, the criterion closure
restores the user edit while retaining the hook write, and the three result
bundles (worktree / staged / next-startup state) are frozen under the pytest
temporary directory.
"""
from __future__ import annotations

import json
import os
import subprocess
import sys

import pytest


REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
REGRESSION_SCRIPT = os.path.join(
    REPO_ROOT, 'testing', 'regression', 'run_interruption_regression.py',
)

pytestmark = pytest.mark.skipif(
    sys.platform == 'win32',
    reason='the interruption scenario uses SIGKILL and process groups',
)


def test_interruption_after_hook_write_preserves_three_artifacts(tmp_path):
    output = tmp_path / 'artifacts'
    workdir = tmp_path / 'work'
    env = dict(os.environ)
    # The child interpreter is the one running pytest; make sure it imports
    # the working-tree pre_commit even without an editable install.
    env['PYTHONPATH'] = REPO_ROOT

    proc = subprocess.run(
        [
            sys.executable, REGRESSION_SCRIPT,
            '--output', str(output),
            '--workdir', str(workdir),
        ],
        cwd=REPO_ROOT, env=env, capture_output=True, text=True, timeout=240,
    )
    assert proc.returncode == 0, (
        f'regression script failed (rc={proc.returncode})\n'
        f'stdout:\n{proc.stdout}\nstderr:\n{proc.stderr}'
    )

    result = json.loads((output / 'result.json').read_text(encoding='utf-8'))
    assert result['question_id'] == 'FB-20261205-WORK-57250'
    failed = [c for c in result['criteria'] if not c['ok']]
    assert not failed, json.dumps(failed, indent=2, ensure_ascii=False)
    assert len(result['criteria']) >= 15

    worktree_bundle = output / 'artifacts' / '1-worktree'
    staged_bundle = output / 'artifacts' / '2-staged'
    startup_bundle = output / 'artifacts' / '3-next-startup-state'

    worktree_diff = (worktree_bundle / 'worktree-vs-index.diff').read_text()
    assert 'USER_UNSTAGED_EDIT_FB57250' in worktree_diff
    assert 'HOOK_ACTION_WRITE_FB57250' in worktree_diff
    assert 'tracked.txt' in worktree_diff
    assert 'hook-target.txt' in worktree_diff

    staged_cached = (staged_bundle / 'cached-vs-head.diff').read_text()
    assert 'tracked file staged line' in staged_cached
    assert 'USER_UNSTAGED_EDIT_FB57250' not in staged_cached
    assert 'HOOK_ACTION_WRITE_FB57250' not in staged_cached
    assert (staged_bundle / 'index').is_file()
    assert (staged_bundle / 'staged-tree' / 'tracked.txt').is_file()

    startup_state = json.loads(
        (startup_bundle / 'startup-state.json').read_text(encoding='utf-8'),
    )
    assert startup_state['fence_actions']
    action = startup_state['fence_actions'][0]
    assert action['patch_applied'] is False
    run = startup_state['runs'][0]
    assert run['classification'] == 'fenced_quarantined'
    assert run['pid_alive'] is False
    assert (startup_bundle / 'recovery-root-after-startup').is_dir()

    after_closure = json.loads(
        (startup_bundle / 'startup-state-after-closure.json').read_text(
            encoding='utf-8',
        ),
    )
    assert all(
        r['classification'] != 'stale_interrupted'
        for r in after_closure['runs']
    )
    assert any(r['status'] == 'finalized' for r in after_closure['runs'])

    assert (output / 'REPORT.md').is_file()
    closure_report = (
        output / 'artifacts' / '4-closure' / 'closure-report.json'
    )
    assert closure_report.is_file()
