from __future__ import annotations

import json
import os
import subprocess
import sys
import time

import pytest

from pre_commit.staged_recovery import CLASS_FENCED
from pre_commit.staged_recovery import CLASS_STALE_INTERRUPTED
from pre_commit.staged_recovery import RecoveryCriteriaError
from pre_commit.staged_recovery import RecoveryStore
from pre_commit.staged_recovery import atomic_write_json
from pre_commit.staged_recovery import pid_is_alive
from pre_commit.staged_recovery import sha256_bytes
from pre_commit.util import cmd_output
from pre_commit.util import cmd_output_b


USER_MARKER = 'USER_UNSTAGED_TEST_MARKER'
HOOK_MARKER = 'HOOK_WRITE_TEST_MARKER'
TRACKED = 'tracked.txt'
HOOK_FILE = 'hook-target.txt'

TRACKED_BASE = 'tracked file base line\n'
TRACKED_STAGED = 'tracked file staged line\n'
TRACKED_USER = TRACKED_STAGED + f'user unstaged edit: {USER_MARKER}\n'
HOOK_BASE = 'hook target base line\n'
HOOK_FINAL = HOOK_BASE + f'hook action write: {HOOK_MARKER}\n'


def _git(*args: str, cwd: str) -> tuple[int, str, str | None]:
    return cmd_output('git', *args, cwd=cwd)


@pytest.fixture
def case_repo(tmp_path):
    repo = str(tmp_path / 'repo')
    os.makedirs(repo)
    _git('-c', 'init.defaultBranch=master', 'init', repo, cwd=str(tmp_path))
    _git('config', 'user.name', 'Test User', cwd=repo)
    _git('config', 'user.email', 'test@example.com', cwd=repo)
    _git('config', 'commit.gpgsign', 'false', cwd=repo)
    _git('config', 'core.autocrlf', 'false', cwd=repo)

    with open(os.path.join(repo, TRACKED), 'w') as f:
        f.write(TRACKED_BASE)
    with open(os.path.join(repo, HOOK_FILE), 'w') as f:
        f.write(HOOK_BASE)
    _git('add', '-A', cwd=repo)
    _git('commit', '-m', 'baseline', cwd=repo)

    # Staged content S ...
    with open(os.path.join(repo, TRACKED), 'w') as f:
        f.write(TRACKED_STAGED)
    _git('add', TRACKED, cwd=repo)
    # ... plus the developer's original unstaged edit U.
    with open(os.path.join(repo, TRACKED), 'w') as f:
        f.write(TRACKED_USER)
    return repo


def _dead_pid() -> int:
    proc = subprocess.Popen(
        [sys.executable, '-c', 'import time; time.sleep(0.05)'],
    )
    pid = proc.pid
    proc.wait()
    assert not pid_is_alive(pid)
    return pid


def _simulate_interrupted_residue(
        repo: str, state_dir: str,
) -> tuple[RecoveryStore, str, str]:
    """Reproduce the on-disk state left by a SIGKILL after the hook write:
    the user diff is journaled as a patch, the worktree was checked out to
    the staged tree, and the hook has written its file.
    """
    store = RecoveryStore(state_dir)
    tree = _git('write-tree', cwd=repo)[1].strip()
    rc, diff, err = cmd_output_b(
        'git', 'diff-index', '--ignore-submodules', '--binary',
        '--exit-code', '--no-color', '--no-ext-diff', tree, '--',
        cwd=repo, check=False,
    )
    assert rc == 1 and diff.strip(), err
    run = store.create_run(repo_root=repo, baseline_tree=tree, diff=diff)

    rc, _, err = cmd_output_b(
        'git', '-c', 'submodule.recurse=0', 'checkout', '--', '.',
        cwd=repo, check=False,
    )
    assert rc == 0, err
    with open(os.path.join(repo, HOOK_FILE), 'w') as f:
        f.write(HOOK_FINAL)
    return store, run.run_id, tree


def test_pid_liveness_distinguishes_dead_owner():
    assert pid_is_alive(os.getpid())
    assert not pid_is_alive(_dead_pid())
    assert not pid_is_alive(0)


def test_startup_state_classifies_stale_run_and_fences(tmp_path, case_repo):
    state_dir = str(tmp_path / 'staged-recovery')
    store, run_id, _ = _simulate_interrupted_residue(case_repo, state_dir)

    # Rewrite the journal owner to a process that has already exited.
    located = store.find_run(run_id)
    assert located is not None
    _, run_dir = located
    journal_path = os.path.join(run_dir, 'journal.json')
    journal = json.load(open(journal_path, encoding='utf-8'))
    journal['pid'] = _dead_pid()
    atomic_write_json(journal_path, journal)

    state = store.read_startup_state()
    assert len(state.runs) == 1
    assert state.runs[0].classification == CLASS_STALE_INTERRUPTED
    assert state.runs[0].pid_alive is False

    actions = store.fence_stale_runs()
    assert len(actions) == 1
    assert actions[0].run_id == run_id
    assert actions[0].patch_applied is False
    assert os.path.isdir(actions[0].destination_dir)
    assert os.path.isfile(os.path.join(
        actions[0].destination_dir, 'user-unstaged.patch',
    ))
    assert not os.path.exists(os.path.join(store.runs_dir, run_id))

    boot = store.startup_boot()
    assert boot.runs[0].classification == CLASS_FENCED
    assert boot.runs[0].location == 'quarantine'
    assert boot.fence_actions == []  # second boot has nothing new to fence


def test_fence_keeps_run_with_live_owner(tmp_path, case_repo):
    state_dir = str(tmp_path / 'staged-recovery')
    store, run_id, _ = _simulate_interrupted_residue(case_repo, state_dir)
    # The journal records this live test process as owner.
    actions = store.fence_stale_runs()
    assert actions == []
    assert os.path.isdir(os.path.join(store.runs_dir, run_id))


def test_finalize_restores_user_edit_and_keeps_hook_write(tmp_path, case_repo):
    state_dir = str(tmp_path / 'staged-recovery')
    store, run_id, baseline_tree = _simulate_interrupted_residue(
        case_repo, state_dir,
    )

    report = store.finalize_run(
        run_id,
        user_markers={TRACKED: USER_MARKER},
        hook_markers={HOOK_FILE: HOOK_MARKER},
        expected_hook_paths=[HOOK_FILE],
        expected_user_sha256={TRACKED: sha256_bytes(TRACKED_USER.encode())},
    )
    assert report['all_criteria_ok'] is True
    assert all(c['ok'] for c in report['criteria'])

    with open(os.path.join(case_repo, TRACKED), encoding='utf-8') as f:
        assert f.read() == TRACKED_USER
    with open(os.path.join(case_repo, HOOK_FILE), encoding='utf-8') as f:
        assert f.read() == HOOK_FINAL

    assert _git('write-tree', cwd=case_repo)[1].strip() == baseline_tree
    final_location = store.find_run(run_id)
    assert final_location is not None
    with open(
        os.path.join(final_location[1], 'journal.json'), encoding='utf-8',
    ) as journal_handle:
        journal = json.load(journal_handle)
    assert journal['status'] == 'finalized'
    assert os.path.isfile(os.path.join(
        store.find_run(run_id)[1], 'closure-report.json',
    ))

    # Closure is idempotent: a second call returns the terminal report.
    again = store.finalize_run(
        run_id,
        user_markers={TRACKED: USER_MARKER},
        hook_markers={HOOK_FILE: HOOK_MARKER},
        expected_hook_paths=[HOOK_FILE],
    )
    assert again['run_id'] == run_id
    assert again['all_criteria_ok'] is True


def test_finalize_blocks_on_tampered_patch(tmp_path, case_repo):
    state_dir = str(tmp_path / 'staged-recovery')
    store, run_id, _ = _simulate_interrupted_residue(case_repo, state_dir)
    _, run_dir = store.find_run(run_id)
    patch_path = os.path.join(run_dir, 'user-unstaged.patch')
    with open(patch_path, 'ab') as f:
        f.write(b'\ntampered after journaling\n')

    with pytest.raises(RecoveryCriteriaError) as excinfo:
        store.finalize_run(
            run_id,
            user_markers={TRACKED: USER_MARKER},
            hook_markers={HOOK_FILE: HOOK_MARKER},
            expected_hook_paths=[HOOK_FILE],
        )
    failed = [
        c['name'] for c in excinfo.value.report['criteria'] if not c['ok']
    ]
    assert 'patch_integrity' in failed

    # A blocked closure must not apply anything: residue worktree unchanged.
    with open(os.path.join(case_repo, TRACKED), encoding='utf-8') as f:
        assert f.read() == TRACKED_STAGED
    with open(os.path.join(case_repo, HOOK_FILE), encoding='utf-8') as f:
        assert f.read() == HOOK_FINAL


def test_legacy_orphan_patch_is_reported_but_never_taken_over(tmp_path):
    patch_dir = str(tmp_path / 'store')
    os.makedirs(patch_dir)
    legacy = os.path.join(patch_dir, f'patch{int(time.time())}-1234')
    with open(legacy, 'wb') as f:
        f.write(b'legacy unstaged diff\n')

    store = RecoveryStore.under_patch_dir(patch_dir)
    state = store.read_startup_state()
    assert len(state.legacy_patches) == 1
    assert state.legacy_patches[0]['auto_takeover'] is False

    actions = store.fence_stale_runs()
    assert actions == []
    assert os.path.isfile(legacy)
