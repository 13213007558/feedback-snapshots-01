"""FB-20261205-WORK-57250 end-to-end regression.

Scenario
--------
A release-machine ``pre-commit run`` has a staged file with staged content
``S``; the developer additionally has an unstaged edit ``U`` on the same
file.  A local hook really writes a marker into a second file (``H``) and
then keeps running.  The supervisor observes the durable hook write and
SIGKILLs the whole check process group -- an operations interruption that
lands strictly *after* the hook wrote the file, so the staged-restoration
``finally`` never runs.

The regression then:

1. captures the interrupted residue (worktree / index / journal);
2. starts a fresh process that reads the startup state and fences the dead
   run's journal into quarantine WITHOUT applying its patch (the next run
   never takes over the previous incomplete recovery);
3. runs the criterion-gated closure from
   :mod:`pre_commit.staged_recovery`, which verifies every precondition and
   reapplies the user's patch while preserving the hook write;
4. freezes the three required result items:
   ``artifacts/1-worktree``, ``artifacts/2-staged`` and
   ``artifacts/3-next-startup-state``.

Usage
-----
    .venv/bin/python testing/regression/run_interruption_regression.py \
        [--output regression-results/FB-57250]

Exit code is 0 only when every criterion passes.
"""
from __future__ import annotations

import argparse
import json
import os
import shutil
import signal
import subprocess
import sys
import tarfile
import tempfile
import time
from datetime import datetime
from datetime import timezone
from typing import Any

HERE = os.path.dirname(os.path.abspath(__file__))
REPO_ROOT = os.path.abspath(os.path.join(HERE, '..', '..'))
if REPO_ROOT not in sys.path:
    sys.path.insert(0, REPO_ROOT)

from pre_commit.staged_recovery import RecoveryStore  # noqa: E402
from pre_commit.staged_recovery import RecoveryCriteriaError  # noqa: E402
from pre_commit.staged_recovery import pid_is_alive  # noqa: E402
from pre_commit.staged_recovery import sha256_bytes  # noqa: E402
from pre_commit.staged_recovery import sha256_file  # noqa: E402

QUESTION_ID = 'FB-20261205-WORK-57250'
USER_MARKER = 'USER_UNSTAGED_EDIT_FB57250'
HOOK_MARKER = 'HOOK_ACTION_WRITE_FB57250'

TRACKED = 'tracked.txt'
HOOK_TARGET = 'hook-target.txt'
CONFIG_NAME = '.pre-commit-config.yaml'
HOOK_SCRIPT_REL = os.path.join('hooks', 'rewrite_hook.sh')
DRIVER_PATH = os.path.join(HERE, 'driver_run_check.py')

TRACKED_BASE = 'tracked file base line\n'
TRACKED_STAGED = 'tracked file staged line\n'
TRACKED_USER_FINAL = (
    TRACKED_STAGED + f'user unstaged edit: {USER_MARKER}\n'
)
HOOK_TARGET_BASE = 'hook target base line\n'
HOOK_TARGET_FINAL = (
    HOOK_TARGET_BASE + f'hook action write: {HOOK_MARKER}\n'
)

HOOK_SCRIPT = f"""#!/usr/bin/env bash
# Controlled hook action for {QUESTION_ID}: this hook genuinely writes a file.
set -eu
repo_root="$(git rev-parse --show-toplevel)"
printf '%s\\n' 'hook target base line' \
    'hook action write: {HOOK_MARKER}' > "$repo_root/{HOOK_TARGET}"
sync
# Stay alive after the write so the interruption can only happen once the
# hook's file modification is durable and the check is still inside the
# staged-files restoration window.
sleep 30
"""

CONFIG = f"""repos:
-   repo: local
    hooks:
    -   id: fb57250-hook-writes-file
        name: FB-57250 hook writes {HOOK_TARGET}
        entry: bash {HOOK_SCRIPT_REL}
        language: system
        files: '.*'
        pass_filenames: false
"""


class RegressionFailure(RuntimeError):
    pass


def utcnow() -> str:
    return datetime.now(timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ')


def write_text(path: str, text: str) -> None:
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, 'w', encoding='utf-8', newline='\n') as handle:
        handle.write(text)


def write_bytes(path: str, data: bytes) -> None:
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, 'wb') as handle:
        handle.write(data)


def read_bytes(path: str) -> bytes:
    with open(path, 'rb') as handle:
        return handle.read()


def run_git(
        args: list[str],
        *,
        cwd: str,
        env: dict[str, str],
        check: bool = True,
) -> subprocess.CompletedProcess[str]:
    proc = subprocess.run(
        ['git', *args], cwd=cwd, env=env,
        capture_output=True, text=True,
    )
    if check and proc.returncode != 0:
        raise RegressionFailure(
            f'git {" ".join(args)} failed in {cwd} '
            f'(rc={proc.returncode}):\n{proc.stderr}',
        )
    return proc


def git_bytes_cmd(
        args: list[str], *, cwd: str, env: dict[str, str],
) -> tuple[int, bytes, bytes]:
    proc = subprocess.run(
        ['git', *args], cwd=cwd, env=env, capture_output=True,
    )
    return proc.returncode, proc.stdout, proc.stderr


def copy_tree(src: str, dst: str) -> None:
    if os.path.exists(dst):
        shutil.rmtree(dst)
    shutil.copytree(src, dst)


class Criteria:
    def __init__(self) -> None:
        self.items: list[dict[str, Any]] = []

    def check(
            self,
            check_id: str,
            title: str,
            ok: bool,
            detail: str,
    ) -> bool:
        self.items.append({
            'id': check_id,
            'title': title,
            'ok': bool(ok),
            'detail': detail,
            'at': utcnow(),
        })
        if not ok:
            raise RegressionFailure(f'criterion {check_id} failed: {detail}')
        return True

    @property
    def all_ok(self) -> bool:
        return all(item['ok'] for item in self.items)


def build_environment(workdir: str) -> dict[str, str]:
    env = dict(os.environ)
    identity = {
        'GIT_AUTHOR_NAME': 'FB57250 Regression',
        'GIT_AUTHOR_EMAIL': 'fb57250@example.com',
        'GIT_COMMITTER_NAME': 'FB57250 Regression',
        'GIT_COMMITTER_EMAIL': 'fb57250@example.com',
        'TZ': 'UTC',
        'GIT_TEMPLATE_DIR': os.path.join(workdir, 'empty-git-template'),
        'PRE_COMMIT_NO_CONCURRENCY': '1',
    }
    env.update(identity)
    python_path = REPO_ROOT
    if env.get('PYTHONPATH'):
        python_path = REPO_ROOT + os.pathsep + env['PYTHONPATH']
    env['PYTHONPATH'] = python_path
    return env


def setup_case_repo(workdir: str, env: dict[str, str]) -> str:
    repo = os.path.join(workdir, 'case-repo')
    os.makedirs(repo, exist_ok=True)
    os.makedirs(env['GIT_TEMPLATE_DIR'], exist_ok=True)

    init = run_git(
        ['-c', 'init.defaultBranch=master', 'init', repo],
        cwd=workdir, env=env,
    )
    if init.returncode != 0 and 'already exists' not in init.stderr:
        raise RegressionFailure(f'git init failed: {init.stderr}')
    run_git(['config', 'user.name', env['GIT_AUTHOR_NAME']], cwd=repo, env=env)
    run_git(
        ['config', 'user.email', env['GIT_AUTHOR_EMAIL']],
        cwd=repo, env=env,
    )
    run_git(['config', 'commit.gpgsign', 'false'], cwd=repo, env=env)
    run_git(['config', 'core.autocrlf', 'false'], cwd=repo, env=env)

    write_text(os.path.join(repo, TRACKED), TRACKED_BASE)
    write_text(os.path.join(repo, HOOK_TARGET), HOOK_TARGET_BASE)
    write_text(os.path.join(repo, CONFIG_NAME), CONFIG)
    hook_path = os.path.join(repo, HOOK_SCRIPT_REL)
    write_text(hook_path, HOOK_SCRIPT)
    os.chmod(hook_path, 0o755)

    run_git(['add', '-A'], cwd=repo, env=env)
    run_git(['commit', '-m', 'fb57250 baseline staged-restore scenario'],
            cwd=repo, env=env)

    # The release operator has staged S ...
    write_text(os.path.join(repo, TRACKED), TRACKED_STAGED)
    run_git(['add', TRACKED], cwd=repo, env=env)
    # ... and then keeps an original unstaged edit U in the worktree.
    write_text(os.path.join(repo, TRACKED), TRACKED_USER_FINAL)

    return repo


def wait_for_hook_write(repo: str, proc: subprocess.Popen[bytes]) -> bool:
    target = os.path.join(repo, HOOK_TARGET)
    expected = HOOK_TARGET_FINAL.encode()
    deadline = time.monotonic() + 90.0
    while time.monotonic() < deadline:
        if proc.poll() is not None:
            return False
        try:
            if os.path.isfile(target) and read_bytes(target) == expected:
                return True
        except OSError:
            pass
        time.sleep(0.05)
    return False


def capture_git_snapshot(
        repo: str, env: dict[str, str], bundle: str,
) -> dict[str, Any]:
    os.makedirs(bundle, exist_ok=True)
    status = run_git(['status', '--short'], cwd=repo, env=env)
    write_text(os.path.join(bundle, 'status-short.txt'), status.stdout)

    _, worktree_diff, worktree_err = git_bytes_cmd(
        ['diff', '--no-ext-diff', '--no-textconv',
         '--ignore-submodules', '--binary'],
        cwd=repo, env=env,
    )
    write_bytes(os.path.join(bundle, 'worktree-vs-index.diff'), worktree_diff)

    _, cached_diff, _ = git_bytes_cmd(
        ['diff', '--cached', '--no-ext-diff', '--binary'],
        cwd=repo, env=env,
    )
    write_bytes(os.path.join(bundle, 'cached-vs-head.diff'), cached_diff)

    ls_files = run_git(['ls-files', '-s'], cwd=repo, env=env)
    write_text(os.path.join(bundle, 'ls-files-stage.txt'), ls_files.stdout)

    tree = run_git(['write-tree'], cwd=repo, env=env)
    write_text(
        os.path.join(bundle, 'write-tree.txt'),
        tree.stdout.strip() + '\n',
    )
    return {
        'status': status.stdout,
        'worktree_diff': worktree_diff,
        'cached_diff': cached_diff,
        'ls_files': ls_files.stdout,
        'tree': tree.stdout.strip(),
        'worktree_err': worktree_err.decode(errors='backslashreplace'),
    }


def write_artifact_manifest(bundle: str, repo: str, files: list[str]) -> None:
    manifest: dict[str, Any] = {'files': {}}
    for rel in files:
        path = os.path.join(repo, rel)
        if os.path.isfile(path):
            manifest['files'][rel] = {
                'sha256': sha256_file(path),
                'bytes': os.path.getsize(path),
            }
    write_text(
        os.path.join(bundle, 'file-manifest.json'),
        json.dumps(manifest, indent=2, ensure_ascii=False) + '\n',
    )


def run_scenario(
        output: str, workdir: str | None = None,
) -> dict[str, Any]:
    if os.path.exists(output):
        shutil.rmtree(output)
    os.makedirs(output, exist_ok=True)
    if workdir is None:
        workdir = tempfile.mkdtemp(
            prefix='fb57250-regression-', dir=tempfile.gettempdir(),
        )
    os.makedirs(workdir, exist_ok=True)

    art0 = os.path.join(output, 'artifacts', '0-interrupted')
    art1 = os.path.join(output, 'artifacts', '1-worktree')
    art2 = os.path.join(output, 'artifacts', '2-staged')
    art3 = os.path.join(output, 'artifacts', '3-next-startup-state')
    art4 = os.path.join(output, 'artifacts', '4-closure')
    for directory in (art0, art1, art2, art3, art4):
        os.makedirs(directory, exist_ok=True)

    checks = Criteria()
    timeline: list[dict[str, str]] = []

    def mark(event: str, **extra: str) -> None:
        entry = {'at': utcnow(), 'event': event}
        entry.update(extra)
        timeline.append(entry)

    env = build_environment(workdir)
    repo = setup_case_repo(workdir, env)
    mark('case-repo-ready', repo=repo)

    pre_home = os.path.realpath(os.path.join(workdir, 'pre-commit-home'))
    os.makedirs(pre_home, exist_ok=True)
    state_dir = os.path.join(pre_home, 'staged-recovery')
    driver_env = dict(env)
    driver_env['PRE_COMMIT_HOME'] = pre_home

    staged_tree_before = run_git(
        ['write-tree'], cwd=repo, env=env,
    ).stdout.strip()
    staged_tracked_index_sha = run_git(
        ['rev-parse', f':{TRACKED}'], cwd=repo, env=env,
    ).stdout.strip()
    user_final_sha = sha256_bytes(TRACKED_USER_FINAL.encode())
    hook_final_sha = sha256_bytes(HOOK_TARGET_FINAL.encode())

    # ------------------------------------------------------------------
    # Phase 1: real check process, interrupted after the hook writes.
    # ------------------------------------------------------------------
    driver_log = open(os.path.join(art0, 'driver-output.log'), 'wb')
    started = time.monotonic()
    proc = subprocess.Popen(
        [sys.executable, DRIVER_PATH],
        cwd=repo, env=driver_env,
        stdout=driver_log, stderr=subprocess.STDOUT,
        start_new_session=True,
    )
    mark('check-started', pid=str(proc.pid))

    hook_written = wait_for_hook_write(repo, proc)
    hook_observe_delay = time.monotonic() - started
    checks.check(
        'E01-interrupt-after-hook-write',
        'SIGKILL is delivered only after the hook file matches the '
        'expected written content',
        hook_written,
        f'hook content observed after {hook_observe_delay:.2f}s; '
        f'process alive={proc.poll() is None}',
    )
    mark('hook-write-observed', delay_seconds=f'{hook_observe_delay:.3f}')

    # Let the durable write settle, then hard-kill the whole process group
    # (equivalent to an operations kill / machine interruption).
    time.sleep(0.25)
    pgid = os.getpgid(proc.pid)
    os.killpg(pgid, signal.SIGKILL)
    kill_rc = proc.wait(timeout=15)
    driver_log.close()
    mark('process-group-sigkilled', pid=str(proc.pid), returncode=str(kill_rc))
    checks.check(
        'E01b-kill-result', 'interrupted process dies from SIGKILL',
        kill_rc == -signal.SIGKILL, f'wait returncode={kill_rc}',
    )

    # ------------------------------------------------------------------
    # Phase 2: interrupted residue evidence.
    # ------------------------------------------------------------------
    hook_after_kill = read_bytes(os.path.join(repo, HOOK_TARGET))
    tracked_after_kill = read_bytes(os.path.join(repo, TRACKED))
    checks.check(
        'E02-hook-write-durable',
        'the hook modification survives the kill on disk',
        hook_after_kill == HOOK_TARGET_FINAL.encode(),
        f'{HOOK_TARGET} sha256={sha256_bytes(hook_after_kill)} '
        f'expected={hook_final_sha}',
    )
    checks.check(
        'E03-user-edit-cleared-into-patch',
        'the user unstaged edit is out of the worktree and preserved in '
        'the saved patch',
        tracked_after_kill == TRACKED_STAGED.encode(),
        f'{TRACKED} content after kill equals staged S '
        f'(user marker absent from worktree)',
    )

    residue = capture_git_snapshot(repo, env, art0)
    run_dirs = sorted(
        name for name in os.listdir(os.path.join(state_dir, 'runs'))
        if os.path.isdir(os.path.join(state_dir, 'runs', name))
    ) if os.path.isdir(os.path.join(state_dir, 'runs')) else []
    checks.check(
        'E04-journal-created',
        'the instrumented run left exactly one in-progress journal',
        len(run_dirs) == 1, f'run dirs={run_dirs}',
    )
    run_id = run_dirs[0] if run_dirs else ''
    run_dir = os.path.join(state_dir, 'runs', run_id)
    journal = json.loads(read_bytes(os.path.join(run_dir, 'journal.json')))
    patch_path = os.path.join(run_dir, 'user-unstaged.patch')
    patch_bytes = read_bytes(patch_path) if os.path.isfile(patch_path) else b''
    checks.check(
        'E04b-journal-in-progress-dead-owner',
        'journal records the killed pid and that pid is now gone',
        journal.get('status') == 'in_progress'
        and journal.get('pid') == proc.pid
        and not pid_is_alive(proc.pid),
        f"status={journal.get('status')} pid={journal.get('pid')} "
        f'driver_pid={proc.pid} alive={pid_is_alive(proc.pid)}',
    )
    checks.check(
        'E03b-patch-carries-user-marker',
        'the saved patch contains the original user marker and matches '
        'the journal checksum',
        USER_MARKER.encode() in patch_bytes
        and sha256_bytes(patch_bytes) == journal['user_patch']['sha256'],
        f'patch bytes={len(patch_bytes)} '
        f'sha256={sha256_bytes(patch_bytes)}',
    )
    checks.check(
        'E05-index-untouched-at-interrupt',
        'the index still equals the baseline staged tree after the kill',
        residue['tree'] == staged_tree_before
        and staged_tracked_index_sha
        == journal['index_entries'][TRACKED]['sha'],
        f"write-tree={residue['tree']} baseline={staged_tree_before} "
        f"index blob={staged_tracked_index_sha}",
    )
    copy_tree(run_dir, os.path.join(art0, 'recovery-run'))
    write_text(
        os.path.join(art0, 'residue-summary.json'),
        json.dumps({
            'run_id': run_id,
            'status': journal.get('status'),
            'pid': journal.get('pid'),
            'baseline_tree': staged_tree_before,
            'tracked_after_kill': tracked_after_kill.decode(),
            'hook_target_after_kill': hook_after_kill.decode(),
            'git_status': residue['status'],
        }, indent=2, ensure_ascii=False) + '\n',
    )
    mark('residue-captured', run_id=run_id)

    # ------------------------------------------------------------------
    # Phase 3: next startup in a FRESH process: read state + fence.
    # ------------------------------------------------------------------
    startup_json = os.path.join(art3, 'startup-state.json')
    probe_env = dict(env)
    probe = subprocess.run(
        [
            sys.executable, '-m', 'pre_commit.staged_recovery', 'startup',
            '--root', state_dir, '--json-out', startup_json,
        ],
        cwd=REPO_ROOT, env=probe_env, capture_output=True, text=True,
        timeout=60,
    )
    write_text(os.path.join(art3, 'startup-stdout.txt'), probe.stdout)
    write_text(os.path.join(art3, 'startup-stderr.txt'), probe.stderr)
    checks.check(
        'E06-startup-probe-ok', 'fresh-process startup reader exits 0',
        probe.returncode == 0,
        f'rc={probe.returncode} stderr={probe.stderr[-500:]}',
    )
    startup_state = json.loads(read_bytes(startup_json))
    runs = startup_state.get('runs', [])
    actions = startup_state.get('fence_actions', [])
    checks.check(
        'E06b-stale-run-fenced-not-resumed',
        'next startup classifies the killed run stale and quarantines it '
        'without applying its patch',
        len(runs) == 1
        and runs[0]['run_id'] == run_id
        and runs[0]['classification'] == 'fenced_quarantined'
        and runs[0]['location'] == 'quarantine'
        and len(actions) == 1
        and actions[0]['run_id'] == run_id
        and actions[0]['patch_applied'] is False,
        json.dumps({
            'runs': [{k: r[k] for k in ('run_id', 'classification',
                                        'status', 'location')} for r in runs],
            'fence_actions': actions,
        }, ensure_ascii=False),
    )
    tracked_after_startup = read_bytes(os.path.join(repo, TRACKED))
    hook_after_startup = read_bytes(os.path.join(repo, HOOK_TARGET))
    active_runs = os.listdir(os.path.join(state_dir, 'runs')) \
        if os.path.isdir(os.path.join(state_dir, 'runs')) else []
    checks.check(
        'E06c-startup-does-not-mutate-worktree',
        'the startup fence neither applies the old patch nor touches files',
        tracked_after_startup == TRACKED_STAGED.encode()
        and hook_after_startup == HOOK_TARGET_FINAL.encode()
        and active_runs == [],
        f'tracked==S: {tracked_after_startup == TRACKED_STAGED.encode()}; '
        f'active run dirs={active_runs}',
    )
    copy_tree(state_dir, os.path.join(art3, 'recovery-root-after-startup'))
    next_classification = (
        runs[0]['classification'] if runs else 'none'
    )
    mark('next-startup-read', classification=next_classification)

    # ------------------------------------------------------------------
    # Phase 4: explicit criterion-gated closure.
    # ------------------------------------------------------------------
    store = RecoveryStore(state_dir)
    try:
        report = store.finalize_run(
            run_id,
            user_markers={TRACKED: USER_MARKER},
            hook_markers={HOOK_TARGET: HOOK_MARKER},
            expected_hook_paths=[HOOK_TARGET],
            expected_user_sha256={TRACKED: user_final_sha},
        )
    except RecoveryCriteriaError as exc:
        report = exc.report
        write_text(
            os.path.join(art4, 'closure-report.json'),
            json.dumps(report, indent=2, ensure_ascii=False) + '\n',
        )
        located = store.find_run(run_id)
        if located is not None:
            copy_tree(located[1], os.path.join(art4, 'recovery-run-final'))
        failed = [c['name'] for c in report['criteria'] if not c['ok']]
        raise RegressionFailure(
            f'closure blocked by criteria: {failed}; see '
            f'{os.path.join(art4, "closure-report.json")}',
        ) from exc
    write_text(
        os.path.join(art4, 'closure-report.json'),
        json.dumps(report, indent=2, ensure_ascii=False) + '\n',
    )
    finalized_run = store.find_run(run_id)
    if finalized_run is not None:
        _, finalized_dir = finalized_run
        copy_tree(finalized_dir, os.path.join(art4, 'recovery-run-final'))
    failed_criteria = [c for c in report['criteria'] if not c['ok']]
    checks.check(
        'E07-closure-criteria-pass',
        'every closure criterion (integrity, index, provenance, apply, '
        'post-checks) holds',
        report['all_criteria_ok'] and not failed_criteria,
        '; '.join(f"{c['name']}={c['ok']}" for c in report['criteria']),
    )
    mark('criterion-closure-complete')

    tracked_final = read_bytes(os.path.join(repo, TRACKED))
    hook_final = read_bytes(os.path.join(repo, HOOK_TARGET))
    checks.check(
        'E08-user-unstaged-edit-restored',
        'the original unstaged edit U is restored verbatim in the worktree',
        tracked_final == TRACKED_USER_FINAL.encode(),
        f'sha256={sha256_bytes(tracked_final)} expected={user_final_sha}',
    )
    checks.check(
        'E09-hook-action-retained-distinguishable',
        'the hook write H survives and is attributed separately from U',
        hook_final == HOOK_TARGET_FINAL.encode()
        and report['attribution']['hook_action']['paths'] == [HOOK_TARGET]
        and report['attribution']['user_unstaged_edit']['paths'] == [TRACKED],
        f'hook sha256={sha256_bytes(hook_final)}; attribution='
        f"{json.dumps(report['attribution'], ensure_ascii=False)}",
    )

    tree_after_closure = run_git(
        ['write-tree'], cwd=repo, env=env,
    ).stdout.strip()
    cached_after = git_bytes_cmd(
        ['diff', '--cached', '--no-ext-diff', '--binary'],
        cwd=repo, env=env,
    )[1]
    checks.check(
        'E10-staged-content-preserved',
        'closure leaves the staged/index content exactly at baseline S',
        tree_after_closure == staged_tree_before
        and TRACKED_STAGED.encode() in cached_after
        and USER_MARKER.encode() not in cached_after
        and HOOK_MARKER.encode() not in cached_after,
        f'tree={tree_after_closure} base={staged_tree_before}',
    )

    # ------------------------------------------------------------------
    # Phase 5: freeze the three required result items.
    # ------------------------------------------------------------------
    capture_git_snapshot(repo, env, art1)
    changed_paths = run_git(
        ['diff', '--name-only'], cwd=repo, env=env,
    ).stdout
    write_text(os.path.join(art1, 'changed-paths.txt'), changed_paths)
    files_dir = os.path.join(art1, 'files')
    os.makedirs(files_dir, exist_ok=True)
    write_bytes(os.path.join(files_dir, TRACKED), tracked_final)
    write_bytes(os.path.join(files_dir, HOOK_TARGET), hook_final)
    write_artifact_manifest(art1, repo, [TRACKED, HOOK_TARGET])
    # Durable copy of the complete final working tree (git metadata lives in
    # the ephemeral workdir and is not part of the three result items).
    full_worktree = os.path.join(art1, 'full-worktree')
    shutil.copytree(
        repo, full_worktree,
        ignore=shutil.ignore_patterns('.git'),
    )

    # Staged bundle: index diff, ls-files, tree, raw index file and an
    # export of the index tree so the staged content can be read directly.
    write_bytes(os.path.join(art2, 'cached-vs-head.diff'), cached_after)
    ls_final = run_git(['ls-files', '-s'], cwd=repo, env=env).stdout
    write_text(os.path.join(art2, 'ls-files-stage.txt'), ls_final)
    write_text(os.path.join(art2, 'write-tree.txt'), tree_after_closure + '\n')
    shutil.copyfile(
        os.path.join(repo, '.git', 'index'),
        os.path.join(art2, 'index'),
    )
    staged_tree_dir = os.path.join(art2, 'staged-tree')
    os.makedirs(staged_tree_dir, exist_ok=True)
    checkout = subprocess.run(
        ['git', 'checkout-index', '-a', '-f',
         f'--prefix={staged_tree_dir}/'],
        cwd=repo, env=env, capture_output=True, text=True,
    )
    if checkout.returncode != 0:
        raise RegressionFailure(f'checkout-index failed: {checkout.stderr}')
    write_artifact_manifest(
        art2, staged_tree_dir,
        [TRACKED, HOOK_TARGET, CONFIG_NAME, HOOK_SCRIPT_REL],
    )
    # Manifest paths are relative to repo for the worktree bundle; rewrite
    # the staged manifest with paths relative to staged-tree export.
    staged_manifest = {
        'source': 'git index export via `git checkout-index`',
        'tree': tree_after_closure,
        'files': {},
    }
    for rel in [TRACKED, HOOK_TARGET, CONFIG_NAME, HOOK_SCRIPT_REL]:
        path = os.path.join(staged_tree_dir, rel)
        if os.path.isfile(path):
            staged_manifest['files'][rel] = {
                'sha256': sha256_file(path),
                'bytes': os.path.getsize(path),
            }
    write_text(
        os.path.join(art2, 'file-manifest.json'),
        json.dumps(staged_manifest, indent=2, ensure_ascii=False) + '\n',
    )

    # Second fresh startup read after closure: terminal state, nothing pending.
    startup_after_json = os.path.join(art3, 'startup-state-after-closure.json')
    probe2 = subprocess.run(
        [
            sys.executable, '-m', 'pre_commit.staged_recovery', 'startup',
            '--root', state_dir, '--json-out', startup_after_json,
        ],
        cwd=REPO_ROOT, env=probe_env, capture_output=True, text=True,
        timeout=60,
    )
    write_text(os.path.join(art3, 'startup-stdout-after-closure.txt'),
               probe2.stdout)
    write_text(os.path.join(art3, 'startup-stderr-after-closure.txt'),
               probe2.stderr)
    state_after = json.loads(read_bytes(startup_after_json))
    pending = [
        r for r in state_after['runs']
        if r['classification'] in {'stale_interrupted', 'live_owner'}
    ]
    checks.check(
        'E11-next-startup-terminal-state',
        'the next launch after closure reads only terminal run state with '
        'no incomplete recovery to take over',
        probe2.returncode == 0 and not pending
        and any(r['run_id'] == run_id and r['status'] == 'finalized'
                for r in state_after['runs']),
        'runs=' + json.dumps(
            [{k: r[k] for k in ('run_id', 'status', 'classification')}
             for r in state_after['runs']], ensure_ascii=False,
        ),
    )

    for bundle, required in (
            (art1, ('worktree-vs-index.diff', 'status-short.txt',
                    'file-manifest.json', os.path.join('files', TRACKED))),
            (art2, ('cached-vs-head.diff', 'ls-files-stage.txt',
                    'write-tree.txt', 'index', 'file-manifest.json')),
            (art3, ('startup-state.json', 'startup-stdout.txt',
                    'recovery-root-after-startup')),
    ):
        missing = [rel for rel in required
                   if not os.path.exists(os.path.join(bundle, rel))]
        checks.check(
            f'E12-artifacts-{os.path.basename(bundle)}',
            f'bundle present: {os.path.relpath(bundle, output)}',
            not missing, f'missing={missing}',
        )

    mark('artifacts-frozen')

    # Archive the live workdir (case repository including .git plus the
    # recovery state) so the exact interrupted scenario stays inspectable
    # after the ephemeral workdir is reclaimed.
    workdir_archive = os.path.join(output, 'case-repo-workdir.tar.gz')
    with tarfile.open(workdir_archive, 'w:gz') as archive:
        archive.add(workdir, arcname='fb57250-workdir')

    result = {
        'question_id': QUESTION_ID,
        'generated_at': utcnow(),
        'python': sys.version.split()[0],
        'output_root': output,
        'workdir': workdir,
        'workdir_archive': os.path.relpath(workdir_archive, output),
        'case_repo': repo,
        'state_dir': state_dir,
        'run_id': run_id,
        'markers': {
            'user_unstaged_edit': USER_MARKER,
            'hook_action_write': HOOK_MARKER,
        },
        'all_criteria_ok': checks.all_ok,
        'criteria': checks.items,
        'artifacts': {
            'worktree': os.path.relpath(art1, output),
            'staged': os.path.relpath(art2, output),
            'next_startup_state': os.path.relpath(art3, output),
            'interrupted_residue': os.path.relpath(art0, output),
            'closure': os.path.relpath(art4, output),
        },
        'attribution': {
            'user_unstaged_edit_U': {
                'file': TRACKED,
                'final_content_sha256': user_final_sha,
                'went_to': 'worktree (reapplied from journal patch by '
                           'criterion closure); never staged',
            },
            'hook_action_H': {
                'file': HOOK_TARGET,
                'final_content_sha256': hook_final_sha,
                'went_to': 'worktree (hook write retained and evidenced in '
                           'hook-action.diff); never staged',
            },
            'staged_index_S': {
                'file': TRACKED,
                'tree_sha': staged_tree_before,
                'went_to': 'staged index unchanged throughout',
            },
        },
        'timeline': timeline,
    }
    write_text(
        os.path.join(output, 'result.json'),
        json.dumps(result, indent=2, ensure_ascii=False) + '\n',
    )
    write_report(output, result, report)
    return result


def write_report(
        output: str, result: dict[str, Any], closure_report: dict[str, Any],
) -> None:
    lines: list[str] = []
    add = lines.append
    user_hash16 = result['attribution']['user_unstaged_edit_U'][
        'final_content_sha256'
    ][:16]
    hook_hash16 = result['attribution']['hook_action_H'][
        'final_content_sha256'
    ][:16]
    staged_tree = result['attribution']['staged_index_S']['tree_sha']
    add(f'# 回归报告 {QUESTION_ID}：钩子中断后的暂存恢复收尾')
    add('')
    add(f'- 生成时间（UTC）：{result["generated_at"]}')
    add(f'- 结论：**{"全部判据通过 ✅" if result["all_criteria_ok"] else "存在失败判据 ❌"}**')
    add(f'- 活场景工作目录（含 `.git`，位于临时区）：`{result["workdir"]}`')
    add(f'- 受控仓库：`{result["case_repo"]}`')
    add(f'- 恢复状态目录：`{result["state_dir"]}`')
    add('- 持久核对副本：工作区完整终态见 `artifacts/1-worktree/full-worktree/`，'
        '索引树导出见 `artifacts/2-staged/staged-tree/`。')
    add(f'- 完整活场景归档（含 `.git` 与恢复状态）：'
        f'`{result.get("workdir_archive", "case-repo-workdir.tar.gz")}`。')
    add(f'- 被中断的恢复运行：`{result["run_id"]}`')
    add('')
    add('## 场景与中断点')
    add('')
    add('1. 基线提交后，把 `tracked.txt` 的暂存内容设为 S'
        '（`tracked file staged line`）并 `git add`。')
    add('2. 开发者在工作区保留**原有未暂存编辑 U**：追加 '
        f'`user unstaged edit: {USER_MARKER}`；'
        f'最终内容 sha256 `{user_hash16}…`。')
    add('3. 真实 `pre-commit run`（子进程 `driver_run_check.py`）进入带日志的 '
        '`staged_files_only`：U 被存为运行目录内的校验补丁，工作区 '
        'checkout 回暂存树 S。')
    add('4. 本地钩子 `hooks/rewrite_hook.sh` **确实写入** '
        '`hook-target.txt`（内容含 '
        f'`{HOOK_MARKER}`，sha256 `{hook_hash16}…`），'
        '随后 `sleep 30`。')
    add('5. 监督进程轮询到与预期完全一致的钩子落盘内容后，才对整个进程组发 `SIGKILL`；'
        '中断严格发生在钩子写文件之后、恢复 `finally` 之前。')
    add('')
    add('## 判据结果')
    add('')
    add('| 判据 | 内容 | 结果 | 证据 |')
    add('| --- | --- | --- | --- |')
    for item in result['criteria']:
        detail = item['detail'].replace('|', '\\|').replace('\n', ' ')
        if len(detail) > 220:
            detail = detail[:217] + '…'
        add(f"| `{item['id']}` | {item['title']} | "
            f"{'✅' if item['ok'] else '❌'} | {detail} |")
    add('')
    add('收尾内部判据（`artifacts/4-closure/closure-report.json`）：')
    add('')
    for criterion in closure_report['criteria']:
        status_text = '通过' if criterion['ok'] else '失败'
        add(
            f"- `{criterion['name']}`：{status_text} — "
            f"{criterion['detail']}",
        )
    add('')
    add('## 三项保留结果（核对入口）')
    add('')
    add('- **工作区** `artifacts/1-worktree/`：收尾后的 '
        '`worktree-vs-index.diff`、`status-short.txt`、'
        '`files/tracked.txt`（U 已回来）与 '
        '`files/hook-target.txt`（H 保留）、`file-manifest.json`。'
        '两个动作在 diff 中分别来自不同文件，可按归属辨认。')
    add('- **暂存内容** `artifacts/2-staged/`：`cached-vs-head.diff`'
        '（相对 HEAD 只有 S）、`ls-files-stage.txt`、`write-tree.txt`、'
        '原始 `index`、`staged-tree/`（索引树导出）。'
        f'收尾前后 `write-tree` 均为 `{staged_tree}`。')
    add('- **下次启动读出的状态** `artifacts/3-next-startup-state/`：'
        '新进程执行 `python -m pre_commit.staged_recovery startup` '
        '写出的 `startup-state.json`（把被杀运行判为 '
        '`stale_interrupted` 并围栏到 `quarantine/`，'
        '`patch_applied=false`）、`startup-stdout.txt`、'
        '围栏后的 `recovery-root-after-startup/` 快照，以及收尾后的 '
        '`startup-state-after-closure.json`（终态 `finalized`，'
        '无待接手恢复）。')
    add('')
    add('## 未暂存编辑与钩子动作的去向')
    add('')
    add(f"- 原有未暂存编辑 U（`{TRACKED}` 中的 `{USER_MARKER}`）：中断时被保存在日志运行目录的 "
        '`user-unstaged.patch`（sha256 记入 journal）；下次启动只围栏不应用；'
        '判据收尾校验补丁完整性与索引基线后应用，最终原样回到工作区 `tracked.txt`，**未进入暂存区**。')
    add(f"- 钩子动作 H（`{HOOK_TARGET}` 中的 `{HOOK_MARKER}`）：SIGKILL 后仍在工作区，"
        '收尾时作为 `hook-action.diff` 证据固定；应用 U 不触碰该文件，钩子写入被保留且哈希不变，'
        '**也未进入暂存区**。')
    add('- 暂存区 S 全程未被钩子或恢复逻辑改写：`git write-tree` 前后一致，'
        '`git diff --cached` 不含 U/H 标记。')
    add('')
    add('## 复现')
    add('')
    add('```sh')
    add('# 从仓库根目录（使用已安装依赖的 .venv）')
    add('.venv/bin/python testing/regression/run_interruption_regression.py')
    add('# 或指定输出目录（pytest 回归使用临时目录）')
    add('.venv/bin/python testing/regression/run_interruption_regression.py '
        '--output /tmp/fb57250-regression')
    add('```')
    add('')
    add('自动化回归：`pytest tests/staged_recovery_test.py '
        'tests/staged_recovery_interruption_test.py -q`')
    add('')
    write_text(os.path.join(output, 'REPORT.md'), '\n'.join(lines) + '\n')


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    default_output = os.path.join(REPO_ROOT, 'regression-results', QUESTION_ID)
    parser.add_argument('--output', default=default_output,
                        help='directory for the frozen result bundles '
                             '(default: regression-results/FB-57250)')
    parser.add_argument('--workdir', default='',
                        help='live case repo / state directory; defaults to '
                             'a fresh directory under $TMPDIR')
    args = parser.parse_args(argv)
    try:
        result = run_scenario(
            os.path.abspath(args.output),
            workdir=os.path.abspath(args.workdir) if args.workdir else None,
        )
    except RegressionFailure as exc:
        print(f'REGRESSION FAILED: {exc}', file=sys.stderr)
        return 1
    print(json.dumps({
        'all_criteria_ok': result['all_criteria_ok'],
        'criteria_total': len(result['criteria']),
        'output_root': result['output_root'],
        'report': os.path.join(result['output_root'], 'REPORT.md'),
        'result_json': os.path.join(result['output_root'], 'result.json'),
    }, indent=2, ensure_ascii=False))
    return 0 if result['all_criteria_ok'] else 1


if __name__ == '__main__':
    raise SystemExit(main())
