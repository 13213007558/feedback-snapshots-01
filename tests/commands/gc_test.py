from __future__ import annotations

import os
import subprocess
import sys
import time

import pre_commit.constants as C
from pre_commit import git
from pre_commit.clientlib import load_config
from pre_commit.commands.autoupdate import autoupdate
from pre_commit.commands.gc import gc
from pre_commit.commands.install_uninstall import install_hooks
from pre_commit.repository import all_hooks
from pre_commit.store import RECLAIMED_MARKER
from pre_commit.store import Store
from testing.fixtures import make_config_from_repo
from testing.fixtures import make_repo
from testing.fixtures import modify_config
from testing.fixtures import sample_local_config
from testing.fixtures import sample_meta_config
from testing.fixtures import write_config
from testing.util import git_commit
from testing.util import xfailif_windows


def _repo_count(store):
    with store.connect() as db:
        return db.execute('SELECT COUNT(1) FROM repos').fetchone()[0]


def _config_count(store):
    with store.connect() as db:
        return db.execute('SELECT COUNT(1) FROM configs').fetchone()[0]


def _remove_config_assert_cleared(store, cap_out):
    os.remove(C.CONFIG_FILE)
    assert not gc(store)
    assert _config_count(store) == 0
    assert _repo_count(store) == 0
    assert cap_out.get().splitlines()[-1] == '1 repo(s) removed.'


def test_gc(tempdir_factory, store, in_git_dir, cap_out):
    path = make_repo(tempdir_factory, 'script_hooks_repo')
    old_rev = git.head_rev(path)
    git_commit(cwd=path)

    write_config('.', make_config_from_repo(path, rev=old_rev))
    store.mark_config_used(C.CONFIG_FILE)

    # update will clone both the old and new repo, making the old one gc-able
    assert not install_hooks(C.CONFIG_FILE, store)
    assert not autoupdate(C.CONFIG_FILE, freeze=False, tags_only=False)
    assert not install_hooks(C.CONFIG_FILE, store)

    assert _config_count(store) == 1
    assert _repo_count(store) == 2
    assert not gc(store)
    assert _config_count(store) == 1
    assert _repo_count(store) == 1
    assert cap_out.get().splitlines()[-1] == '1 repo(s) removed.'

    _remove_config_assert_cleared(store, cap_out)


def test_gc_repo_not_cloned(tempdir_factory, store, in_git_dir, cap_out):
    path = make_repo(tempdir_factory, 'script_hooks_repo')
    write_config('.', make_config_from_repo(path))
    store.mark_config_used(C.CONFIG_FILE)

    assert _config_count(store) == 1
    assert _repo_count(store) == 0
    assert not gc(store)
    assert _config_count(store) == 1
    assert _repo_count(store) == 0
    assert cap_out.get().splitlines()[-1] == '0 repo(s) removed.'


def test_gc_meta_repo_does_not_crash(store, in_git_dir, cap_out):
    write_config('.', sample_meta_config())
    store.mark_config_used(C.CONFIG_FILE)
    assert not gc(store)
    assert cap_out.get().splitlines()[-1] == '0 repo(s) removed.'


def test_gc_local_repo_does_not_crash(store, in_git_dir, cap_out):
    write_config('.', sample_local_config())
    store.mark_config_used(C.CONFIG_FILE)
    assert not gc(store)
    assert cap_out.get().splitlines()[-1] == '0 repo(s) removed.'


def test_gc_unused_local_repo_with_env(store, in_git_dir, cap_out):
    config = {
        'repo': 'local',
        'hooks': [{
            'id': 'flake8', 'name': 'flake8', 'entry': 'flake8',
            # a `language: python` local hook will create an environment
            'types': ['python'], 'language': 'python',
        }],
    }
    write_config('.', config)
    store.mark_config_used(C.CONFIG_FILE)

    # this causes the repositories to be created
    all_hooks(load_config(C.CONFIG_FILE), store)

    assert _config_count(store) == 1
    assert _repo_count(store) == 1
    assert not gc(store)
    assert _config_count(store) == 1
    assert _repo_count(store) == 1
    assert cap_out.get().splitlines()[-1] == '0 repo(s) removed.'

    _remove_config_assert_cleared(store, cap_out)


def test_gc_config_with_missing_hook(
        tempdir_factory, store, in_git_dir, cap_out,
):
    path = make_repo(tempdir_factory, 'script_hooks_repo')
    write_config('.', make_config_from_repo(path))
    store.mark_config_used(C.CONFIG_FILE)
    # to trigger a clone
    all_hooks(load_config(C.CONFIG_FILE), store)

    with modify_config() as config:
        # add a hook which does not exist, make sure we don't crash
        config['repos'][0]['hooks'].append({'id': 'does-not-exist'})

    assert _config_count(store) == 1
    assert _repo_count(store) == 1
    assert not gc(store)
    assert _config_count(store) == 1
    assert _repo_count(store) == 1
    assert cap_out.get().splitlines()[-1] == '0 repo(s) removed.'

    _remove_config_assert_cleared(store, cap_out)


def test_gc_deletes_invalid_configs(store, in_git_dir, cap_out):
    config = {'i am': 'invalid'}
    write_config('.', config)
    store.mark_config_used(C.CONFIG_FILE)

    assert _config_count(store) == 1
    assert not gc(store)
    assert _config_count(store) == 0
    assert cap_out.get().splitlines()[-1] == '0 repo(s) removed.'


def test_invalid_manifest_gcd(tempdir_factory, store, in_git_dir, cap_out):
    # clean up repos from old pre-commit versions
    path = make_repo(tempdir_factory, 'script_hooks_repo')
    write_config('.', make_config_from_repo(path))
    store.mark_config_used(C.CONFIG_FILE)

    # trigger a clone
    install_hooks(C.CONFIG_FILE, store)

    # we'll "break" the manifest to simulate an old version clone
    with store.connect() as db:
        path, = db.execute('SELECT path FROM repos').fetchone()
    os.remove(os.path.join(path, C.MANIFEST_FILE))

    assert _config_count(store) == 1
    assert _repo_count(store) == 1
    assert not gc(store)
    assert _config_count(store) == 1
    assert _repo_count(store) == 0
    assert cap_out.get().splitlines()[-1] == '1 repo(s) removed.'


def test_gc_pre_1_14_roll_forward(store, cap_out):
    with store.connect() as db:  # simulate pre-1.14.0
        db.executescript('DROP TABLE configs')

    assert not gc(store)
    assert cap_out.get() == '0 repo(s) removed.\n'


# ---------------------------------------------------------------------------
# cross-project, in-flight garbage collection
#
# Two projects share one pre-commit home and point at the same hook repository
# and revision.  One uses the hook with no extra dependencies (fully shared
# environment) and the other adds an ``additional_dependencies`` entry (a
# separate environment for the same repo+rev).  The ``fake`` language needs no
# network and blocks on a barrier file so a hook can be paused mid-execution
# while garbage collection runs.
# ---------------------------------------------------------------------------

_RUNNER = os.path.join(
    os.path.dirname(
        os.path.dirname(
            os.path.dirname(os.path.abspath(__file__)),
        ),
    ),
    'testing', 'gc_harness', 'runner.py',
)


def _env(home, barrier, build_log):
    return {
        **os.environ,
        'PRE_COMMIT_HOME': str(home),
        'PRE_COMMIT_FAKE_BARRIER': str(barrier),
        'PRE_COMMIT_FAKE_BUILD_LOG': str(build_log),
        'GIT_ALLOW_PROTOCOL': 'file',
    }


def _make_hook_repo(path):
    repo = path / 'hookrepo'
    repo.mkdir()
    (repo / '.pre-commit-hooks.yaml').write_text(
        '-   id: fake-hook\n'
        '    name: Fake Hook\n'
        '    entry: bin/hook.sh\n'
        '    language: fake\n'
        "    files: ''\n"
        '    always_run: true\n',
    )
    bin_dir = repo / 'bin'
    bin_dir.mkdir()
    hook = bin_dir / 'hook.sh'
    hook.write_text('#!/usr/bin/env bash\necho hook-ran\nexit 0\n')
    hook.chmod(0o755)
    subprocess.run(('git', 'init'), cwd=repo, check=True, capture_output=True)
    subprocess.run(
        ('git', 'add', '.'), cwd=repo, check=True, capture_output=True,
    )
    subprocess.run(
        ('git', '-c', 'user.name=t', '-c', 'user.email=t@e',
         'commit', '-qm', 'hook'),
        cwd=repo, check=True, capture_output=True,
    )
    return repo


def _make_project(path, name, hook_repo, rev, deps=()):
    project = path / name
    project.mkdir()
    subprocess.run(
        ('git', 'init'), cwd=project, check=True, capture_output=True,
    )
    hook = {'id': 'fake-hook'}
    if deps:
        hook['additional_dependencies'] = list(deps)
    write_config(str(project), {
        'repos': [{
            'repo': f'file://{hook_repo}',
            'rev': rev,
            'hooks': [hook],
        }],
    })
    return project


def _spawn(home, barrier, build_log, cwd, mode):
    return subprocess.Popen(
        (sys.executable, _RUNNER, mode),
        cwd=str(cwd),
        env=_env(home, barrier, build_log),
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
    )


def _wait_for_lease(home, timeout=10.0):
    in_flight = home / 'in-flight'
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if in_flight.exists() and any(in_flight.iterdir()):
            return
        time.sleep(0.05)
    raise AssertionError('timed out waiting for an in-flight lease')


def _repo_paths(home):
    store = Store(str(home))
    with store.connect() as db:
        return {
            repo: path
            for repo, path in db.execute('SELECT repo, path FROM repos')
        }


def _wait_for(proc, timeout=20.0):
    try:
        out, _ = proc.communicate(timeout=timeout)
    except subprocess.TimeoutExpired:
        proc.kill()
        out, _ = proc.communicate()
        raise
    return proc.returncode, out.decode()


def _env_deps(env_path):
    with open(os.path.join(env_path, 'fake_env-default', 'deps.txt')) as f:
        return f.read()


@xfailif_windows  # pragma: win32 no cover
def test_gc_waits_for_in_flight_hook_and_rebuilds(tmp_path):
    hook_repo = _make_hook_repo(tmp_path)
    rev = git.head_rev(str(hook_repo))

    home = tmp_path / 'home'
    home.mkdir()
    project_a = _make_project(tmp_path, 'projA', hook_repo, rev)
    project_b = _make_project(
        tmp_path, 'projB', hook_repo, rev, deps=('extra-pkg==1.0',),
    )

    barrier = tmp_path / 'barrier'
    build_log = tmp_path / 'builds.log'
    barrier.touch()  # warm-up runs complete immediately

    # both projects build their environment against the shared home
    for project in (project_a, project_b):
        proc = _spawn(home, barrier, build_log, project, 'run')
        code, out = _wait_for(proc)
        assert code == 0, out

    paths = _repo_paths(home)
    repo_url = f'file://{hook_repo}'
    shared_path = paths[repo_url]
    dep_path = paths[f'{repo_url}:extra-pkg==1.0']
    assert shared_path != dep_path
    # the two environments record their own dependency sets on disk
    assert _env_deps(shared_path) == ''
    assert _env_deps(dep_path) == 'extra-pkg==1.0'

    # mark both configs as used so gc keeps both environments initially
    store = Store(str(home))
    store.mark_config_used(str(project_a / C.CONFIG_FILE))
    store.mark_config_used(str(project_b / C.CONFIG_FILE))

    # remove the barrier so the next hook blocks in the middle of execution
    barrier.unlink()
    running = _spawn(home, barrier, build_log, project_b, 'run')
    _wait_for_lease(home)

    # the dep-specific environment is now leased while its hook is running
    in_flight = list((home / 'in-flight').iterdir())
    assert in_flight and in_flight[0].name.endswith(
        '-' + os.path.basename(dep_path),
    )

    # projB drops its last reference (config removed) while the hook runs
    with store.connect() as db:
        db.execute(
            'DELETE FROM configs WHERE path = ?',
            (os.path.realpath(str(project_b / C.CONFIG_FILE)),),
        )

    # gc during execution: the busy env is marked but must stay on disk
    gc_proc = _spawn(home, barrier, build_log, project_b, 'gc')
    code, out = _wait_for(gc_proc)
    assert code == 0, out
    assert os.path.isdir(dep_path)
    assert os.path.exists(os.path.join(dep_path, RECLAIMED_MARKER))
    # the fully shared environment is untouched (projA still references it)
    assert os.path.isdir(shared_path)
    assert not os.path.exists(os.path.join(shared_path, RECLAIMED_MARKER))
    # and the database no longer tracks the reclaimed dep-specific environment
    assert f'{repo_url}:extra-pkg==1.0' not in _repo_paths(home)

    # let the in-flight hook finish -- gc must have waited for it
    barrier.touch()
    code, out = _wait_for(running)
    assert code == 0, out
    assert 'Passed' in out
    assert not any((home / 'in-flight').iterdir())
    # still on disk until a subsequent collection sweeps the idle marker
    assert os.path.isdir(dep_path)

    # next gc reclaims the now-idle marked directory
    code, out = _wait_for(_spawn(home, barrier, build_log, project_b, 'gc'))
    assert code == 0, out
    assert not os.path.exists(dep_path)
    assert os.path.isdir(shared_path)

    # a new reference appears after the reclaim judgment: the next run can
    # only use a complete, freshly rebuilt environment (never the stale one)
    builds_before = build_log.read_text().count('BUILD')
    store.mark_config_used(str(project_b / C.CONFIG_FILE))
    code, out = _wait_for(_spawn(home, barrier, build_log, project_b, 'run'))
    assert code == 0, out
    builds_after = build_log.read_text().count('BUILD')
    assert builds_after == builds_before + 1

    rebuilt = _repo_paths(home)[f'{repo_url}:extra-pkg==1.0']
    assert rebuilt != dep_path
    assert not os.path.exists(os.path.join(rebuilt, RECLAIMED_MARKER))
    assert _env_deps(rebuilt) == 'extra-pkg==1.0'
