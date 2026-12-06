from __future__ import annotations

import contextlib
import os
from pathlib import Path

import pytest

import pre_commit.constants as C
from pre_commit import git
from pre_commit.clientlib import load_config_contents
from pre_commit.commands.migrate_config import migrate_config
from pre_commit.commands.run import run
from pre_commit.envcontext import envcontext
from pre_commit.execution_plan import compute_execution_plan
from pre_commit.execution_plan import diff_execution_plans
from pre_commit.execution_plan import format_plan_diff
from testing.fixtures import git_dir
from testing.fixtures import make_repo
from testing.fixtures import modify_manifest
from testing.fixtures import write_config
from testing.util import cmd_output
from testing.util import git_commit
from testing.util import run_opts


def _plan(config, store, stage_files, stages=('pre-commit', 'pre-push')):
    return compute_execution_plan(
        load_config_contents(config, 'cfg.yaml'),
        store,
        stage_files,
        stages=stages,
    )


def _one(entries, hook_id):
    match, = tuple(entry for entry in entries if entry.id == hook_id)
    return match


def _read_record(record_dir: Path, label: str) -> list[str]:
    path = record_dir.joinpath(f'{label}.txt')
    if not path.exists():
        return []
    return path.read_text().split()


@pytest.mark.parametrize(
    ('manifest_stages', 'config_stages', 'default_stages', 'expected'),
    (
        # the manifest supplies stages and the project does not override
        (['commit', 'push'], None, None, {'pre-commit', 'pre-push'}),
        # explicit project override wins over manifest and default
        (['commit'], ['push'], ['commit'], {'pre-push'}),
        # project override with no manifest stages
        (None, ['commit'], None, {'pre-commit'}),
        # project override still wins when a top-level default exists
        (None, ['commit'], ['push'], {'pre-commit'}),
        # nothing explicit anywhere: inherit the top-level default
        (None, None, ['commit', 'push'], {'pre-commit', 'pre-push'}),
        # an explicit empty list falls through to the top-level default
        (['commit'], [], ['push'], {'pre-push'}),
    ),
)
def test_plan_resolves_stage_inheritance(
        tempdir_factory, store, manifest_stages, config_stages,
        default_stages, expected,
):
    path = make_repo(tempdir_factory, 'plan_stages_repo')
    with modify_manifest(path) as manifest:
        if manifest_stages is None:
            del manifest[0]['stages']
        else:
            manifest[0]['stages'] = manifest_stages

    hook = {'id': 'inherited-stages'}
    if config_stages is not None:
        hook['stages'] = config_stages

    config = {
        'repos': [{
            'repo': f'file://{path}',
            'rev': git.head_rev(path),
            'hooks': [hook],
        }],
    }
    if default_stages is not None:
        config['default_stages'] = default_stages

    git_path = git_dir(tempdir_factory)
    write_config(git_path, config)
    contents = Path(git_path, C.CONFIG_FILE).read_text()

    plan = _plan(
        contents,
        store,
        {'pre-commit': ('src/one.py',), 'pre-push': ('src/two.py',)},
    )
    stages = {
        entry.stage for entry in plan if entry.id == 'inherited-stages'
    }
    assert stages == expected


def test_plan_preserves_types_and_path_filters(store, in_tmpdir):
    Path('src_py.py').touch()
    Path('src_md.md').touch()
    Path('docs.txt').touch()

    config = '''\
repos:
-   repo: local
    hooks:
    -   id: py-only
        name: py only
        entry: echo
        language: system
        files: ^src_py\\.py$
        types: [python]
        stages: [pre-commit]
'''
    plan = _plan(
        config,
        store,
        ('src_py.py', 'src_md.md', 'docs.txt'),
        stages=('pre-commit',),
    )
    entry, = plan
    assert entry.matched == ('src_py.py',)
    assert entry.received == ('src_py.py',)


def test_diff_reports_hook_stage_and_files(store, in_tmpdir):
    Path('docs').mkdir()
    Path('docs/readme.md').touch()

    config = '''\
repos:
-   repo: local
    hooks:
    -   id: doc-hook
        name: doc hook
        entry: echo
        language: system
        files: ^docs/.*\\.md$
        stages: [pre-push]
'''
    moved = config.replace('stages: [pre-push]', 'stages: [pre-commit]')
    files = {
        'pre-commit': ('docs/readme.md',),
        'pre-push': ('docs/readme.md',),
    }

    diff = diff_execution_plans(
        _plan(config, store, files),
        _plan(moved, store, files),
    )
    assert not diff.empty

    lines = format_plan_diff(diff)
    assert any(
        'stage `pre-push` hook `local => doc-hook`: removed' in line
        for line in lines
    )
    assert any(
        'stage `pre-commit` hook `local => doc-hook`: added' in line
        for line in lines
    )
    assert any('["docs/readme.md"]' in line for line in lines)


def test_migrate_check_behavior_equivalent(in_tmpdir, store):
    contents = '''\
default_stages: [commit, push]
repos:
-   repo: local
    hooks:
    -   id: checked
        name: checked
        entry: echo
        language: system
        files: \\.py$
'''
    Path(C.CONFIG_FILE).write_text(contents)
    assert migrate_config(
        C.CONFIG_FILE, check=True, files=['a.py'], store=store,
    ) == 0


def test_migrate_check_detects_default_stage_drop(in_tmpdir, store, capsys):
    good = '''\
default_stages: [commit, push]
repos:
-   repo: local
    hooks:
    -   id: checked
        name: checked
        entry: echo
        language: system
'''
    Path(C.CONFIG_FILE).write_text(good)
    Path('bad.yaml').write_text(good.replace('[commit, push]', '[commit]'))

    # `--against` is the reference (old) configuration; the difference is
    # what the current configuration adds relative to it
    ret = migrate_config(
        C.CONFIG_FILE, against='bad.yaml', files=['a.py'], store=store,
    )
    out, _ = capsys.readouterr()
    assert ret == 1
    assert 'stage `pre-push` hook `local => checked`: added' in out


def test_migrate_check_does_not_accept_parseable_yaml(
        in_tmpdir, store, capsys,
):
    good = '''\
repos:
-   repo: local
    hooks:
    -   id: checked
        name: checked
        entry: echo
        language: system
        files: \\.py$
        stages: [commit]
'''
    Path(C.CONFIG_FILE).write_text(good)
    Path('bad.yaml').write_text(good.replace('        stages: [commit]\n', ''))
    # both files are valid yaml; only the resolved plan shows the difference
    load_config_contents(good, 'good.yaml')
    load_config_contents(
        Path('bad.yaml').read_text(), 'bad.yaml',
    )
    ret = migrate_config(
        C.CONFIG_FILE, against='bad.yaml', files=['a.py'], store=store,
    )
    out, _ = capsys.readouterr()
    assert ret == 1
    assert 'Execution plan differs' in out


def test_migrate_twice_is_idempotent(in_tmpdir, store, capsys):
    Path(C.CONFIG_FILE).write_text(
        'default_stages: [commit, push]\nrepos: []\n',
    )
    assert migrate_config(C.CONFIG_FILE, store=store) == 0
    first = Path(C.CONFIG_FILE).read_text()
    capsys.readouterr()

    assert migrate_config(C.CONFIG_FILE, store=store) == 0
    assert Path(C.CONFIG_FILE).read_text() == first
    out, _ = capsys.readouterr()
    assert out == 'Configuration is already migrated.\n'


# ---------------------------------------------------------------------------
# end-to-end: a real git repository whose hooks record the files they receive
# ---------------------------------------------------------------------------


def _write_local_record_script(repo: str) -> None:
    Path(repo, 'bin').mkdir()
    script = Path(repo, 'bin', 'record.sh')
    script.write_text(
        '#!/usr/bin/env bash\n'
        'set -eu\n'
        'label=$1\n'
        'shift\n'
        'printf \'%s\\n\' "$@" > "${RECORD_DIR}/${label}.txt"\n',
    )
    os.chmod(script, 0o755)


@pytest.fixture
def recording_repo(tempdir_factory, store):
    """A repo config exercising all three stage sources at once."""
    hook_repo = make_repo(tempdir_factory, 'plan_stages_repo')
    repo = git_dir(tempdir_factory)
    _write_local_record_script(repo)

    config = f'''\
default_stages: [push]
repos:
-   repo: file://{hook_repo}
    rev: {git.head_rev(hook_repo)}
    hooks:
    -   id: inherited-stages
    -   id: explicit-override
        stages: [commit]
-   repo: local
    hooks:
    -   id: local-default
        name: local default
        entry: bin/record.sh
        language: script
        args: [local-default]
        files: ^src/.*\\.md$
'''
    Path(repo, C.CONFIG_FILE).write_text(config)
    Path(repo, 'src').mkdir()
    Path(repo, 'src', 'a.py').write_text('x = 1\n')
    Path(repo, 'src', 'c.md').write_text('doc\n')
    cmd_output('git', 'add', '.', cwd=repo)
    git_commit(cwd=repo)
    # commit the hook script separately so it is not part of the changes a
    # pre-push run would inspect
    cmd_output('git', 'add', 'bin', cwd=repo)
    git_commit(cwd=repo, all_files=False)
    # keep a clean tree so that later commits only contain intended changes
    cmd_output('git', 'add', '.', cwd=repo)
    git_commit(cwd=repo)

    yield repo, store


def _prepare_changes(repo: str) -> None:
    Path(repo, 'src', 'a.py').write_text('x = 2\n')
    Path(repo, 'src', 'b.py').write_text('y = 3\n')
    Path(repo, 'src', 'd.md').write_text('more docs\n')
    Path(repo, 'src', 'notes.txt').write_text('not tracked by any hook\n')
    cmd_output('git', 'add', 'src', cwd=repo)


def _run_stage(repo: str, store, stage: str, record_dir: str, **opts):
    with contextlib.chdir(repo), envcontext((('RECORD_DIR', record_dir),)):
        run(C.CONFIG_FILE, store, run_opts(hook_stage=stage, **opts))


def test_real_hooks_receive_the_planned_files(recording_repo, tmpdir):
    repo, store = recording_repo
    _prepare_changes(repo)

    commit_records = str(tmpdir.join('commit-records'))
    os.makedirs(commit_records)
    _run_stage(repo, store, 'pre-commit', commit_records)

    # manifest stages + manifest filters select only the python file
    assert _read_record(Path(commit_records), 'inherited-stages') == [
        'src/a.py', 'src/b.py',
    ]
    # the explicit project override moves this hook to commit and its own
    # manifest path filter keeps it on markdown
    assert _read_record(Path(commit_records), 'explicit-override') == [
        'src/d.md',
    ]
    # local hook inherits the top-level `default_stages: [push]`
    assert _read_record(Path(commit_records), 'local-default') == []

    parent = cmd_output('git', 'rev-parse', 'HEAD', cwd=repo)[1].strip()
    git_commit(cwd=repo)
    head = cmd_output('git', 'rev-parse', 'HEAD', cwd=repo)[1].strip()
    with contextlib.chdir(repo):
        changed = git.get_changed_files(parent, head)

    push_records = str(tmpdir.join('push-records'))
    os.makedirs(push_records)
    _run_stage(
        repo, store, 'pre-push', push_records,
        from_ref=parent, to_ref=head,
    )
    assert _read_record(Path(push_records), 'inherited-stages') == [
        'src/a.py', 'src/b.py',
    ]
    # the explicit commit-only override excludes this hook from push
    assert _read_record(Path(push_records), 'explicit-override') == []
    # the default stage puts the local hook on push
    assert _read_record(Path(push_records), 'local-default') == ['src/d.md']

    # the plan computed from the real git file universes must match the
    # files the hooks actually received
    with contextlib.chdir(repo):
        plan = _plan(
            Path(repo, C.CONFIG_FILE).read_text(),
            store,
            {'pre-push': changed},
            stages=('pre-push',),
        )
    assert list(_one(
        (e for e in plan if e.stage == 'pre-push'), 'inherited-stages',
    ).received) == ['src/a.py', 'src/b.py']
    assert list(_one(
        (e for e in plan if e.stage == 'pre-push'), 'local-default',
    ).received) == ['src/d.md']


def test_migration_preserves_actual_execution(recording_repo, tmpdir, capsys):
    repo, store = recording_repo

    # snapshot the hook plan before migration
    before = _plan(
        Path(repo, C.CONFIG_FILE).read_text(),
        store,
        {
            'pre-commit': ('src/a.py', 'src/b.py', 'src/d.md'),
            'pre-push': ('src/a.py', 'src/b.py', 'src/d.md'),
        },
    )

    # migrate twice: the second run must be a no-op
    assert migrate_config(os.path.join(repo, C.CONFIG_FILE), store=store) == 0
    capsys.readouterr()
    first = Path(repo, C.CONFIG_FILE).read_text()
    assert migrate_config(os.path.join(repo, C.CONFIG_FILE), store=store) == 0
    capsys.readouterr()
    assert Path(repo, C.CONFIG_FILE).read_text() == first

    after = _plan(
        first,
        store,
        {
            'pre-commit': ('src/a.py', 'src/b.py', 'src/d.md'),
            'pre-push': ('src/a.py', 'src/b.py', 'src/d.md'),
        },
    )
    assert diff_execution_plans(before, after).empty

    # and the migrated configuration actually runs the same way
    cmd_output('git', 'add', '.', cwd=repo)
    git_commit(cwd=repo)
    _prepare_changes(repo)

    commit_records = str(tmpdir.join('migrated-commit'))
    os.makedirs(commit_records)
    _run_stage(repo, store, 'pre-commit', commit_records)
    assert _read_record(Path(commit_records), 'inherited-stages') == [
        'src/a.py', 'src/b.py',
    ]
    assert _read_record(Path(commit_records), 'explicit-override') == [
        'src/d.md',
    ]
    assert _read_record(Path(commit_records), 'local-default') == []


def test_check_points_at_hook_stage_and_files(recording_repo, capsys):
    repo, store = recording_repo
    config_path = os.path.join(repo, C.CONFIG_FILE)

    # a hand-edited copy where the inherited manifest hook was pinned to
    # commit -- valid yaml, but different runtime behavior
    reference = os.path.join(repo, 'reference.yaml')
    contents = Path(config_path).read_text()
    Path(reference).write_text(
        contents.replace(
            '    -   id: inherited-stages\n',
            '    -   id: inherited-stages\n        stages: [commit]\n',
        ),
    )

    with contextlib.chdir(repo):
        ret = migrate_config(
            config_path, against=reference,
            all_files=True,
            hook_stages=['pre-push'],
            store=store,
        )
    out, _ = capsys.readouterr()
    assert ret == 1
    assert 'hook `file://' in out
    assert 'inherited-stages' in out
    assert 'stage `pre-push`' in out
    assert 'src/a.py' in out
