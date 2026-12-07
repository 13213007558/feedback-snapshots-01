from __future__ import annotations

import contextlib
import json
import os.path

import pre_commit.constants as C
from pre_commit.commands.approve_hooks import _approval_path
from pre_commit.commands.approve_hooks import approve_hooks
from pre_commit.commands.install_uninstall import install_hooks
from pre_commit.util import cmd_output
from pre_commit.yaml import yaml_dump
from testing.fixtures import git_dir
from testing.fixtures import make_config_from_repo
from testing.fixtures import write_config
from testing.util import git_commit


def _make_mirror(tempdir_factory, hooks):
    path = git_dir(tempdir_factory)
    manifest = [
        {'id': hook_id, 'name': hook_id, 'entry': entry, 'language': 'system'}
        for hook_id, entry in hooks
    ]
    with open(os.path.join(path, C.MANIFEST_FILE), 'w') as f:
        f.write(yaml_dump(manifest))
    cmd_output('git', 'add', '.', cwd=path)
    git_commit(msg=_make_mirror.__name__, cwd=path)
    return path


def _clone_mirror(tempdir_factory, src):
    path = tempdir_factory.get()
    os.rmdir(path)
    cmd_output('git', 'clone', src, path)
    return path


def _commit_all(path, msg):
    cmd_output('git', 'add', '.', cwd=path)
    git_commit(msg=msg, cwd=path)


def _read_record(project):
    with open(_approval_path(C.CONFIG_FILE)) as f:
        return json.load(f)


def test_legacy_config_without_approval_runs(tempdir_factory, store):
    mirror = _make_mirror(tempdir_factory, [('foo', 'echo foo')])
    project = git_dir(tempdir_factory)
    write_config(project, make_config_from_repo(mirror))

    with contextlib.chdir(project):
        assert not os.path.exists(_approval_path(C.CONFIG_FILE))
        assert install_hooks(C.CONFIG_FILE, store) == 0


def test_approve_records_participating_definitions(tempdir_factory, store):
    mirror = _make_mirror(
        tempdir_factory, [('foo', 'echo foo'), ('bar', 'echo bar')],
    )
    project = git_dir(tempdir_factory)
    # only `foo` is part of this project's config
    write_config(
        project, make_config_from_repo(mirror, hooks=[{'id': 'foo'}]),
    )

    with contextlib.chdir(project):
        assert approve_hooks(C.CONFIG_FILE, store) == 0

        record = _read_record(project)
        assert record['version'] == 1
        assert [hook['id'] for hook in record['hooks']] == ['foo']
        definition = record['hooks'][0]['definition']
        assert definition['id'] == 'foo'
        assert definition['entry'] == 'echo foo'
        assert record['hooks'][0]['sha256']

        assert install_hooks(C.CONFIG_FILE, store) == 0


def test_mirror_migration_and_update_lifecycle(
        tempdir_factory, store, cap_out,
):
    mirror_a = _make_mirror(tempdir_factory, [('foo', 'echo foo')])
    # a second mirror with identical contents at a different url
    mirror_b = _clone_mirror(tempdir_factory, mirror_a)

    project = git_dir(tempdir_factory)
    write_config(project, make_config_from_repo(mirror_a))

    with contextlib.chdir(project):
        assert approve_hooks(C.CONFIG_FILE, store) == 0
        approved = _read_record(project)
        assert install_hooks(C.CONFIG_FILE, store) == 0

        # moving to the other mirror keeps the approval valid
        write_config(project, make_config_from_repo(mirror_b))
        assert install_hooks(C.CONFIG_FILE, store) == 0

        # a normal update which does not touch hook definitions is fine
        with open(os.path.join(mirror_b, 'README.md'), 'w') as f:
            f.write('hello\n')
        _commit_all(mirror_b, 'add readme')
        write_config(project, make_config_from_repo(mirror_b))
        assert install_hooks(C.CONFIG_FILE, store) == 0

        # the store now holds clones of both the old environment and the
        # new mirror -- a definition change must still be detected from
        # the definition handed to the project this time
        manifest_path = os.path.join(mirror_b, C.MANIFEST_FILE)
        with open(manifest_path) as f:
            assert 'echo foo' in f.read()
        with open(manifest_path, 'w') as f:
            f.write(yaml_dump([{
                'id': 'foo',
                'name': 'foo',
                'entry': 'echo changed',
                'language': 'system',
            }]))
        _commit_all(mirror_b, 'change hook definition')
        write_config(project, make_config_from_repo(mirror_b))

        assert install_hooks(C.CONFIG_FILE, store) == 1
        out = cap_out.get()
        assert '- changed: foo' in out
        assert 'pre-commit approve-hooks' in out
        # the approval record itself was not modified
        assert _read_record(project) == approved

        # after review the new definition can be approved
        assert approve_hooks(C.CONFIG_FILE, store) == 0
        assert _read_record(project) != approved
        assert install_hooks(C.CONFIG_FILE, store) == 0


def test_added_hook_needs_approval(tempdir_factory, store, cap_out):
    mirror = _make_mirror(
        tempdir_factory, [('foo', 'echo foo'), ('bar', 'echo bar')],
    )
    project = git_dir(tempdir_factory)
    write_config(
        project, make_config_from_repo(mirror, hooks=[{'id': 'foo'}]),
    )

    with contextlib.chdir(project):
        assert approve_hooks(C.CONFIG_FILE, store) == 0

        write_config(project, make_config_from_repo(mirror))
        assert install_hooks(C.CONFIG_FILE, store) == 1
        assert '- added: bar' in cap_out.get()


def test_removed_hook_needs_approval(tempdir_factory, store, cap_out):
    mirror = _make_mirror(
        tempdir_factory, [('foo', 'echo foo'), ('bar', 'echo bar')],
    )
    project = git_dir(tempdir_factory)
    write_config(project, make_config_from_repo(mirror))

    with contextlib.chdir(project):
        assert approve_hooks(C.CONFIG_FILE, store) == 0

        write_config(
            project, make_config_from_repo(mirror, hooks=[{'id': 'foo'}]),
        )
        assert install_hooks(C.CONFIG_FILE, store) == 1
        assert '- removed: bar' in cap_out.get()
