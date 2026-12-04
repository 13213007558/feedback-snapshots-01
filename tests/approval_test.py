from __future__ import annotations

import pre_commit.constants as C
from pre_commit import git
from pre_commit.approval import manifest_sha256
from pre_commit.approval import record_approval
from pre_commit.approval import verify_approvals
from pre_commit.commands.install_uninstall import install
from pre_commit.util import cmd_output
from testing.fixtures import make_repo
from testing.fixtures import modify_manifest


def _write_config(directory, repo_path, rev):
    cfg = directory.join(C.CONFIG_FILE)
    cfg.write(
        'repos:\n'
        f'-   repo: {repo_path}\n'
        f'    rev: {rev}\n'
        '    hooks:\n'
        '    -   id: foo\n'
    )
    return cfg


def _tamper_manifest_at_tag(path, tag):
    with modify_manifest(path) as manifest:
        manifest[0]['files'] = '\\.(py|sh)$'
    cmd_output('git', 'tag', '-f', tag, cwd=path)


def test_verify_approvals_no_approval_file(tmpdir):
    cfg = _write_config(tmpdir, 'some-repo', 'v1')
    assert verify_approvals(str(cfg)) == []


def test_verify_approvals_unrecorded_repo_is_skipped(tmpdir, tempdir_factory):
    path = make_repo(tempdir_factory, 'python_hooks_repo')
    cfg = _write_config(tmpdir, path, git.head_rev(path))
    record_approval(str(cfg), 'some-other-repo', 'v1', '0' * 64)
    assert verify_approvals(str(cfg)) == []


def test_verify_approvals_ok(tmpdir, tempdir_factory):
    path = make_repo(tempdir_factory, 'python_hooks_repo')
    rev = git.head_rev(path)
    cfg = _write_config(tmpdir, path, rev)
    record_approval(str(cfg), path, rev, manifest_sha256(path, rev))
    assert verify_approvals(str(cfg)) == []


def test_verify_approvals_rev_mismatch(tmpdir, tempdir_factory):
    path = make_repo(tempdir_factory, 'python_hooks_repo')
    rev = git.head_rev(path)
    cfg = _write_config(tmpdir, path, rev)
    record_approval(str(cfg), path, 'v1', manifest_sha256(path, rev))

    errors = verify_approvals(str(cfg))
    assert len(errors) == 1
    assert 'approval invalidated' in errors[0]
    assert rev in errors[0]


def test_verify_approvals_manifest_tampered(tmpdir, tempdir_factory):
    path = make_repo(tempdir_factory, 'python_hooks_repo')
    cmd_output('git', 'tag', 'v1', cwd=path)
    cfg = _write_config(tmpdir, path, 'v1')
    record_approval(str(cfg), path, 'v1', manifest_sha256(path, 'v1'))
    assert verify_approvals(str(cfg)) == []

    _tamper_manifest_at_tag(path, 'v1')

    errors = verify_approvals(str(cfg))
    assert len(errors) == 1
    assert 'approval invalidated' in errors[0]
    assert 'does not match the approved manifest' in errors[0]


def test_install_ok_with_valid_approval(in_git_dir, store, tempdir_factory):
    path = make_repo(tempdir_factory, 'python_hooks_repo')
    rev = git.head_rev(path)
    cfg = _write_config(in_git_dir, path, rev)
    record_approval(str(cfg), path, rev, manifest_sha256(path, rev))

    assert install(C.CONFIG_FILE, store, hook_types=['pre-commit']) == 0


def test_install_fails_with_invalidated_approval(
        in_git_dir, store, tempdir_factory, capsys,
):
    path = make_repo(tempdir_factory, 'python_hooks_repo')
    cmd_output('git', 'tag', 'v1', cwd=path)
    cfg = _write_config(in_git_dir, path, 'v1')
    record_approval(str(cfg), path, 'v1', manifest_sha256(path, 'v1'))

    _tamper_manifest_at_tag(path, 'v1')

    assert install(C.CONFIG_FILE, store, hook_types=['pre-commit']) == 1
    out, _ = capsys.readouterr()
    assert 'approval invalidated' in out
