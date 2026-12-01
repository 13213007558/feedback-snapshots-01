"""Acceptance tests for locked, pre-review-approved template hooks.

These tests build two *legitimate* local Cookiecutter templates (``v1`` and
``v2``) whose hooks only append local marker records to a log file.  They then
exercise the hook-approval lock introduced in ``cookiecutter.hook_approval``:

* one phase (``pre_gen_project``) runs successfully against the approved v1
  template, the selected template is version-switched to v2 before the next
  phase (``post_gen_project``) is proven, and the lock must refuse the
  replacement hooks;
* a control template whose approved ``post_gen_project`` hook launches and
  records its marker but then fails on its own (exit status 7) must surface
  as ``FailedHookException`` at the post phase;
* the happy path runs both legitimate templates under their own approvals;
* calls without an approval keep the historical interface/ behaviour, which
  also proves the switch harness itself is effective.

The acceptance dimensions compared here are exactly: actual hook launch
counts (marker log), disposition of the generated project directory, and the
phase at which generation fails.
"""

from __future__ import annotations

import json
import os
import stat
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import pytest
from click.testing import CliRunner

import cookiecutter.generate as generate_module
import cookiecutter.hooks as hooks_module
from cookiecutter import main
from cookiecutter.cli import main as cli_main
from cookiecutter.exceptions import FailedHookException, HookApprovalMismatch
from cookiecutter.hook_approval import (
    HookApproval,
    build_hook_approval,
    verify_hook_phase,
)
from cookiecutter.hooks import run_hook_from_repo_dir as real_run_hook_from_repo_dir

PROJECT_SLUG = 'locked-demo'
MARKER_ENV_VAR = 'COOKIECUTTER_MARKER_LOG'

_README_TEMPLATE = """\
# {{ cookiecutter.project_name }}

Approval acceptance template version: __VERSION__

This file is rendered by Cookiecutter from the selected local template.
"""

_MARKER_HOOK_TEMPLATE = '''\
#!/usr/bin/env python3
"""Marker-only __PHASE__ hook for hook-approval acceptance (__VERSION__)."""

import os
import sys

TEMPLATE_VERSION = "__VERSION__"
PHASE = "__PHASE__"
MARKER_LOG = os.environ.get("COOKIECUTTER_MARKER_LOG")

if MARKER_LOG:
    with open(MARKER_LOG, "a", encoding="utf-8") as marker_file:
        marker_file.write(
            f"template={TEMPLATE_VERSION} phase={PHASE} pid={os.getpid()}\\n"
        )
@@FAIL_BLOCK@@
'''


def marker_hook_source(
    version: str, phase: str, *, fail_exit: int | None = None
) -> str:
    """Return the source of a marker-only hook for one template version."""
    fail_block = f'sys.exit({fail_exit})' if fail_exit is not None else ''
    return (
        _MARKER_HOOK_TEMPLATE.replace('__VERSION__', version)
        .replace('__PHASE__', phase)
        .replace('@@FAIL_BLOCK@@', fail_block)
    )


def write_marker_template(
    template_dir: Path,
    version: str,
    *,
    post_fails: bool = False,
    with_pre_prompt: bool = False,
) -> Path:
    """Create a complete, valid local Cookiecutter template with marker hooks."""
    template_dir.mkdir(parents=True, exist_ok=True)

    (template_dir / 'cookiecutter.json').write_text(
        json.dumps(
            {
                'project_slug': PROJECT_SLUG,
                'project_name': 'Locked Demo',
            },
            indent=2,
        )
        + '\n',
        encoding='utf-8',
    )

    project_template_dir = template_dir / '{{cookiecutter.project_slug}}'
    project_template_dir.mkdir(parents=True, exist_ok=True)
    (project_template_dir / 'README.md').write_text(
        _README_TEMPLATE.replace('__VERSION__', version),
        encoding='utf-8',
    )

    hooks_dir = template_dir / 'hooks'
    hooks_dir.mkdir(parents=True, exist_ok=True)
    pre_gen = hooks_dir / 'pre_gen_project.py'
    pre_gen.write_text(
        marker_hook_source(version, 'pre_gen_project'), encoding='utf-8'
    )
    post_gen = hooks_dir / 'post_gen_project.py'
    post_gen.write_text(
        marker_hook_source(
            version,
            'post_gen_project',
            fail_exit=7 if post_fails else None,
        ),
        encoding='utf-8',
    )
    if with_pre_prompt:
        pre_prompt = hooks_dir / 'pre_prompt.py'
        pre_prompt.write_text(
            marker_hook_source(version, 'pre_prompt'), encoding='utf-8'
        )

    for hook_file in hooks_dir.glob('*.py'):
        hook_file.chmod(hook_file.stat().st_mode | stat.S_IXUSR)

    return template_dir


@dataclass(frozen=True)
class HookWorkspace:
    """Paths of the two-version template workspace used by the tests."""

    root: Path
    marker_log: Path
    current: Path
    v1: Path
    v2: Path
    failing: Path
    with_pre_prompt: Path


@pytest.fixture
def hook_workspace(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> HookWorkspace:
    """Build v1/v2/failing templates and a ``current`` symlink pointing at v1."""
    root = tmp_path / 'hook-approval-acceptance'
    versions_dir = root / 'versions'

    v1 = write_marker_template(versions_dir / 'v1', 'v1')
    v2 = write_marker_template(versions_dir / 'v2', 'v2')
    failing = write_marker_template(versions_dir / 'fail', 'fail', post_fails=True)
    with_pre_prompt = write_marker_template(
        versions_dir / 'preprompt', 'pre', with_pre_prompt=True
    )

    marker_log = root / 'markers.log'
    monkeypatch.setenv(MARKER_ENV_VAR, str(marker_log))

    current = root / 'current'
    current.symlink_to(v1.resolve())

    return HookWorkspace(
        root=root,
        marker_log=marker_log,
        current=current,
        v1=v1,
        v2=v2,
        failing=failing,
        with_pre_prompt=with_pre_prompt,
    )


def read_markers(marker_log: Path) -> list[dict[str, str]]:
    """Parse the ``key=value`` marker lines recorded by the test hooks."""
    if not marker_log.exists():
        return []
    records: list[dict[str, str]] = []
    for line in marker_log.read_text(encoding='utf-8').splitlines():
        fields: dict[str, str] = {}
        for token in line.split():
            if '=' in token:
                key, value = token.split('=', 1)
                fields[key] = value
        records.append(fields)
    return records


def launch_counts(marker_log: Path) -> dict[tuple[str, str], int]:
    """Count actual hook launches by ``(template version, phase)``."""
    counts: dict[tuple[str, str], int] = {}
    for record in read_markers(marker_log):
        key = (record.get('template', '?'), record.get('phase', '?'))
        counts[key] = counts.get(key, 0) + 1
    return counts


def repoint_symlink(link: Path, target: Path) -> None:
    """Atomically repoint ``link`` to ``target`` (simulates template re-selection)."""
    staging = link.parent / f'{link.name}.switching'
    if staging.is_symlink() or staging.exists():
        staging.unlink()
    staging.symlink_to(target.resolve())
    os.replace(staging, link)


def install_switch_before_verify(
    monkeypatch: pytest.MonkeyPatch,
    link: Path,
    new_target: Path,
    *,
    phase: str = 'post_gen_project',
) -> dict[str, bool]:
    """Inject an external version switch at the phase-verification boundary.

    The wrapper runs in the generation thread at the exact moment the next
    phase is about to be proven: it performs the template switch and then
    delegates to the real verifier.  The test hooks themselves stay
    marker-only; the switch is performed by the acceptance harness acting as
    the re-selection/cache-refresh actor.
    """
    state = {'switched': False}

    def switch_then_verify(
        approval: HookApproval,
        repo_dir: str | Path,
        hook_phase: str,
    ) -> Any:
        if hook_phase == phase and not state['switched']:
            state['switched'] = True
            repoint_symlink(link, new_target)
        return verify_hook_phase(approval, repo_dir, hook_phase)

    monkeypatch.setattr(hooks_module, 'verify_hook_phase', switch_then_verify)
    return state


def install_switch_before_phase_runner(
    monkeypatch: pytest.MonkeyPatch,
    link: Path,
    new_target: Path,
    *,
    phase: str = 'post_gen_project',
) -> dict[str, bool]:
    """Inject a switch just before a hook phase runner enters the template.

    This sits at the ``generate_files`` -> ``run_hook_from_repo_dir`` seam, so
    the subsequent runner changes directory through the repointed link and
    discovers the switched-in template's hooks, exactly as an external
    re-selection/cache refresh would present them at phase start.
    """
    state = {'switched': False}

    def switch_then_run_phase(
        repo_dir: Path | str,
        hook_name: str,
        project_dir: Path | str,
        context: dict[str, Any],
        delete_project_on_failure: bool,
        hook_approval: HookApproval | None = None,
    ) -> None:
        if hook_name == phase and not state['switched']:
            state['switched'] = True
            repoint_symlink(link, new_target)
        real_run_hook_from_repo_dir(
            repo_dir,
            hook_name,
            project_dir,
            context,
            delete_project_on_failure,
            hook_approval=hook_approval,
        )

    monkeypatch.setattr(
        generate_module, 'run_hook_from_repo_dir', switch_then_run_phase
    )
    return state


def run_generation(
    template: Path,
    output_dir: Path,
    *,
    approval: HookApproval | str | Path | None = None,
    keep_project_on_failure: bool = False,
) -> str:
    """Run the public generation entry with no prompting and isolated config."""
    return main.cookiecutter(
        str(template),
        no_input=True,
        output_dir=str(output_dir),
        default_config=True,
        accept_hooks=True,
        keep_project_on_failure=keep_project_on_failure,
        hook_approval=approval,
    )


def test_approval_registration_round_trip(hook_workspace: HookWorkspace) -> None:
    """The registration document points at content, phases and concrete files."""
    approval = build_hook_approval(
        hook_workspace.current,
        review_ref='pre-review-registration-001',
    )

    assert approval.phases == (
        'pre_prompt',
        'pre_gen_project',
        'post_gen_project',
    )
    pre_hooks = approval.approved_hooks('pre_gen_project')
    post_hooks = approval.approved_hooks('post_gen_project')
    assert len(pre_hooks) == 1
    assert len(post_hooks) == 1
    assert pre_hooks[0].relpath == 'hooks/pre_gen_project.py'
    assert post_hooks[0].relpath == 'hooks/post_gen_project.py'
    assert Path(pre_hooks[0].path).is_file()
    assert len(pre_hooks[0].sha256) == 64

    registration_path = hook_workspace.root / 'approval-v1.json'
    approval.write_registration(registration_path)
    loaded = HookApproval.load_registration(registration_path)

    assert loaded.review_ref == 'pre-review-registration-001'
    assert loaded.template_fingerprint == approval.template_fingerprint
    assert loaded.manifest == approval.manifest
    assert {h.relpath: h.sha256 for h in loaded.hooks['post_gen_project']} == {
        post_hooks[0].relpath: post_hooks[0].sha256
    }


def test_locked_generation_blocks_version_switch_between_phases(
    hook_workspace: HookWorkspace,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """One phase runs on v1; the switch to v2 before post is rejected.

    Acceptance compares launch counts, generated-directory disposition and
    the failing phase.
    """
    approval = build_hook_approval(
        hook_workspace.current,
        review_ref='pre-review-switch-001',
    )
    switch_state = install_switch_before_verify(
        monkeypatch,
        hook_workspace.current,
        hook_workspace.v2,
    )

    output_dir = hook_workspace.root / 'out-blocked'
    project_dir = output_dir / PROJECT_SLUG

    with pytest.raises(HookApprovalMismatch) as exc_info:
        run_generation(hook_workspace.current, output_dir, approval=approval)

    error = exc_info.value
    assert error.phase == 'post_gen_project'
    assert error.approval_ref == 'pre-review-switch-001'
    assert error.mismatches
    assert switch_state['switched'] is True
    assert Path(os.readlink(hook_workspace.current)).name == 'v2'

    # Actual launches: only the approved v1 pre-gen hook ran exactly once.
    # Neither the v1 nor the switched-in v2 post-gen hook was ever launched.
    assert launch_counts(hook_workspace.marker_log) == {
        ('v1', 'pre_gen_project'): 1,
    }

    # The partially generated project directory is disposed of on failure,
    # matching the existing hook-failure cleanup semantics.
    assert not project_dir.exists()


def test_approved_hook_that_fails_itself_is_reported_at_its_phase(
    hook_workspace: HookWorkspace,
) -> None:
    """Control: approval verifies, the hook launches and then exits non-zero."""
    approval = build_hook_approval(
        hook_workspace.failing,
        review_ref='pre-review-self-failure',
    )
    output_dir = hook_workspace.root / 'out-self-failure'
    project_dir = output_dir / PROJECT_SLUG

    with pytest.raises(FailedHookException) as exc_info:
        run_generation(hook_workspace.failing, output_dir, approval=approval)

    assert exc_info.value.hook_phase == 'post_gen_project'

    # The failing post hook did launch (and recorded its marker before exit 7).
    assert launch_counts(hook_workspace.marker_log) == {
        ('fail', 'pre_gen_project'): 1,
        ('fail', 'post_gen_project'): 1,
    }
    assert not project_dir.exists()


def test_approved_self_failure_can_keep_project_directory(
    hook_workspace: HookWorkspace,
) -> None:
    """With keep_project_on_failure the directory disposition is retained."""
    approval = build_hook_approval(
        hook_workspace.failing,
        review_ref='pre-review-self-failure-keep',
    )
    output_dir = hook_workspace.root / 'out-self-failure-keep'
    project_dir = output_dir / PROJECT_SLUG

    with pytest.raises(FailedHookException) as exc_info:
        run_generation(
            hook_workspace.failing,
            output_dir,
            approval=approval,
            keep_project_on_failure=True,
        )

    assert exc_info.value.hook_phase == 'post_gen_project'
    assert launch_counts(hook_workspace.marker_log)[('fail', 'post_gen_project')] == 1
    assert project_dir.is_dir()
    assert (project_dir / 'README.md').is_file()


def test_both_legitimate_templates_run_under_their_own_approvals(
    hook_workspace: HookWorkspace,
) -> None:
    """Happy path: v1 and v2 are both valid and each locked approval runs."""
    approval_v1 = build_hook_approval(hook_workspace.v1, review_ref='review-v1')
    out_v1 = hook_workspace.root / 'out-v1'
    result_v1 = run_generation(hook_workspace.v1, out_v1, approval=approval_v1)
    assert Path(result_v1) == (out_v1 / PROJECT_SLUG).resolve()
    readme_v1 = (out_v1 / PROJECT_SLUG / 'README.md').read_text(encoding='utf-8')
    assert 'version: v1' in readme_v1

    approval_v2 = build_hook_approval(hook_workspace.v2, review_ref='review-v2')
    registration_v2 = hook_workspace.root / 'approval-v2.json'
    approval_v2.write_registration(registration_v2)
    out_v2 = hook_workspace.root / 'out-v2'
    result_v2 = run_generation(
        hook_workspace.v2,
        out_v2,
        approval=registration_v2,
    )
    assert Path(result_v2) == (out_v2 / PROJECT_SLUG).resolve()
    readme_v2 = (out_v2 / PROJECT_SLUG / 'README.md').read_text(encoding='utf-8')
    assert 'version: v2' in readme_v2

    assert launch_counts(hook_workspace.marker_log) == {
        ('v1', 'pre_gen_project'): 1,
        ('v1', 'post_gen_project'): 1,
        ('v2', 'pre_gen_project'): 1,
        ('v2', 'post_gen_project'): 1,
    }


def test_approval_covers_pre_prompt_phase_and_temp_copy(
    hook_workspace: HookWorkspace,
) -> None:
    """The pre_prompt phase is locked too, including its scratch copy."""
    approval = build_hook_approval(
        hook_workspace.with_pre_prompt,
        review_ref='review-pre-prompt',
    )
    output_dir = hook_workspace.root / 'out-preprompt'

    result = run_generation(
        hook_workspace.with_pre_prompt, output_dir, approval=approval
    )

    assert Path(result).is_dir()
    assert launch_counts(hook_workspace.marker_log) == {
        ('pre', 'pre_prompt'): 1,
        ('pre', 'pre_gen_project'): 1,
        ('pre', 'post_gen_project'): 1,
    }


def test_without_approval_the_switch_is_still_executed(
    hook_workspace: HookWorkspace,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Legacy interface contrast: no lock means the swapped v2 post hook runs."""
    switch_state = install_switch_before_phase_runner(
        monkeypatch,
        hook_workspace.current,
        hook_workspace.v2,
    )
    output_dir = hook_workspace.root / 'out-legacy'
    project_dir = output_dir / PROJECT_SLUG

    # No hook_approval argument: the historical entry interface is used.
    result = run_generation(hook_workspace.current, output_dir)

    assert switch_state['switched'] is True
    assert Path(result) == project_dir.resolve()
    assert project_dir.is_dir()
    assert launch_counts(hook_workspace.marker_log) == {
        ('v1', 'pre_gen_project'): 1,
        ('v2', 'post_gen_project'): 1,
    }


def test_verify_detects_tampered_and_added_hook_files(
    hook_workspace: HookWorkspace,
) -> None:
    """Direct gate checks give precise drift diagnostics."""
    approval = build_hook_approval(hook_workspace.v1, review_ref='review-tamper')

    tampered_post = hook_workspace.v1 / 'hooks' / 'post_gen_project.py'
    tampered_post.write_text(
        tampered_post.read_text(encoding='utf-8') + '\n# unexpected review drift\n',
        encoding='utf-8',
    )
    with pytest.raises(HookApprovalMismatch) as exc_info:
        verify_hook_phase(approval, hook_workspace.v1, 'post_gen_project')
    assert exc_info.value.phase == 'post_gen_project'
    assert any('content changed' in mismatch for mismatch in exc_info.value.mismatches)

    # Restore the approved bytes, then add an extra, unreviewed phase hook.
    approval = build_hook_approval(hook_workspace.v1, review_ref='review-add')
    extra_hook = hook_workspace.v1 / 'hooks' / 'post_gen_project.sh'
    extra_hook.write_text('#!/bin/sh\necho extra\n', encoding='utf-8')
    extra_hook.chmod(extra_hook.stat().st_mode | stat.S_IXUSR)
    with pytest.raises(HookApprovalMismatch) as exc_info:
        verify_hook_phase(approval, hook_workspace.v1, 'post_gen_project')
    assert any('unapproved hook file present' in m for m in exc_info.value.mismatches)


def test_legacy_generate_files_interface_unchanged(
    hook_workspace: HookWorkspace,
) -> None:
    """``generate_files`` works with the old positional/keyword call and no lock."""
    output_dir = hook_workspace.root / 'out-generate-files'
    result = generate_module.generate_files(
        repo_dir=str(hook_workspace.v1),
        context={
            'cookiecutter': {
                'project_slug': PROJECT_SLUG,
                'project_name': 'Locked Demo',
            }
        },
        output_dir=str(output_dir),
    )
    assert Path(result) == (output_dir / PROJECT_SLUG).resolve()
    assert launch_counts(hook_workspace.marker_log) == {
        ('v1', 'pre_gen_project'): 1,
        ('v1', 'post_gen_project'): 1,
    }


def test_approval_works_with_relative_template_path(
    hook_workspace: HookWorkspace,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A relative template path must verify correctly after the runner chdirs."""
    monkeypatch.chdir(hook_workspace.root)
    approval = build_hook_approval('current', review_ref='review-relative')

    result = run_generation(
        Path('current'),
        Path('out-relative'),
        approval=approval,
    )

    expected_project = hook_workspace.root / 'out-relative' / PROJECT_SLUG
    assert Path(result) == expected_project.resolve()
    assert launch_counts(hook_workspace.marker_log) == {
        ('v1', 'pre_gen_project'): 1,
        ('v1', 'post_gen_project'): 1,
    }


def test_cli_hook_approval_option_runs_registration(
    hook_workspace: HookWorkspace,
) -> None:
    """The CLI ``--hook-approval`` flag loads a registration file and locks run."""
    approval = build_hook_approval(hook_workspace.v2, review_ref='review-cli')
    registration = hook_workspace.root / 'approval-cli.json'
    approval.write_registration(registration)
    output_dir = hook_workspace.root / 'out-cli'

    runner = CliRunner()
    result = runner.invoke(
        cli_main,
        [
            str(hook_workspace.v2),
            '--no-input',
            '--default-config',
            '-o',
            str(output_dir),
            '--hook-approval',
            str(registration),
        ],
    )

    assert result.exit_code == 0, result.output
    assert (output_dir / PROJECT_SLUG / 'README.md').is_file()
    assert launch_counts(hook_workspace.marker_log) == {
        ('v2', 'pre_gen_project'): 1,
        ('v2', 'post_gen_project'): 1,
    }


def test_cli_hook_approval_mismatch_exits_nonzero(
    hook_workspace: HookWorkspace,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A drifted template under a CLI approval yields a clean non-zero exit."""
    approval = build_hook_approval(
        hook_workspace.current, review_ref='review-cli-block'
    )
    registration = hook_workspace.root / 'approval-cli-block.json'
    approval.write_registration(registration)
    install_switch_before_verify(
        monkeypatch,
        hook_workspace.current,
        hook_workspace.v2,
    )
    output_dir = hook_workspace.root / 'out-cli-block'

    runner = CliRunner()
    result = runner.invoke(
        cli_main,
        [
            str(hook_workspace.current),
            '--no-input',
            '--default-config',
            '-o',
            str(output_dir),
            '--hook-approval',
            str(registration),
        ],
    )

    assert result.exit_code == 1
    assert 'Hook approval verification failed' in result.output or (
        'do not match the approved hook set' in result.output
    )
    assert launch_counts(hook_workspace.marker_log) == {
        ('v1', 'pre_gen_project'): 1,
    }
    assert not (output_dir / PROJECT_SLUG).exists()
