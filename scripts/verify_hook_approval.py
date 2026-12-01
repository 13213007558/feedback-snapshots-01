#!/usr/bin/env python3
"""Acceptance verifier for Cookiecutter pre-review hook approvals.

This is the end-to-end acceptance harness for the hook-approval lock.  It
creates two *legitimate* local templates (``v1`` is the approved selected
template; ``v2`` is the version switched in mid-generation) plus a control
template whose approved hook launches and records its marker but fails on
its own.  Every hook only appends a local ``key=value`` marker line.

For each scenario it compares the three acceptance dimensions:

1. actual hook launch counts, derived from the marker log;
2. disposition of the generated project directory (removed / kept / created);
3. the phase at which generation failed (or ``success``).

Run with the project virtualenv from the repository root:

    .venv/bin/python scripts/verify_hook_approval.py

The process exits ``0`` when every acceptance expectation holds and ``1``
otherwise.  The sandbox workspace (templates, marker logs, generated dirs) is
kept and its path is printed for inspection.
"""

from __future__ import annotations

import contextlib
import json
import os
import stat
import sys
import tempfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from collections.abc import Iterator

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT))

# Hermetic HOME so replay/config artifacts never touch the real user home and
# the script behaves identically inside a sandbox.  Must be set before the
# cookiecutter package evaluates its default config paths.
_WORK_ROOT = Path(
    tempfile.mkdtemp(prefix='cc-hook-approval-', dir=os.environ.get('TMPDIR') or None)
)
_FAKE_HOME = _WORK_ROOT / 'home'
_FAKE_HOME.mkdir(parents=True, exist_ok=True)
os.environ['HOME'] = str(_FAKE_HOME)
os.environ['USERPROFILE'] = str(_FAKE_HOME)

import cookiecutter.generate as generate_module  # noqa: E402
import cookiecutter.hooks as hooks_module  # noqa: E402
from cookiecutter import main as cookiecutter_main  # noqa: E402
from cookiecutter.exceptions import (  # noqa: E402
    FailedHookException,
    HookApprovalMismatch,
)
from cookiecutter.hook_approval import (  # noqa: E402
    build_hook_approval,
    verify_hook_phase,
)
from cookiecutter.hooks import (  # noqa: E402
    run_hook_from_repo_dir as real_run_hook_from_repo_dir,
)

PROJECT_SLUG = 'locked-demo'
MARKER_ENV_VAR = 'COOKIECUTTER_MARKER_LOG'

README_TEMPLATE = """\
# {{ cookiecutter.project_name }}

Approval acceptance template version: __VERSION__
"""

MARKER_HOOK_TEMPLATE = '''\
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
    """Build a marker-only hook source for one template version/phase."""
    fail_block = f'sys.exit({fail_exit})' if fail_exit is not None else ''
    return (
        MARKER_HOOK_TEMPLATE.replace('__VERSION__', version)
        .replace('__PHASE__', phase)
        .replace('@@FAIL_BLOCK@@', fail_block)
    )


def write_marker_template(
    template_dir: Path,
    version: str,
    *,
    post_fails: bool = False,
) -> Path:
    """Create a valid local Cookiecutter template with marker-only hooks."""
    template_dir.mkdir(parents=True, exist_ok=True)
    (template_dir / 'cookiecutter.json').write_text(
        json.dumps(
            {'project_slug': PROJECT_SLUG, 'project_name': 'Locked Demo'}, indent=2
        )
        + '\n',
        encoding='utf-8',
    )
    project_dir = template_dir / '{{cookiecutter.project_slug}}'
    project_dir.mkdir(parents=True, exist_ok=True)
    (project_dir / 'README.md').write_text(
        README_TEMPLATE.replace('__VERSION__', version), encoding='utf-8'
    )

    hooks_dir = template_dir / 'hooks'
    hooks_dir.mkdir(parents=True, exist_ok=True)
    (hooks_dir / 'pre_gen_project.py').write_text(
        marker_hook_source(version, 'pre_gen_project'), encoding='utf-8'
    )
    (hooks_dir / 'post_gen_project.py').write_text(
        marker_hook_source(
            version, 'post_gen_project', fail_exit=7 if post_fails else None
        ),
        encoding='utf-8',
    )
    for hook_file in hooks_dir.glob('*.py'):
        hook_file.chmod(hook_file.stat().st_mode | stat.S_IXUSR)
    return template_dir


def read_launch_counts(marker_log: Path) -> dict[tuple[str, str], int]:
    """Count hook launches by ``(template version, phase)`` from the marker log."""
    counts: dict[tuple[str, str], int] = {}
    if not marker_log.exists():
        return counts
    for line in marker_log.read_text(encoding='utf-8').splitlines():
        fields: dict[str, str] = {}
        for token in line.split():
            if '=' in token:
                field_name, field_value = token.split('=', 1)
                fields[field_name] = field_value
        count_key = (fields.get('template', '?'), fields.get('phase', '?'))
        counts[count_key] = counts.get(count_key, 0) + 1
    return dict(sorted(counts.items()))


def repoint_symlink(link: Path, target: Path) -> None:
    """Atomically repoint a symlink (simulates template re-selection)."""
    staging = link.parent / f'{link.name}.switching'
    if staging.is_symlink() or staging.exists():
        staging.unlink()
    staging.symlink_to(target.resolve())
    os.replace(staging, link)


@contextlib.contextmanager
def patch_attribute(obj: Any, name: str, replacement: Any) -> Iterator[None]:
    """Temporarily replace an attribute on a module/object."""
    original = getattr(obj, name)
    setattr(obj, name, replacement)
    try:
        yield
    finally:
        setattr(obj, name, original)


@dataclass
class Check:
    """One compared acceptance dimension."""

    dimension: str
    expected: str
    actual: str
    passed: bool


@dataclass
class ScenarioReport:
    """Full acceptance result for one scenario."""

    name: str
    expectation: str
    outcome: str
    failure_phase: str
    launch_counts: dict[tuple[str, str], int] = field(default_factory=dict)
    project_disposition: str = 'unknown'
    checks: list[Check] = field(default_factory=list)

    @property
    def passed(self) -> bool:
        return all(check.passed for check in self.checks)


def run_entry(
    template: Path, output_dir: Path, approval: Any = None, **kwargs: Any
) -> str:
    """Call the public generation entry with non-interactive, hermetic config."""
    return cookiecutter_main.cookiecutter(
        str(template),
        no_input=True,
        output_dir=str(output_dir),
        default_config=True,
        accept_hooks=True,
        **({'hook_approval': approval} if approval is not None else {}),
        **kwargs,
    )


def scenario_switch_blocked(versions: Path, root: Path) -> ScenarioReport:
    """Approved v1 runs pre; switch to v2 before post must be blocked."""
    report = ScenarioReport(
        name='1-switch-blocked-by-approval',
        expectation=(
            'pre_gen v1 launches once; post phase re-proof fails on '
            'post_gen_project; no post hook launches; project dir removed'
        ),
        outcome='',
        failure_phase='',
    )
    marker_log = root / 'markers-switch.log'
    os.environ[MARKER_ENV_VAR] = str(marker_log)

    current = root / 'current-switch'
    current.symlink_to((versions / 'v1').resolve())
    approval = build_hook_approval(current, review_ref='acceptance-switch-001')

    switched = {'done': False}

    def switch_then_verify(approval_obj: Any, repo_dir: str | Path, phase: str) -> Any:
        if phase == 'post_gen_project' and not switched['done']:
            switched['done'] = True
            repoint_symlink(current, versions / 'v2')
        return verify_hook_phase(approval_obj, repo_dir, phase)

    output_dir = root / 'out-switch'
    project_dir = output_dir / PROJECT_SLUG
    try:
        with patch_attribute(hooks_module, 'verify_hook_phase', switch_then_verify):
            run_entry(current, output_dir, approval=approval)
    except HookApprovalMismatch as exc:
        report.outcome = f'HookApprovalMismatch: {exc}'
        report.failure_phase = exc.phase or 'unknown'
    except Exception as exc:  # Report any unexpected outcome.
        report.outcome = f'{type(exc).__name__}: {exc}'
        report.failure_phase = getattr(exc, 'phase', None) or 'unexpected'
    else:
        report.outcome = 'generation completed (lock did not block the switch)'

    counts = read_launch_counts(marker_log)
    report.launch_counts = counts
    report.project_disposition = 'present' if project_dir.exists() else 'removed'

    report.checks.extend(
        [
            Check(
                'failure phase',
                'post_gen_project',
                report.failure_phase,
                report.failure_phase == 'post_gen_project',
            ),
            Check(
                'actual launch counts',
                "{('v1','pre_gen_project'): 1}",
                repr(counts),
                counts == {('v1', 'pre_gen_project'): 1},
            ),
            Check(
                'generated directory disposition',
                'removed',
                report.project_disposition,
                report.project_disposition == 'removed',
            ),
            Check(
                'version switch performed',
                'True',
                repr(switched['done']),
                switched['done'],
            ),
        ]
    )
    return report


def scenario_self_failing_hook(versions: Path, root: Path) -> ScenarioReport:
    """Control: an approved hook launches, records a marker, then exits 7."""
    report = ScenarioReport(
        name='2-approved-hook-self-failure-control',
        expectation=(
            'approval verifies; pre and failing post both launch once; '
            'FailedHookException at post_gen_project; project dir removed'
        ),
        outcome='',
        failure_phase='',
    )
    marker_log = root / 'markers-fail.log'
    os.environ[MARKER_ENV_VAR] = str(marker_log)

    failing = versions / 'fail'
    approval = build_hook_approval(failing, review_ref='acceptance-self-fail')
    output_dir = root / 'out-fail'
    project_dir = output_dir / PROJECT_SLUG

    try:
        run_entry(failing, output_dir, approval=approval)
    except FailedHookException as exc:
        report.outcome = f'FailedHookException: {exc}'
        report.failure_phase = exc.hook_phase or 'unknown'
    except Exception as exc:
        report.outcome = f'{type(exc).__name__}: {exc}'
        report.failure_phase = getattr(exc, 'hook_phase', None) or 'unexpected'
    else:
        report.outcome = 'generation completed despite failing hook'

    counts = read_launch_counts(marker_log)
    report.launch_counts = counts
    report.project_disposition = 'present' if project_dir.exists() else 'removed'

    report.checks.extend(
        [
            Check(
                'failure phase',
                'post_gen_project',
                report.failure_phase,
                report.failure_phase == 'post_gen_project',
            ),
            Check(
                'actual launch counts',
                "{('fail','pre_gen_project'): 1, ('fail','post_gen_project'): 1}",
                repr(counts),
                counts
                == {
                    ('fail', 'pre_gen_project'): 1,
                    ('fail', 'post_gen_project'): 1,
                },
            ),
            Check(
                'generated directory disposition',
                'removed',
                report.project_disposition,
                report.project_disposition == 'removed',
            ),
        ]
    )
    return report


def scenario_happy_both_templates(versions: Path, root: Path) -> ScenarioReport:
    """Both legitimate templates succeed under their own approvals."""
    report = ScenarioReport(
        name='3-both-legitimate-templates-approved',
        expectation=(
            'v1 and v2 each run pre+post once under their locks; '
            'both project directories are created with the right version'
        ),
        outcome='',
        failure_phase='success',
    )
    marker_log = root / 'markers-happy.log'
    os.environ[MARKER_ENV_VAR] = str(marker_log)

    approval_v1 = build_hook_approval(versions / 'v1', review_ref='acceptance-v1')
    out_v1 = root / 'out-v1'
    result_v1 = run_entry(versions / 'v1', out_v1, approval=approval_v1)

    approval_v2 = build_hook_approval(versions / 'v2', review_ref='acceptance-v2')
    registration_v2 = root / 'approval-v2.json'
    approval_v2.write_registration(registration_v2)
    out_v2 = root / 'out-v2'
    # Pass the registration *path* to exercise the pre-review file contract.
    result_v2 = run_entry(versions / 'v2', out_v2, approval=registration_v2)

    counts = read_launch_counts(marker_log)
    dirs_ok = (out_v1 / PROJECT_SLUG / 'README.md').is_file() and (
        out_v2 / PROJECT_SLUG / 'README.md'
    ).is_file()
    v1_readme = (out_v1 / PROJECT_SLUG / 'README.md').read_text(encoding='utf-8')
    v2_readme = (out_v2 / PROJECT_SLUG / 'README.md').read_text(encoding='utf-8')
    v1_version_ok = 'version: v1' in v1_readme
    v2_version_ok = 'version: v2' in v2_readme
    versions_rendered = v1_version_ok and v2_version_ok
    report.launch_counts = counts
    report.project_disposition = 'present' if dirs_ok else 'missing'
    report.outcome = f'v1 -> {result_v1}; v2 -> {result_v2}'

    expected_counts = {
        ('v1', 'pre_gen_project'): 1,
        ('v1', 'post_gen_project'): 1,
        ('v2', 'pre_gen_project'): 1,
        ('v2', 'post_gen_project'): 1,
    }
    rendered_actual = f'v1={v1_version_ok}, v2={v2_version_ok}'
    report.checks.extend(
        [
            Check('failure phase', 'success', report.failure_phase, True),
            Check(
                'actual launch counts',
                repr(expected_counts),
                repr(counts),
                counts == expected_counts,
            ),
            Check(
                'generated directory disposition',
                'both present',
                report.project_disposition,
                dirs_ok,
            ),
            Check(
                'rendered template version',
                'v1 + v2',
                rendered_actual,
                versions_rendered,
            ),
        ]
    )
    return report


def scenario_legacy_contrast(versions: Path, root: Path) -> ScenarioReport:
    """No approval: the mid-run switch is honored and v2 post hook runs."""
    report = ScenarioReport(
        name='4-legacy-interface-without-lock-contrast',
        expectation=(
            'existing interface unchanged; without a lock the switch is not '
            'detected: v1 pre runs once and switched-in v2 post runs once; '
            'project directory is kept'
        ),
        outcome='',
        failure_phase='success',
    )
    marker_log = root / 'markers-legacy.log'
    os.environ[MARKER_ENV_VAR] = str(marker_log)

    current = root / 'current-legacy'
    current.symlink_to((versions / 'v1').resolve())
    switched = {'done': False}

    def switch_then_run_phase(
        repo_dir: Path | str,
        hook_name: str,
        project_dir: Path | str,
        context: dict[str, Any],
        delete_project_on_failure: bool,
        hook_approval: Any = None,
    ) -> None:
        if hook_name == 'post_gen_project' and not switched['done']:
            switched['done'] = True
            repoint_symlink(current, versions / 'v2')
        real_run_hook_from_repo_dir(
            repo_dir,
            hook_name,
            project_dir,
            context,
            delete_project_on_failure,
            hook_approval=hook_approval,
        )

    output_dir = root / 'out-legacy'
    project_dir = output_dir / PROJECT_SLUG
    try:
        with patch_attribute(
            generate_module, 'run_hook_from_repo_dir', switch_then_run_phase
        ):
            run_entry(current, output_dir)
    except Exception as exc:
        report.outcome = f'{type(exc).__name__}: {exc}'
        report.failure_phase = getattr(exc, 'hook_phase', None) or 'error'
    else:
        report.outcome = 'generation completed without an approval lock'

    counts = read_launch_counts(marker_log)
    report.launch_counts = counts
    report.project_disposition = 'present' if project_dir.exists() else 'removed'

    report.checks.extend(
        [
            Check(
                'failure phase',
                'success',
                report.failure_phase,
                report.failure_phase == 'success',
            ),
            Check(
                'actual launch counts',
                "{('v1','pre_gen_project'): 1, ('v2','post_gen_project'): 1}",
                repr(counts),
                counts
                == {
                    ('v1', 'pre_gen_project'): 1,
                    ('v2', 'post_gen_project'): 1,
                },
            ),
            Check(
                'generated directory disposition',
                'kept',
                report.project_disposition,
                report.project_disposition == 'present',
            ),
            Check(
                'version switch performed',
                'True',
                repr(switched['done']),
                switched['done'],
            ),
        ]
    )
    return report


def scenario_cli_registration(versions: Path, root: Path) -> ScenarioReport:
    """Exercise the real CLI ``--hook-approval`` registration-file path."""
    from click.testing import CliRunner

    from cookiecutter.cli import main as cli_main

    report = ScenarioReport(
        name='5-cli-hook-approval-flag',
        expectation=(
            'CLI with --hook-approval runs v2 pre+post and creates the project'
        ),
        outcome='',
        failure_phase='success',
    )
    marker_log = root / 'markers-cli.log'
    os.environ[MARKER_ENV_VAR] = str(marker_log)
    approval = build_hook_approval(versions / 'v2', review_ref='acceptance-cli')
    registration = root / 'approval-cli.json'
    approval.write_registration(registration)
    output_dir = root / 'out-cli'

    runner = CliRunner()
    result = runner.invoke(
        cli_main,
        [
            str(versions / 'v2'),
            '--no-input',
            '--default-config',
            '-o',
            str(output_dir),
            '--hook-approval',
            str(registration),
        ],
    )
    report.outcome = f'cli exit={result.exit_code}'
    if result.exit_code != 0:
        report.outcome += f'; output tail: {result.output.strip()[-400:]}'
        report.failure_phase = 'cli-error'

    counts = read_launch_counts(marker_log)
    report.launch_counts = counts
    project_dir = output_dir / PROJECT_SLUG
    report.project_disposition = 'present' if project_dir.exists() else 'removed'

    report.checks.extend(
        [
            Check('CLI exit code', '0', str(result.exit_code), result.exit_code == 0),
            Check(
                'actual launch counts',
                "{('v2','pre_gen_project'): 1, ('v2','post_gen_project'): 1}",
                repr(counts),
                counts
                == {
                    ('v2', 'pre_gen_project'): 1,
                    ('v2', 'post_gen_project'): 1,
                },
            ),
            Check(
                'generated directory disposition',
                'present',
                report.project_disposition,
                report.project_disposition == 'present',
            ),
        ]
    )
    return report


def print_report(reports: list[ScenarioReport]) -> bool:
    """Print the comparison table and return whether all scenarios passed."""
    print('=' * 78)
    print('Cookiecutter hook-approval acceptance report')
    print(f'Workspace: {_WORK_ROOT}')
    print('=' * 78)
    all_passed = True
    for report in reports:
        all_passed &= report.passed
        print(f"\n[{'PASS' if report.passed else 'FAIL'}] {report.name}")
        print(f'  expectation : {report.expectation}')
        print(f'  outcome      : {report.outcome}')
        print(f'  failure phase: {report.failure_phase or "-"}')
        print(f'  launches    : {report.launch_counts}')
        print(f'  output dir  : {report.project_disposition}')
        for check in report.checks:
            mark = 'ok ' if check.passed else 'XX '
            print(
                f'    [{mark}] {check.dimension}: expected={check.expected!r} '
                f'actual={check.actual!r}'
            )
    print('\n' + '=' * 78)
    passed_scenarios = sum(report.passed for report in reports)
    print(f'Scenarios passed: {passed_scenarios}/{len(reports)}')
    print('ACCEPTANCE RESULT:', 'PASS' if all_passed else 'FAIL')
    print('=' * 78)
    return all_passed


def main() -> int:
    versions = _WORK_ROOT / 'versions'
    write_marker_template(versions / 'v1', 'v1')
    write_marker_template(versions / 'v2', 'v2')
    write_marker_template(versions / 'fail', 'fail', post_fails=True)

    reports = [
        scenario_switch_blocked(versions, _WORK_ROOT),
        scenario_self_failing_hook(versions, _WORK_ROOT),
        scenario_happy_both_templates(versions, _WORK_ROOT),
        scenario_legacy_contrast(versions, _WORK_ROOT),
        scenario_cli_registration(versions, _WORK_ROOT),
    ]
    return 0 if print_report(reports) else 1


if __name__ == '__main__':
    raise SystemExit(main())
