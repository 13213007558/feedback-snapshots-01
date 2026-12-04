#!/usr/bin/env python3
"""Acceptance scenario for FB-20261205-WORK-57249.

Two CI jobs reuse one shared pre-commit hook environment (one
``PRE_COMMIT_HOME`` cache).  Project A approves both hooks for purpose
``ci``; project B ships the identical hook set and identical environment
but approves only one hook.

The script verifies, for real:

1. Job A passes and installs/leaves the shared hook environment (cache).
2. The pre-run ``pre-commit approval-check`` reconciles approvals against
   the resolved (cached) environment.
3. Job B fails at the actual execution entry with ``Approval Denied`` for
   the unapproved hook; that hook's counter (and the framework audit
   ledger) does not gain an execution.
4. The shared environment is still present/healthy and Job A can rerun
   against the cache without reinstalling.

It writes ``acceptance/record/scenario-result.json`` plus logs and evidence
copies.  Exit code is 0 only when every assertion holds.
"""
from __future__ import annotations

import argparse
import json
import os
import shutil
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[1]
RECORD_DIR = REPO_ROOT / 'acceptance' / 'record'

COUNT_HOOK_SCRIPT = '''\
#!/usr/bin/env python3
"""Count every real launch of this hook process."""
from __future__ import annotations

import json
import os
import sys
import time

record = {
    "hook": sys.argv[1] if len(sys.argv) > 1 else "unknown",
    "pid": os.getpid(),
    "ts": time.time(),
    "python": sys.version.split()[0],
}
with open(os.environ["COUNT_FILE"], "a", encoding="utf-8") as f:
    f.write(json.dumps(record, sort_keys=True) + "\\n")
print(f"count_hook executed: {record['hook']} pid={record['pid']}")
'''

HOOK_BLOCK = '''\
-   repo: local
    hooks:
    -   id: count-shared
        name: Count shared hook
        entry: python hooks/count_hook.py count-shared
        language: python
        always_run: true
        pass_filenames: false
    -   id: count-guarded
        name: Count guarded hook
        entry: python hooks/count_hook.py count-guarded
        language: python
        always_run: true
        pass_filenames: false
'''

CONFIG_A = (
    'repos:\n'
    + HOOK_BLOCK
    + '''approvals:
-   id: count-shared
    purpose: ci
-   id: count-guarded
    purpose: ci
'''
)

CONFIG_B = (
    'repos:\n'
    + HOOK_BLOCK
    + '''approvals:
-   id: count-shared
    purpose: ci
'''
)


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _write(path: Path, content: str, executable: bool = False) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding='utf-8')
    if executable:
        path.chmod(0o755)


def _git_init(project: Path) -> None:
    subprocess.run(
        ['git', 'init', '-q'], cwd=project, check=True,
        env={**os.environ, 'GIT_CONFIG_GLOBAL': os.devnull},
    )
    subprocess.run(
        ['git', 'config', 'user.email', 'scenario@example.com'],
        cwd=project, check=True,
    )
    subprocess.run(
        ['git', 'config', 'user.name', 'Scenario Runner'],
        cwd=project, check=True,
    )
    subprocess.run(['git', 'add', '-A'], cwd=project, check=True)


def _read_jsonl(path: Path) -> list[dict[str, Any]]:
    if not path.exists():
        return []
    rows = []
    for line in path.read_text(encoding='utf-8').splitlines():
        line = line.strip()
        if line:
            rows.append(json.loads(line))
    return rows


def _counts(rows: list[dict[str, Any]], key: str = 'hook') -> dict[str, int]:
    counts: dict[str, int] = {}
    for row in rows:
        name = str(row.get(key, '?'))
        counts[name] = counts.get(name, 0) + 1
    return counts


class Runner:
    def __init__(self, root: Path, python_exe: str) -> None:
        self.root = root
        self.python_exe = python_exe
        self.home = root / 'pre-commit-home'
        self.job_a = root / 'job-a'
        self.job_b = root / 'job-b'
        self.count_file = root / 'hook-executions.jsonl'
        self.audit_file = root / 'approval-audit.jsonl'
        self.pip_cache = root / 'pip-cache'
        self.wheelhouse = root / 'wheelhouse'
        self.logs_dir = RECORD_DIR / 'logs'
        self.evidence_dir = RECORD_DIR / 'evidence'
        self.logs_dir.mkdir(parents=True, exist_ok=True)
        self.evidence_dir.mkdir(parents=True, exist_ok=True)
        self.checks: list[dict[str, Any]] = []
        self.result: dict[str, Any] = {
            'question_id': 'FB-20261205-WORK-57249',
            'scenario': 'two_ci_jobs_shared_env_approval_scope',
            'generated_at': _now(),
            'python_executable': python_exe,
            'root': str(root),
            'shared_pre_commit_home': str(self.home),
            'checks': self.checks,
        }

    def check(self, name: str, ok: bool, detail: str) -> bool:
        self.checks.append({'name': name, 'ok': bool(ok), 'detail': detail})
        print(f'[{"PASS" if ok else "FAIL"}] {name}: {detail}')
        return ok

    def _env(self) -> dict[str, str]:
        env = dict(os.environ)
        env.update({
            'PRE_COMMIT_HOME': str(self.home),
            'COUNT_FILE': str(self.count_file),
            'PRE_COMMIT_APPROVAL_AUDIT': str(self.audit_file),
            'PRE_COMMIT_PURPOSE': 'ci',
            'VIRTUALENV_NO_DOWNLOAD': '1',
            'PRE_COMMIT_NO_CONCURRENCY': '1',
            'PIP_CACHE_DIR': str(self.pip_cache),
            'PIP_DISABLE_PIP_VERSION_CHECK': '1',
            'GIT_AUTHOR_NAME': 'Scenario Runner',
            'GIT_AUTHOR_EMAIL': 'scenario@example.com',
            'GIT_COMMITTER_NAME': 'Scenario Runner',
            'GIT_COMMITTER_EMAIL': 'scenario@example.com',
        })
        venv_bin = REPO_ROOT / '.venv' / 'bin'
        if venv_bin.is_dir():
            env['PATH'] = f'{venv_bin}{os.pathsep}{env.get("PATH", "")}'
        if self.wheelhouse.is_dir() and list(self.wheelhouse.glob('*.whl')):
            # Offline/sandboxed CI: let pip's build isolation resolve the
            # trivial local placeholder package from the bundled seed wheels.
            env['PIP_FIND_LINKS'] = str(self.wheelhouse)
            env['PIP_NO_INDEX'] = '1'
        return env

    def setup_wheelhouse(self) -> None:
        """Stage setuptools wheels bundled with the virtualenv seeder.

        The shared ``language: python`` environment installs pre-commit's
        empty local-repo placeholder via ``pip install .``; recent pip uses
        build isolation and would fetch setuptools from an index.  Staging
        the seeder's own wheel makes the scenario reproducible offline.
        """
        self.wheelhouse.mkdir(parents=True, exist_ok=True)
        embed_dirs: list[Path] = []
        probe = subprocess.run(
            [
                self.python_exe, '-c',
                'import virtualenv, pathlib; '
                'print(pathlib.Path(virtualenv.__file__).parent '
                '/ "seed" / "wheels" / "embed")',
            ],
            capture_output=True, text=True,
        )
        if probe.returncode == 0 and probe.stdout.strip():
            embed_dirs.append(Path(probe.stdout.strip()))
        embed_dirs.append(
            REPO_ROOT / '.venv' / 'lib' / 'python3.12' / 'site-packages'
            / 'virtualenv' / 'seed' / 'wheels' / 'embed',
        )
        staged = 0
        for embed in embed_dirs:
            if not embed.is_dir():
                continue
            for wheel in embed.glob('setuptools-*.whl'):
                target = self.wheelhouse / wheel.name
                if not target.exists():
                    shutil.copy2(wheel, target)
                    staged += 1
        print(
            f'wheelhouse staged {staged} setuptools wheel(s) '
            f'from {embed_dirs}',
        )

    def pc(
            self,
            cwd: Path,
            log_name: str,
            *args: str,
    ) -> subprocess.CompletedProcess[str]:
        cmd = [self.python_exe, '-m', 'pre_commit', *args]
        proc = subprocess.run(
            cmd, cwd=cwd, env=self._env(),
            capture_output=True, text=True,
        )
        log_path = self.logs_dir / log_name
        log_path.write_text(
            f'$ {" ".join(cmd)}\n'
            f'cwd={cwd}\nexit_code={proc.returncode}\n\n'
            f'--- stdout ---\n{proc.stdout}\n'
            f'--- stderr ---\n{proc.stderr}\n',
            encoding='utf-8',
        )
        print(f'\n===== {log_name} (exit {proc.returncode}) =====')
        if proc.stdout.strip():
            print(proc.stdout.rstrip())
        if proc.stderr.strip():
            print(proc.stderr.rstrip(), file=sys.stderr)
        return proc

    def prepare_projects(self) -> None:
        if self.root.exists():
            shutil.rmtree(self.root)
        self.root.mkdir(parents=True)
        projects_configs = (
            (self.job_a, CONFIG_A),
            (self.job_b, CONFIG_B),
        )
        for project, config in projects_configs:
            _write(project / 'hooks' / 'count_hook.py', COUNT_HOOK_SCRIPT,
                   executable=True)
            _write(project / '.pre-commit-config.yaml', config)
            _write(project / 'sample.txt', 'sample file for the CI job\n')
            _git_init(project)

    def env_dirs(self) -> list[Path]:
        return sorted(self.home.glob('repo*/py_env-*'))

    def run(self) -> int:
        self.prepare_projects()
        self.setup_wheelhouse()

        version_proc = subprocess.run(
            [self.python_exe, '-m', 'pre_commit', '--version'],
            cwd=REPO_ROOT, capture_output=True, text=True,
            env=self._env(),
        )
        self.result['pre_commit_version'] = version_proc.stdout.strip()
        self.result['python_version'] = sys.version.split()[0]
        print('pre-commit:', self.result['pre_commit_version'])

        # ---- Pre-flight reconciliation for job A (all approvals) ----
        pre_a = self.pc(
            self.job_a, 'approval-check-a.log',
            'approval-check', '--purpose', 'ci',
        )
        self.check(
            'job-a approval-check passes',
            pre_a.returncode == 0 and 'All 2 active hook(s) are approved'
            in pre_a.stdout,
            f'exit={pre_a.returncode}',
        )

        # ---- Job A: normal pass, builds the shared cache ----
        job_a = self.pc(
            self.job_a, 'job-a-run.log',
            'run', '--all-files', '--purpose', 'ci',
        )
        self.check(
            'job-a run passes',
            job_a.returncode == 0 and 'Count guarded hook' in job_a.stdout
            and 'Passed' in job_a.stdout,
            f'exit={job_a.returncode}',
        )

        counter_after_a = _read_jsonl(self.count_file)
        counts_after_a = _counts(counter_after_a)
        self.result['counts_after_job_a'] = counts_after_a
        self.check(
            'job-a executed both hooks exactly once',
            counts_after_a == {'count-shared': 1, 'count-guarded': 1},
            f'counts={counts_after_a}',
        )

        env_dirs = self.env_dirs()
        self.result['environment_paths'] = [str(p) for p in env_dirs]
        env_path = env_dirs[0] if env_dirs else None
        self.result['reusable_environment'] = (
            str(env_path) if env_path is not None else None
        )
        env_healthy = False
        if env_path is not None:
            state_v2 = env_path / '.install_state_v2'
            python_exe = env_path / 'bin' / 'python'
            probe = subprocess.run(
                [str(python_exe), '--version'],
                capture_output=True, text=True,
            )
            env_healthy = (
                state_v2.exists() and python_exe.exists()
                and probe.returncode == 0
            )
            self.result['environment_health_probe'] = (
                probe.stdout.strip() or probe.stderr.strip()
            )
        self.check(
            'shared hook environment is cached and healthy',
            env_healthy and len(env_dirs) == 1,
            f'env_dirs={[str(p) for p in env_dirs]}',
        )

        # ---- Pre-flight reconciliation for job B (one approval missing) ----
        pre_b = self.pc(
            self.job_b, 'approval-check-b.log',
            'approval-check', '--purpose', 'ci',
        )
        pre_b_json = self.pc(
            self.job_b, 'approval-check-b.json.log',
            'approval-check', '--purpose', 'ci', '--json',
        )
        denied_rows: list[dict[str, Any]] = []
        try:
            payload = json.loads(pre_b_json.stdout)
            denied_rows = [r for r in payload['rows'] if not r['approved']]
        except (json.JSONDecodeError, KeyError):
            pass
        denied_ids = [r['hook_id'] for r in denied_rows]
        self.result['job_b_preflight_denied'] = denied_rows
        self.check(
            'job-b preflight fails and names the missing approval',
            pre_b.returncode == 1
            and 'count-guarded' in pre_b.stdout
            and 'lack approval' in pre_b.stdout
            and 'count-guarded' in denied_ids
            and 'count-shared' not in denied_ids,
            f'exit={pre_b.returncode}, denied={denied_ids}',
        )

        # ---- Job B: same environment, one approval short ----
        job_b = self.pc(
            self.job_b, 'job-b-run.log',
            'run', '--all-files', '--purpose', 'ci',
        )
        counter_after_b = _read_jsonl(self.count_file)
        counts_after_b = _counts(counter_after_b)
        self.result['counts_after_job_b'] = counts_after_b
        self.result['second_job'] = {
            'exit_code': job_b.returncode,
            'result': 'blocked: approval denied for count-guarded',
            'stdout_tail': job_b.stdout[-2000:],
            'denied_hook': 'count-guarded',
        }
        self.check(
            'job-b run fails',
            job_b.returncode == 1,
            f'exit={job_b.returncode}',
        )
        self.check(
            'job-b reports Approval Denied for the unapproved hook',
            'Approval Denied' in job_b.stdout
            and 'count-guarded' in job_b.stdout
            and 'approval denied' in job_b.stdout,
            'denial line present in output',
        )
        self.check(
            'unapproved hook never executes in job-b (count unchanged)',
            counts_after_b == {'count-shared': 2, 'count-guarded': 1},
            f'counts={counts_after_b}',
        )

        audit_events = _read_jsonl(self.audit_file)
        audit_exec = _counts(
            [e for e in audit_events if e.get('event') == 'hook_executed'],
            key='hook_id',
        )
        audit_denials = [
            e for e in audit_events
            if e.get('event') == 'approval_decision' and not e.get('allowed')
        ]
        self.result['audit_execution_counts'] = audit_exec
        self.result['audit_denials'] = [
            {
                'hook_id': e.get('hook_id'),
                'reason': e.get('reason'),
                'env_path': e.get('env_path'),
                'fingerprint': e.get('fingerprint'),
            }
            for e in audit_denials
        ]
        self.check(
            'framework audit ledger counts real executions only',
            audit_exec == {'count-shared': 2, 'count-guarded': 1},
            f'audit_exec={audit_exec}',
        )
        self.check(
            'audit ledger records exactly one denial for count-guarded',
            len(audit_denials) == 1
            and audit_denials[0].get('hook_id') == 'count-guarded',
            f'denials={len(audit_denials)}',
        )

        # ---- Reuse: job A again against the same cache ----
        replay = self.pc(
            self.job_a, 'job-a-replay.log',
            'run', '--all-files', '--purpose', 'ci',
        )
        counter_after_replay = _read_jsonl(self.count_file)
        counts_after_replay = _counts(counter_after_replay)
        self.result['counts_after_reuse_replay'] = counts_after_replay
        same_env_after = self.env_dirs()
        replay_reinstalled = 'Installing environment' in (
            replay.stdout + replay.stderr
        )
        self.check(
            'job-a replay passes using the existing cache (no reinstall)',
            replay.returncode == 0
            and not replay_reinstalled
            and same_env_after == env_dirs
            and counts_after_replay == {'count-shared': 3, 'count-guarded': 2},
            f'exit={replay.returncode}, reinstalled={replay_reinstalled}, '
            f'counts={counts_after_replay}',
        )

        pre_a_after = self.pc(
            self.job_a, 'approval-check-a-after.log',
            'approval-check', '--purpose', 'ci',
        )
        self.check(
            'job-a approval-check still reconciles the cached env as approved',
            pre_a_after.returncode == 0
            and 'cached=yes' in pre_a_after.stdout,
            f'exit={pre_a_after.returncode}',
        )

        # ---- Evidence bundle ----
        shutil.copy2(
            self.count_file,
            self.evidence_dir / 'hook-executions.jsonl',
        )
        shutil.copy2(
            self.audit_file,
            self.evidence_dir / 'approval-audit.jsonl',
        )
        if env_path is not None:
            manifest_lines = [
                f'environment: {env_path}',
                f'exists: {env_path.exists()}',
                'pyvenv.cfg:',
            ]
            pyvenv = env_path / 'pyvenv.cfg'
            if pyvenv.exists():
                manifest_lines.append(pyvenv.read_text(encoding='utf-8'))
            state_v2 = env_path / '.install_state_v2'
            manifest_lines.append(
                f'.install_state_v2 exists: {state_v2.exists()}',
            )
            python_exe = env_path / 'bin' / 'python'
            if python_exe.exists():
                probe = subprocess.run(
                    [str(python_exe), '--version'],
                    capture_output=True, text=True,
                )
                manifest_lines.append(
                    f'python: {probe.stdout.strip() or probe.stderr.strip()}',
                )
            listing = subprocess.run(
                ['find', str(env_path), '-maxdepth', '2'],
                capture_output=True, text=True,
            ).stdout
            manifest_lines.append('--- find maxdepth 2 ---')
            manifest_lines.append(listing)
            (self.evidence_dir / 'environment-manifest.txt').write_text(
                '\n'.join(manifest_lines), encoding='utf-8',
            )

        self.result['recorded_at'] = _now()
        self.result['all_checks_passed'] = all(c['ok'] for c in self.checks)
        (RECORD_DIR / 'scenario-result.json').write_text(
            json.dumps(self.result, indent=2, ensure_ascii=False) + '\n',
            encoding='utf-8',
        )
        print(f'\nResult written to {RECORD_DIR / "scenario-result.json"}')
        print(
            'ALL CHECKS PASSED' if self.result['all_checks_passed']
            else 'SOME CHECKS FAILED',
        )
        return 0 if self.result['all_checks_passed'] else 1


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        '--root',
        default=str(Path(os.environ.get('TMPDIR', '/tmp')) /
                    'approval-two-jobs'),
        help='Working directory for the two projects and shared cache.',
    )
    parser.add_argument(
        '--python',
        default=str(REPO_ROOT / '.venv' / 'bin' / 'python')
        if (REPO_ROOT / '.venv' / 'bin' / 'python').exists()
        else sys.executable,
        help='Python interpreter used to run the workspace pre-commit.',
    )
    args = parser.parse_args()
    runner = Runner(Path(args.root), args.python)
    try:
        return runner.run()
    except Exception as exc:  # noqa: BLE001 - report and persist failure
        import traceback
        traceback.print_exc()
        runner.result['fatal_error'] = repr(exc)
        runner.result['all_checks_passed'] = False
        RECORD_DIR.mkdir(parents=True, exist_ok=True)
        (RECORD_DIR / 'scenario-result.json').write_text(
            json.dumps(runner.result, indent=2, ensure_ascii=False) + '\n',
            encoding='utf-8',
        )
        return 1


if __name__ == '__main__':
    raise SystemExit(main())
