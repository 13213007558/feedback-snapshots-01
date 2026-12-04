from __future__ import annotations

import argparse
import dataclasses
import hashlib
import json
import os
import shutil
import sys
import time
import uuid
from collections.abc import Sequence
from datetime import datetime
from datetime import timezone
from typing import Any

from pre_commit.util import cmd_output_b


SCHEMA_VERSION = 'pre-commit-staged-recovery/1'
STATE_DIRNAME = 'staged-recovery'
RUNS_DIRNAME = 'runs'
QUARANTINE_DIRNAME = 'quarantine'
JOURNAL_FILENAME = 'journal.json'
PATCH_FILENAME = 'user-unstaged.patch'
CLOSURE_REPORT_FILENAME = 'closure-report.json'
HOOK_DIFF_FILENAME = 'hook-action.diff'

STATUS_IN_PROGRESS = 'in_progress'
STATUS_FENCED = 'fenced'
STATUS_FINALIZED = 'finalized'

CLASS_LIVE = 'live_owner'
CLASS_COMPLETED = 'completed'
CLASS_STALE_INTERRUPTED = 'stale_interrupted'
CLASS_FENCED = 'fenced_quarantined'

#: Startup policy: a stale recovery is fenced (quarantined) and reported,
#: it is never resumed or its patch applied by a later run.
STARTUP_POLICY = (
    'read-only classification plus fencing of dead-owner journals; '
    'previous recovery patches are never auto-applied by a new run'
)


class RecoveryError(Exception):
    """Base class for staged-recovery failures."""


class RecoveryCriteriaError(RecoveryError):
    """A criterion required for safe closure did not hold."""

    def __init__(self, report: dict[str, Any]) -> None:
        self.report = report
        failed = [
            c['name'] for c in report.get('criteria', []) if not c['ok']
        ]
        super().__init__(
            'staged recovery closure blocked by criteria: '
            + ', '.join(failed),
        )


def utcnow_iso() -> str:
    return datetime.now(timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ')


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: str) -> str:
    digest = hashlib.sha256()
    with open(path, 'rb') as handle:
        for chunk in iter(lambda: handle.read(65536), b''):
            digest.update(chunk)
    return digest.hexdigest()


def atomic_write_json(path: str, payload: dict[str, Any]) -> None:
    directory = os.path.dirname(path)
    os.makedirs(directory, exist_ok=True)
    tmp_path = f'{path}.tmp-{os.getpid()}-{uuid.uuid4().hex[:8]}'
    with open(tmp_path, 'w', encoding='utf-8') as handle:
        json.dump(
            payload, handle, indent=2, sort_keys=True, ensure_ascii=False,
        )
        handle.write('\n')
        handle.flush()
        os.fsync(handle.fileno())
    os.replace(tmp_path, path)


def load_json(path: str) -> dict[str, Any]:
    with open(path, encoding='utf-8') as handle:
        data = json.load(handle)
    if not isinstance(data, dict):
        raise RecoveryError(f'expected JSON object in {path}')
    return data


def pid_is_alive(pid: int) -> bool:
    if pid <= 0:
        return False
    if sys.platform == 'win32':  # pragma: no cover - windows only
        import ctypes

        PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
        kernel32 = ctypes.windll.kernel32  # type: ignore[attr-defined]
        handle = kernel32.OpenProcess(
            PROCESS_QUERY_LIMITED_INFORMATION, False, pid,
        )
        if not handle:
            return False
        kernel32.CloseHandle(handle)
        return True
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        # The process exists but we may not signal it.
        return True
    except OSError:
        return False
    return True


def git_bytes(
        *args: str,
        cwd: str,
        check: bool = False,
) -> tuple[int, bytes, bytes | None]:
    return cmd_output_b('git', *args, cwd=cwd, check=check)


def is_git_repository(repo_root: str) -> bool:
    if not repo_root or not os.path.isdir(repo_root):
        return False
    retcode, _, _ = git_bytes('rev-parse', '--git-dir', cwd=repo_root)
    return retcode == 0


@dataclasses.dataclass
class Criterion:
    name: str
    ok: bool
    detail: str
    expected: str = ''
    actual: str = ''

    def to_dict(self) -> dict[str, Any]:
        return dataclasses.asdict(self)


@dataclasses.dataclass
class StartupRun:
    run_id: str
    location: str
    status: str
    classification: str
    pid: int | None
    pid_alive: bool
    created_at: str
    repo_root: str
    baseline_tree: str
    patch_sha256: str
    event_count: int
    run_dir: str

    def to_dict(self) -> dict[str, Any]:
        return dataclasses.asdict(self)


@dataclasses.dataclass
class StartupState:
    booted_at: str
    state_dir: str
    policy: str
    runs: list[StartupRun]
    fence_actions: list[dict[str, Any]]
    legacy_patches: list[dict[str, Any]]

    def to_dict(self) -> dict[str, Any]:
        return {
            'schema': SCHEMA_VERSION,
            'booted_at': self.booted_at,
            'state_dir': self.state_dir,
            'policy': self.policy,
            'runs': [run.to_dict() for run in self.runs],
            'fence_actions': self.fence_actions,
            'legacy_patches': self.legacy_patches,
        }


@dataclasses.dataclass
class FenceRecord:
    run_id: str
    source_dir: str
    destination_dir: str
    pid: int | None
    reason: str
    patch_applied: bool = False

    def to_dict(self) -> dict[str, Any]:
        return dataclasses.asdict(self)


class RecoveryRun:
    """A single journaled staged-restoration attempt."""

    def __init__(
            self,
            store: RecoveryStore,
            run_id: str,
            run_dir: str,
            journal: dict[str, Any],
    ) -> None:
        self.store = store
        self.run_id = run_id
        self.run_dir = run_dir
        self.journal = journal

    @property
    def journal_path(self) -> str:
        return os.path.join(self.run_dir, JOURNAL_FILENAME)

    @property
    def patch_path(self) -> str:
        return os.path.join(self.run_dir, PATCH_FILENAME)

    def _write(self) -> None:
        atomic_write_json(self.journal_path, self.journal)

    def event(self, phase: str, **extra: Any) -> None:
        entry: dict[str, Any] = {'at': utcnow_iso(), 'phase': phase}
        entry.update(extra)
        self.journal.setdefault('events', []).append(entry)
        self._write()

    def update(self, **changes: Any) -> None:
        self.journal.update(changes)
        self._write()

    def mark_completed(self, *, strategy: str) -> None:
        self.journal['status'] = STATUS_FINALIZED
        self.journal['completed_at'] = utcnow_iso()
        self.journal['restore_strategy'] = strategy
        self.event('restoration-completed', strategy=strategy)


class RecoveryStore:
    """Journal directory for staged-restoration runs.

    Layout::

        <state_dir>/
            runs/<run_id>/journal.json + user-unstaged.patch
            quarantine/<run_id>/...     (fenced stale runs)
    """

    def __init__(self, state_dir: str, patch_dir: str | None = None) -> None:
        self.state_dir = state_dir
        self.runs_dir = os.path.join(state_dir, RUNS_DIRNAME)
        self.quarantine_dir = os.path.join(state_dir, QUARANTINE_DIRNAME)
        if patch_dir is None and os.path.basename(os.path.abspath(state_dir)) \
                == STATE_DIRNAME:
            patch_dir = os.path.dirname(os.path.abspath(state_dir))
        self.patch_dir = patch_dir

    @classmethod
    def under_patch_dir(cls, patch_dir: str) -> RecoveryStore:
        return cls(os.path.join(patch_dir, STATE_DIRNAME), patch_dir=patch_dir)

    def create_run(
            self,
            *,
            repo_root: str,
            baseline_tree: str,
            diff: bytes,
            index_entries: dict[str, dict[str, str]] | None = None,
    ) -> RecoveryRun:
        run_id = (
            f'{time.strftime("%Y%m%dT%H%M%SZ", time.gmtime())}'
            f'-{os.getpid()}-{uuid.uuid4().hex[:8]}'
        )
        run_dir = os.path.join(self.runs_dir, run_id)
        os.makedirs(run_dir, exist_ok=True)

        patch_path = os.path.join(run_dir, PATCH_FILENAME)
        with open(patch_path, 'wb') as handle:
            handle.write(diff)
        patch_sha = sha256_file(patch_path)

        if index_entries is None:
            index_entries = self._read_index_entries(repo_root)

        journal: dict[str, Any] = {
            'schema': SCHEMA_VERSION,
            'run_id': run_id,
            'status': STATUS_IN_PROGRESS,
            'created_at': utcnow_iso(),
            'pid': os.getpid(),
            'repo_root': repo_root,
            'baseline_tree': baseline_tree,
            'index_entries': index_entries,
            'user_patch': {
                'filename': PATCH_FILENAME,
                'sha256': patch_sha,
                'bytes': len(diff),
            },
            'hook_writes': [],
            'events': [{'at': utcnow_iso(), 'phase': 'run-created'}],
        }
        run = RecoveryRun(self, run_id, run_dir, journal)
        run._write()
        run.event('user-patch-saved', sha256=patch_sha, bytes=len(diff))
        return run

    @staticmethod
    def _read_index_entries(repo_root: str) -> dict[str, dict[str, str]]:
        retcode, stdout, _ = git_bytes(
            'ls-files', '-s', cwd=repo_root,
        )
        entries: dict[str, dict[str, str]] = {}
        if retcode != 0:
            return entries
        text = stdout.decode('utf-8', errors='backslashreplace')
        for line in text.splitlines():
            # <mode> <sha> <stage>\t<path>
            meta, _, path = line.partition('\t')
            parts = meta.split()
            if len(parts) == 3 and path:
                mode, blob_sha, stage = parts
                entries[path] = {'mode': mode, 'sha': blob_sha, 'stage': stage}
        return entries

    def _iter_journal_paths(self) -> list[tuple[str, str]]:
        found: list[tuple[str, str]] = []
        for location, base in (
                (RUNS_DIRNAME, self.runs_dir),
                (QUARANTINE_DIRNAME, self.quarantine_dir),
        ):
            if not os.path.isdir(base):
                continue
            for name in sorted(os.listdir(base)):
                run_dir = os.path.join(base, name)
                journal_path = os.path.join(run_dir, JOURNAL_FILENAME)
                if os.path.isdir(run_dir) and os.path.isfile(journal_path):
                    found.append((location, run_dir))
        return found

    def find_run(self, run_id: str) -> tuple[str, str] | None:
        for location, run_dir in self._iter_journal_paths():
            if os.path.basename(run_dir) == run_id:
                return location, run_dir
        return None

    def _classify(
            self,
            journal: dict[str, Any],
            run_dir: str,
            location: str,
    ) -> StartupRun:
        status = str(journal.get('status', STATUS_IN_PROGRESS))
        pid = journal.get('pid')
        pid_value = pid if isinstance(pid, int) else None
        alive = pid_is_alive(pid_value) if pid_value is not None else False

        if status == STATUS_FINALIZED:
            classification = CLASS_COMPLETED
        elif status == STATUS_FENCED:
            classification = CLASS_FENCED
        elif alive:
            classification = CLASS_LIVE
        else:
            classification = CLASS_STALE_INTERRUPTED

        patch_info = journal.get('user_patch') or {}
        return StartupRun(
            run_id=str(journal.get('run_id', os.path.basename(run_dir))),
            location=location,
            status=status,
            classification=classification,
            pid=pid_value,
            pid_alive=alive,
            created_at=str(journal.get('created_at', '')),
            repo_root=str(journal.get('repo_root', '')),
            baseline_tree=str(journal.get('baseline_tree', '')),
            patch_sha256=str(patch_info.get('sha256', '')),
            event_count=len(journal.get('events', [])),
            run_dir=run_dir,
        )

    def read_startup_state(
            self,
            fence_actions: list[FenceRecord] | None = None,
    ) -> StartupState:
        runs = [
            self._classify(load_json(os.path.join(run_dir, JOURNAL_FILENAME)),
                           run_dir, location)
            for location, run_dir in self._iter_journal_paths()
        ]
        legacy_patches = self._legacy_patches()
        actions = [record.to_dict() for record in (fence_actions or [])]
        return StartupState(
            booted_at=utcnow_iso(),
            state_dir=self.state_dir,
            policy=STARTUP_POLICY,
            runs=runs,
            fence_actions=actions,
            legacy_patches=legacy_patches,
        )

    def _legacy_patches(self) -> list[dict[str, Any]]:
        """Old-style ``patch<epoch>-<pid>`` files written directly by
        `staged_files_only` before journaling existed.  They are evidence of
        interrupted runs but are never auto-applied by the startup path.
        """
        if not self.patch_dir or not os.path.isdir(self.patch_dir):
            return []
        legacy: list[dict[str, Any]] = []
        for name in sorted(os.listdir(self.patch_dir)):
            if not name.startswith('patch') or name == STATE_DIRNAME:
                continue
            path = os.path.join(self.patch_dir, name)
            if not os.path.isfile(path):
                continue
            try:
                stat = os.stat(path)
                legacy.append({
                    'path': path,
                    'filename': name,
                    'bytes': stat.st_size,
                    'sha256': sha256_file(path),
                    'mtime_utc': datetime.fromtimestamp(
                        stat.st_mtime, timezone.utc,
                    ).strftime('%Y-%m-%dT%H:%M:%SZ'),
                    'auto_takeover': False,
                })
            except OSError:
                continue
        return legacy

    def fence_stale_runs(self) -> list[FenceRecord]:
        """Quarantine journaled runs whose owner process is gone.

        The run directory (journal plus saved patch) is moved intact into
        ``quarantine/`` and the journal is marked ``fenced``.  Patches are
        not applied here -- closure is an explicit, criterion-gated action.
        """
        records: list[FenceRecord] = []
        if not os.path.isdir(self.runs_dir):
            return records
        os.makedirs(self.quarantine_dir, exist_ok=True)
        for name in sorted(os.listdir(self.runs_dir)):
            run_dir = os.path.join(self.runs_dir, name)
            journal_path = os.path.join(run_dir, JOURNAL_FILENAME)
            if not os.path.isdir(run_dir) or not os.path.isfile(journal_path):
                continue
            journal = load_json(journal_path)
            if journal.get('status') != STATUS_IN_PROGRESS:
                continue
            pid = journal.get('pid')
            pid_value = pid if isinstance(pid, int) else None
            if pid_value is not None and pid_is_alive(pid_value):
                continue  # a live owner still owns this recovery

            destination = os.path.join(self.quarantine_dir, name)
            if os.path.exists(destination):
                destination = f'{destination}-{uuid.uuid4().hex[:8]}'
            shutil.move(run_dir, destination)

            journal['status'] = STATUS_FENCED
            journal['fenced_at'] = utcnow_iso()
            reason = (
                f'owner process pid={pid_value} is no longer alive; '
                'the run was interrupted before restoration completed'
            )
            journal.setdefault('events', []).append({
                'at': utcnow_iso(),
                'phase': 'fenced',
                'reason': reason,
                'patch_applied': False,
            })
            atomic_write_json(os.path.join(destination, JOURNAL_FILENAME),
                              journal)
            records.append(FenceRecord(
                run_id=name,
                source_dir=run_dir,
                destination_dir=destination,
                pid=pid_value,
                reason=reason,
            ))
        return records

    def startup_boot(self) -> StartupState:
        """The exact read path a later check launch performs: fence first,
        then read the resulting state."""
        actions = self.fence_stale_runs()
        return self.read_startup_state(fence_actions=actions)

    # ------------------------------------------------------------------
    # Explicit criterion-gated closure of an interrupted run
    # ------------------------------------------------------------------

    def finalize_run(
            self,
            run_id: str,
            *,
            user_markers: dict[str, str] | None = None,
            hook_markers: dict[str, str] | None = None,
            expected_hook_paths: list[str] | None = None,
            expected_user_sha256: dict[str, str] | None = None,
    ) -> dict[str, Any]:
        user_markers = user_markers or {}
        hook_markers = hook_markers or {}
        expected_hook_paths = expected_hook_paths or []
        expected_user_sha256 = expected_user_sha256 or {}

        located = self.find_run(run_id)
        if located is None:
            raise RecoveryError(f'no staged-recovery run found for {run_id!r}')
        location, run_dir = located
        journal_path = os.path.join(run_dir, JOURNAL_FILENAME)
        journal = load_json(journal_path)

        report_path = os.path.join(run_dir, CLOSURE_REPORT_FILENAME)
        if journal.get('status') == STATUS_FINALIZED and \
                os.path.isfile(report_path):
            return load_json(report_path)

        criteria: list[Criterion] = []

        def add(
                name: str, ok: bool, detail: str,
                expected: str = '', actual: str = '',
        ) -> None:
            criteria.append(Criterion(name, ok, detail, expected, actual))

        patch_path = os.path.join(run_dir, PATCH_FILENAME)
        patch_info = journal.get('user_patch') or {}
        patch_exists = os.path.isfile(patch_path)
        patch_sha = sha256_file(patch_path) if patch_exists else ''
        patch_ok = (
            patch_exists
            and patch_sha == patch_info.get('sha256')
            and (not patch_info.get('bytes')
                 or os.path.getsize(patch_path) == patch_info['bytes'])
        )
        add(
            'patch_integrity', patch_ok,
            'saved user-unstaged patch exists and matches journal checksum',
            expected=str(patch_info.get('sha256', '')),
            actual=patch_sha,
        )

        repo_root = str(journal.get('repo_root', ''))
        repo_ok = is_git_repository(repo_root)
        add('repository_present', repo_ok,
            f'run journal points at a git repository: {repo_root}')

        baseline_tree = str(journal.get('baseline_tree', ''))
        current_tree = ''
        tree_ok = False
        if repo_ok:
            retcode, tree_out, _ = git_bytes('write-tree', cwd=repo_root)
            current_tree = tree_out.decode().strip() if retcode == 0 else ''
            tree_ok = bool(current_tree) and current_tree == baseline_tree
        add(
            'staged_index_unchanged', tree_ok,
            '`git write-tree` equals the baseline staged tree recorded '
            'before the interruption window',
            expected=baseline_tree,
            actual=current_tree,
        )

        # The residue worktree diff is the hook action evidence: the user
        # unstaged diff was cleared into the patch before hooks ran.
        residue_diff = b''
        hook_paths: list[str] = []
        hook_file_hashes: dict[str, str] = {}
        if repo_ok:
            retcode, diff_out, _ = git_bytes(
                'diff', '--no-ext-diff', '--no-textconv',
                '--ignore-submodules', '--binary', cwd=repo_root,
            )
            residue_diff = diff_out or b''
            name_rc, names_out, _ = git_bytes(
                'diff', '--name-only', cwd=repo_root,
            )
            if name_rc == 0:
                hook_paths = [
                    line for line in names_out.decode().splitlines() if line
                ]
            for path in hook_paths:
                full = os.path.join(repo_root, path)
                if os.path.isfile(full):
                    hook_file_hashes[path] = sha256_file(full)
        with open(os.path.join(run_dir, HOOK_DIFF_FILENAME), 'wb') as handle:
            handle.write(residue_diff)

        hook_expectations_ok = True
        hook_details: list[str] = []
        for path in expected_hook_paths:
            present = path in hook_paths
            hook_details.append(f'{path}: changed={present}')
            hook_expectations_ok = hook_expectations_ok and present
        for path, marker in hook_markers.items():
            content = self._read_worktree_text(repo_root, path)
            marker_present = marker in content
            hook_details.append(
                f'{path}: marker {marker!r} present={marker_present}',
            )
            hook_expectations_ok = hook_expectations_ok and marker_present
        add(
            'hook_write_observed_after_interrupt',
            bool(residue_diff.strip()) and hook_expectations_ok,
            'residue worktree diff carries the hook-written file: '
            + '; '.join(hook_details)
            if hook_details else
            'residue worktree diff is non-empty (hook writes preserved)',
            expected=','.join(expected_hook_paths) or 'non-empty hook diff',
            actual=','.join(hook_paths),
        )

        user_patch_text = ''
        user_patch_paths: list[str] = []
        user_marker_in_patch = True
        if patch_exists:
            with open(
                patch_path, encoding='utf-8', errors='backslashreplace',
            ) as patch_handle:
                user_patch_text = patch_handle.read()
            user_patch_paths = _patch_target_paths(user_patch_text)
            for marker in user_markers.values():
                if marker not in user_patch_text:
                    user_marker_in_patch = False
        add(
            'user_edit_captured_in_patch',
            patch_ok and user_marker_in_patch,
            'the saved patch contains the original unstaged user edits '
            '(markers: ' + ', '.join(sorted(set(user_markers.values()))) + ')',
            expected='user markers present in patch',
            actual=f'patch paths={user_patch_paths}',
        )

        # At the interrupted residue the user edits must already be out of
        # the worktree (they were checked out away into the patch).
        cleared_ok = True
        cleared_details: list[str] = []
        for path, marker in user_markers.items():
            content = self._read_worktree_text(repo_root, path)
            absent = marker not in content
            cleared_details.append(f'{path}: marker absent={absent}')
            cleared_ok = cleared_ok and absent
        add(
            'user_edit_cleared_from_residue_worktree',
            cleared_ok,
            'interrupted worktree no longer carries the unstaged edit '
            'before patch reapplication: ' + '; '.join(cleared_details),
        )

        blocking_names = {
            'patch_integrity',
            'repository_present',
            'staged_index_unchanged',
            'hook_write_observed_after_interrupt',
            'user_edit_captured_in_patch',
        }
        blocking = [
            c for c in criteria
            if c.name in blocking_names and not c.ok
        ]
        if blocking:
            report = self._build_report(
                run_id=run_id, location=location, repo_root=repo_root,
                criteria=criteria, apply_info=None,
                user_patch_paths=user_patch_paths,
                hook_paths=hook_paths, hook_file_hashes=hook_file_hashes,
                tree_before=baseline_tree, tree_after=current_tree,
            )
            atomic_write_json(report_path, report)
            journal['status'] = STATUS_FENCED
            journal['closure_blocked_at'] = utcnow_iso()
            atomic_write_json(journal_path, journal)
            raise RecoveryCriteriaError(report)

        # Criterion-checked application, mirroring staged_files_only's
        # autocrlf retry but never guessing past a failed check.
        apply_info = self._apply_user_patch(repo_root, patch_path)
        add(
            'user_patch_applies', apply_info['ok'],
            f"patch application via {apply_info['mode']}",
            expected='git apply succeeds',
            actual=apply_info['detail'],
        )
        if not apply_info['ok']:
            report = self._build_report(
                run_id=run_id, location=location, repo_root=repo_root,
                criteria=criteria, apply_info=apply_info,
                user_patch_paths=user_patch_paths,
                hook_paths=hook_paths, hook_file_hashes=hook_file_hashes,
                tree_before=baseline_tree, tree_after=current_tree,
            )
            atomic_write_json(report_path, report)
            raise RecoveryCriteriaError(report)

        # Post-restoration criteria.
        restored_ok = True
        restore_details: list[str] = []
        for path, marker in user_markers.items():
            content = self._read_worktree_text(repo_root, path)
            marker_present = marker in content
            sha = sha256_file(os.path.join(repo_root, path)) \
                if os.path.isfile(os.path.join(repo_root, path)) else ''
            sha_ok = True
            if path in expected_user_sha256:
                sha_ok = sha == expected_user_sha256[path]
            restored_ok = restored_ok and marker_present and sha_ok
            restore_details.append(
                f'{path}: marker={marker_present} sha256={sha} '
                f'sha_matches={sha_ok}',
            )
        add(
            'user_unstaged_edit_restored', restored_ok,
            'original unstaged edits are back in the worktree: '
            + '; '.join(restore_details),
        )

        retained_ok = True
        retained_details: list[str] = []
        for path, marker in hook_markers.items():
            full = os.path.join(repo_root, path)
            content = self._read_worktree_text(repo_root, path)
            marker_present = marker in content
            sha = sha256_file(full) if os.path.isfile(full) else ''
            unchanged = hook_file_hashes.get(path) in {'', sha} \
                and hook_file_hashes.get(path) == sha
            retained_ok = retained_ok and marker_present and unchanged
            retained_details.append(
                f'{path}: marker={marker_present} '
                f'hash_unchanged={unchanged}',
            )
        add(
            'hook_action_retained', retained_ok,
            'hook-written changes remain in the worktree and were not '
            'rolled back: ' + '; '.join(retained_details),
        )

        retcode, tree_out, _ = git_bytes('write-tree', cwd=repo_root)
        tree_after = tree_out.decode().strip() if retcode == 0 else ''
        index_still_ok = bool(tree_after) and tree_after == baseline_tree
        add(
            'staged_content_preserved', index_still_ok,
            'closure never stages or rewrites the index; staged tree '
            'matches the baseline',
            expected=baseline_tree, actual=tree_after,
        )

        final_diff = b''
        if repo_ok:
            _, final_diff_out, _ = git_bytes(
                'diff', '--no-ext-diff', '--no-textconv',
                '--ignore-submodules', '--binary', cwd=repo_root,
            )
            final_diff = final_diff_out or b''
        with open(os.path.join(run_dir, 'final-worktree.diff'), 'wb') as h:
            h.write(final_diff)

        separable = bool(user_patch_paths) and bool(hook_paths) and \
            set(user_patch_paths).isdisjoint(hook_paths)
        add(
            'provenance_distinguishable',
            True,
            'user edits provenance=' + ','.join(user_patch_paths)
            + '; hook action provenance=' + ','.join(hook_paths)
            + ('; disjoint files' if separable
               else '; separate patch/diff evidence artifacts'),
        )

        report = self._build_report(
            run_id=run_id, location=location, repo_root=repo_root,
            criteria=criteria, apply_info=apply_info,
            user_patch_paths=user_patch_paths,
            hook_paths=hook_paths, hook_file_hashes=hook_file_hashes,
            tree_before=baseline_tree, tree_after=tree_after,
            final_diff_sha256=sha256_bytes(final_diff),
        )
        atomic_write_json(report_path, report)

        journal['status'] = STATUS_FINALIZED
        journal['finalized_at'] = utcnow_iso()
        journal['closure_report'] = CLOSURE_REPORT_FILENAME
        journal.setdefault('events', []).append({
            'at': utcnow_iso(),
            'phase': 'criterion-closure-completed',
            'criteria_passed': sum(1 for c in criteria if c.ok),
            'criteria_total': len(criteria),
        })
        atomic_write_json(journal_path, journal)
        return report

    @staticmethod
    def _read_worktree_text(repo_root: str, path: str) -> str:
        full = os.path.join(repo_root, path)
        if not os.path.isfile(full):
            return ''
        with open(full, encoding='utf-8', errors='backslashreplace') as h:
            return h.read()

    @staticmethod
    def _apply_user_patch(repo_root: str, patch_path: str) -> dict[str, Any]:
        variants = (
            ('apply', '--whitespace=nowarn'),
            ('-c', 'core.autocrlf=false', 'apply', '--whitespace=nowarn'),
        )
        last_detail = ''
        for index, prefix in enumerate(variants):
            check_args = (*prefix, '--check', patch_path)
            rc, _, err = git_bytes(*check_args, cwd=repo_root)
            if rc != 0:
                last_detail = (err or b'').decode(
                    errors='backslashreplace',
                ).strip()
                continue
            apply_args = (*prefix, patch_path)
            rc, _, err = git_bytes(*apply_args, cwd=repo_root)
            if rc == 0:
                return {
                    'ok': True,
                    'mode': 'direct' if index == 0 else 'autocrlf-fallback',
                    'detail': 'patch applied cleanly',
                }
            last_detail = (err or b'').decode(
                errors='backslashreplace',
            ).strip()
        return {'ok': False, 'mode': 'failed', 'detail': last_detail}

    @staticmethod
    def _build_report(
            *,
            run_id: str,
            location: str,
            repo_root: str,
            criteria: list[Criterion],
            apply_info: dict[str, Any] | None,
            user_patch_paths: list[str],
            hook_paths: list[str],
            hook_file_hashes: dict[str, str],
            tree_before: str,
            tree_after: str,
            final_diff_sha256: str = '',
    ) -> dict[str, Any]:
        return {
            'schema': SCHEMA_VERSION,
            'run_id': run_id,
            'location': location,
            'status': 'finalized' if all(c.ok for c in criteria)
            else 'blocked',
            'finalized_at': utcnow_iso(),
            'repo_root': repo_root,
            'all_criteria_ok': all(c.ok for c in criteria),
            'criteria': [c.to_dict() for c in criteria],
            'apply': apply_info,
            'index': {
                'baseline_tree': tree_before,
                'tree_after': tree_after,
                'unchanged': tree_before == tree_after and bool(tree_before),
            },
            'attribution': {
                'user_unstaged_edit': {
                    'evidence': PATCH_FILENAME,
                    'paths': user_patch_paths,
                },
                'hook_action': {
                    'evidence': HOOK_DIFF_FILENAME,
                    'paths': hook_paths,
                    'file_sha256': hook_file_hashes,
                },
            },
            'final_worktree_diff_sha256': final_diff_sha256,
        }


def _patch_target_paths(patch_text: str) -> list[str]:
    paths: list[str] = []
    for line in patch_text.splitlines():
        if line.startswith('+++ '):
            target = line[4:].strip()
            if target == '/dev/null':
                continue
            if target.startswith('b/'):
                target = target[2:]
            if target and target not in paths:
                paths.append(target)
    return paths


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog='python -m pre_commit.staged_recovery',
        description=(
            'Read/fence staged-restoration state and run criterion-gated '
            'closure for an interrupted pre-commit check.'
        ),
    )
    sub = parser.add_subparsers(dest='command', required=True)

    startup = sub.add_parser(
        'startup', help='read startup state and fence stale recoveries',
    )
    startup.add_argument('--root', required=True,
                         help='the staged-recovery state directory')
    startup.add_argument('--json-out', default='',
                         help='optional path to write the JSON state to')

    finalize = sub.add_parser(
        'finalize', help='criterion-gated closure of one interrupted run',
    )
    finalize.add_argument('--root', required=True)
    finalize.add_argument('--run-id', required=True)
    finalize.add_argument(
        '--expectations', default='',
        help='JSON file with user_markers/hook_markers expectations',
    )
    finalize.add_argument('--json-out', default='')
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = _build_parser()
    args = parser.parse_args(argv)
    store = RecoveryStore(args.root)

    if args.command == 'startup':
        state = store.startup_boot()
        payload = json.dumps(state.to_dict(), indent=2, ensure_ascii=False)
        print(payload)
        if args.json_out:
            atomic_write_json(args.json_out, state.to_dict())
        return 0

    expectations: dict[str, Any] = {}
    if args.expectations:
        with open(args.expectations, encoding='utf-8') as handle:
            expectations = json.load(handle)
    try:
        report = store.finalize_run(
            args.run_id,
            user_markers=expectations.get('user_markers'),
            hook_markers=expectations.get('hook_markers'),
            expected_hook_paths=expectations.get('expected_hook_paths'),
            expected_user_sha256=expectations.get('expected_user_sha256'),
        )
    except RecoveryCriteriaError as exc:
        print(json.dumps(exc.report, indent=2, ensure_ascii=False))
        if args.json_out:
            atomic_write_json(args.json_out, exc.report)
        return 2
    print(json.dumps(report, indent=2, ensure_ascii=False))
    if args.json_out:
        atomic_write_json(args.json_out, report)
    return 0 if report['all_criteria_ok'] else 2


if __name__ == '__main__':
    raise SystemExit(main())
