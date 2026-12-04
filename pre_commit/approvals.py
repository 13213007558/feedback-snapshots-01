from __future__ import annotations

import hashlib
import json
import logging
import os
import time
from collections.abc import Mapping
from collections.abc import Sequence
from dataclasses import dataclass
from typing import Any
from typing import NamedTuple

from pre_commit.all_languages import languages
from pre_commit.errors import FatalError
from pre_commit.hook import Hook
from pre_commit.lang_base import environment_dir
from pre_commit.prefix import Prefix
from pre_commit.yaml import yaml_load

logger = logging.getLogger('pre_commit')

DEFAULT_PURPOSE = 'default'
PURPOSE_WILDCARD = '*'

APPROVAL_FILE_ENV = 'PRE_COMMIT_APPROVAL_FILE'
PURPOSE_ENV = 'PRE_COMMIT_PURPOSE'
AUDIT_FILE_ENV = 'PRE_COMMIT_APPROVAL_AUDIT'


@dataclass(frozen=True)
class ApprovalEntry:
    """A single project approval for a hook used for a designated purpose.

    ``environment`` optionally pins the approval to a concrete installed
    environment: either the resolved environment directory, a full fingerprint,
    or a fingerprint prefix.  An empty string means the approval follows the
    environment the hook resolves to at run time.
    """

    hook: str
    purpose: str = DEFAULT_PURPOSE
    environment: str = ''

    @classmethod
    def from_dict(cls, dct: Any, source: str) -> ApprovalEntry:
        if not isinstance(dct, Mapping):
            raise FatalError(
                f'{source}: each approval must be a mapping, '
                f'got {type(dct).__name__}',
            )
        hook = dct.get('id', dct.get('hook'))
        if not isinstance(hook, str) or not hook.strip():
            raise FatalError(
                f'{source}: approval entry is missing a hook `id`',
            )
        purpose = dct.get('purpose', DEFAULT_PURPOSE)
        if not isinstance(purpose, str) or not purpose.strip():
            raise FatalError(
                f'{source}: approval for `{hook}` has an invalid `purpose`',
            )
        environment = dct.get('environment', '') or ''
        if not isinstance(environment, str):
            raise FatalError(
                f'{source}: approval for `{hook}` has an invalid '
                f'`environment` binding',
            )
        return cls(hook=hook, purpose=purpose, environment=environment)


class ReconciliationRow(NamedTuple):
    hook_id: str
    alias: str
    purpose: str
    env_path: str
    installed: bool
    fingerprint: str
    approved: bool
    reason: str


def environment_identity(hook: Hook) -> tuple[str, str]:
    """Return ``(resolved environment path, fingerprint)`` for a hook.

    The fingerprint covers the full install key (prefix, language, language
    version and additional dependencies) together with the resolved
    environment directory.  It is the identity that a project approval is
    reconciled against: an environment installed (or cached) by another job
    or project is the same artifact, but it only becomes executable for this
    project when an approval matches this identity.
    """
    language = languages[hook.language]
    if language.ENVIRONMENT_DIR is None:
        env_path = os.path.realpath(hook.prefix.prefix_dir)
    else:
        env_path = os.path.realpath(
            environment_dir(
                hook.prefix, language.ENVIRONMENT_DIR, hook.language_version,
            ),
        )

    identity = (
        os.path.realpath(hook.prefix.prefix_dir),
        hook.language,
        hook.language_version,
        tuple(hook.additional_dependencies),
        env_path,
    )
    fingerprint = hashlib.sha256(
        json.dumps(identity, sort_keys=True, separators=(',', ':')).encode(),
    ).hexdigest()[:16]
    return env_path, fingerprint


def _environment_binding_matches(
        binding: str, env_path: str, fingerprint: str,
) -> bool:
    if binding == fingerprint or fingerprint.startswith(binding):
        return True
    if binding == env_path:
        return True
    if os.path.exists(binding) and os.path.realpath(binding) == env_path:
        return True
    return False


def load_approval_file(filename: str) -> tuple[ApprovalEntry, ...]:
    try:
        with open(filename, encoding='UTF-8') as f:
            data = yaml_load(f.read())
    except OSError as exc:
        raise FatalError(
            f'cannot read approval file {filename!r}: {exc}',
        ) from exc

    if isinstance(data, list):
        raw_entries = data
    elif isinstance(data, Mapping) and isinstance(data.get('approvals'), list):
        raw_entries = data['approvals']
    elif data is None:
        raw_entries = []
    else:
        raise FatalError(
            f'approval file {filename!r} must contain a list of approvals '
            f'or a mapping with an `approvals` list',
        )

    return tuple(
        ApprovalEntry.from_dict(entry, source=f'approval file {filename}')
        for entry in raw_entries
    )


class ApprovalPolicy:
    """The per-project, purpose-scoped authorization state for a run.

    This is deliberately separate from the install cache in
    :class:`pre_commit.store.Store`: knowing that a hook environment exists
    and is healthy (``_hook_installed``) never grants permission to execute
    the hook for the current project.
    """

    def __init__(
            self,
            entries: Sequence[ApprovalEntry],
            *,
            purpose: str,
            source: str = '',
    ) -> None:
        self.entries = tuple(entries)
        self.purpose = purpose or DEFAULT_PURPOSE
        self.source = source

    @property
    def active(self) -> bool:
        return bool(self.entries)

    @classmethod
    def from_sources(
            cls,
            config_approvals: Sequence[Mapping[str, Any]] | None,
            approval_file: str | None,
            purpose: str | None,
            environ: Mapping[str, str] | None = None,
    ) -> ApprovalPolicy:
        env = os.environ if environ is None else environ
        requested_purpose = (
            purpose or env.get(PURPOSE_ENV) or DEFAULT_PURPOSE
        )

        entries: list[ApprovalEntry] = []
        for raw in config_approvals or ():
            entries.append(
                ApprovalEntry.from_dict(raw, source='config `approvals`'),
            )

        file_source = approval_file or env.get(APPROVAL_FILE_ENV)
        if file_source:
            entries.extend(load_approval_file(file_source))

        return cls(
            entries, purpose=requested_purpose, source=file_source or '',
        )

    def _hook_entries(self, hook: Hook) -> tuple[ApprovalEntry, ...]:
        return tuple(
            entry for entry in self.entries
            if entry.hook in (hook.id, hook.alias)
        )

    def authorize(
            self,
            hook: Hook,
            *,
            env_path: str,
            fingerprint: str,
    ) -> tuple[bool, str, ApprovalEntry | None]:
        """Decide whether ``hook`` may execute in the current run."""
        matching = self._hook_entries(hook)
        if not matching:
            return False, (
                f'no approval for hook `{hook.id}` for purpose '
                f'{self.purpose!r}; an installed environment is not an '
                f'execution authorization'
            ), None

        purpose_mismatch: ApprovalEntry | None = None
        environment_mismatch: ApprovalEntry | None = None
        for entry in matching:
            if (
                    entry.purpose != PURPOSE_WILDCARD and
                    entry.purpose != self.purpose
            ):
                if purpose_mismatch is None:
                    purpose_mismatch = entry
                continue
            if entry.environment and not _environment_binding_matches(
                    entry.environment, env_path, fingerprint,
            ):
                if environment_mismatch is None:
                    environment_mismatch = entry
                continue
            return True, f'approved for purpose {self.purpose!r}', entry

        if purpose_mismatch is not None:
            return False, (
                f'approval for `{hook.id}` is scoped to purpose '
                f'{purpose_mismatch.purpose!r}, but this run requests '
                f'purpose {self.purpose!r}'
            ), purpose_mismatch
        assert environment_mismatch is not None
        return False, (
            'approval environment binding '
            f'{environment_mismatch.environment!r} does not match the '
            f'resolved environment {env_path!r} '
            f'(fingerprint {fingerprint})'
        ), environment_mismatch

    def reconcile(
            self,
            hooks: Sequence[Hook],
            installed: Mapping[
                tuple[Prefix, str, str, tuple[str, ...]], bool,
            ],
    ) -> list[ReconciliationRow]:
        rows: list[ReconciliationRow] = []
        for hook in hooks:
            env_path, fingerprint = environment_identity(hook)
            allowed, reason, _entry = self.authorize(
                hook, env_path=env_path, fingerprint=fingerprint,
            )
            rows.append(ReconciliationRow(
                hook_id=hook.id,
                alias=hook.alias,
                purpose=self.purpose,
                env_path=env_path,
                installed=installed.get(hook.install_key, False),
                fingerprint=fingerprint,
                approved=allowed,
                reason=reason,
            ))
        return rows


def policy_for_args(
        config: Mapping[str, Any],
        args: Any | None = None,
        environ: Mapping[str, str] | None = None,
) -> ApprovalPolicy:
    return ApprovalPolicy.from_sources(
        config.get('approvals') or [],
        getattr(args, 'approval_file', None) if args is not None else None,
        getattr(args, 'purpose', None) if args is not None else None,
        environ,
    )


def audit_path_for_args(
        store_directory: str,
        args: Any | None = None,
        environ: Mapping[str, str] | None = None,
) -> str:
    env = os.environ if environ is None else environ
    return (
        getattr(args, 'approval_audit', None)
        if args is not None else None
    ) or env.get(AUDIT_FILE_ENV) or os.path.join(
        store_directory, 'approval-audit.jsonl',
    )


class ApprovalLedger:
    """Append-only JSONL audit trail of approval decisions and real executions.

    A ``hook_executed`` event is written immediately before the hook process
    is launched, so counting these events gives the framework-observable
    number of actual hook executions across jobs sharing one store.
    """

    def __init__(self, path: str) -> None:
        self.path = path

    def _append(self, event: dict[str, Any]) -> None:
        event.setdefault('ts', time.time())
        try:
            with open(self.path, 'a', encoding='UTF-8') as f:
                f.write(json.dumps(event, sort_keys=True) + '\n')
        except OSError as exc:
            logger.warning(
                'could not write approval audit record to '
                f'{self.path!r}: {exc}',
            )

    def record_decision(
            self,
            *,
            hook: Hook,
            purpose: str,
            env_path: str,
            fingerprint: str,
            allowed: bool,
            reason: str,
    ) -> None:
        self._append({
            'event': 'approval_decision',
            'allowed': allowed,
            'reason': reason,
            'purpose': purpose,
            'hook_id': hook.id,
            'alias': hook.alias,
            'src': hook.src,
            'env_path': env_path,
            'fingerprint': fingerprint,
            'pid': os.getpid(),
        })

    def record_execution(
            self,
            *,
            hook: Hook,
            purpose: str,
            env_path: str,
            fingerprint: str,
    ) -> None:
        self._append({
            'event': 'hook_executed',
            'purpose': purpose,
            'hook_id': hook.id,
            'alias': hook.alias,
            'src': hook.src,
            'env_path': env_path,
            'fingerprint': fingerprint,
            'pid': os.getpid(),
        })


def read_ledger(path: str) -> list[dict[str, Any]]:
    try:
        with open(path, encoding='UTF-8') as f:
            return [json.loads(line) for line in f if line.strip()]
    except OSError:
        return []


def execution_counts(path: str) -> dict[str, int]:
    counts: dict[str, int] = {}
    for event in read_ledger(path):
        if event.get('event') == 'hook_executed':
            hook_id = str(event.get('hook_id', '?'))
            counts[hook_id] = counts.get(hook_id, 0) + 1
    return counts
