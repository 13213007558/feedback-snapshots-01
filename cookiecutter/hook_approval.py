"""Locked pre-review approvals for Cookiecutter template hooks.

The internal hook pre-review tool registers an approval against a *selected*
template.  The registration points at:

* the concrete template content (a deterministic content fingerprint of the
  whole template tree),
* the hook phases that were reviewed (``pre_prompt``, ``pre_gen_project`` or
  ``post_gen_project``), and
* the concrete runnable hook files for those phases (path, size and sha256).

The generation entry point receives an immutable :class:`HookApproval` (built
in-process or loaded from a registration JSON file).  Immediately before
every normal local hook phase is spawned, :func:`verify_hook_phase` re-proves
that the files currently on disk are exactly the approved template: the tree
fingerprint and the per-phase hook set/hashes are compared against the record.
A template re-selection or a mid-generation cache refresh that changes any
approved byte raises :class:`~cookiecutter.exceptions.HookApprovalMismatch`
before the replacement hooks can run.

Calls that do not supply an approval keep the historical behaviour: hooks are
discovered and executed exactly as before.
"""

from __future__ import annotations

import hashlib
import json
import logging
import os
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from cookiecutter.exceptions import HookApprovalError, HookApprovalMismatch

logger = logging.getLogger(__name__)

SCHEMA_VERSION = 1

#: Hook phases that can be locked by an approval, in execution order.
#: Kept in sync with ``cookiecutter.hooks._HOOKS``; defined here to avoid an
#: import cycle with the hooks execution module.
HOOK_PHASES: tuple[str, ...] = ('pre_prompt', 'pre_gen_project', 'post_gen_project')


def _find_hook(hook_name: str, hooks_dir: str) -> list[str] | None:
    """Lazy wrapper around :func:`cookiecutter.hooks.find_hook`."""
    from cookiecutter.hooks import find_hook

    return find_hook(hook_name, hooks_dir=hooks_dir)


def sha256_file(path: str | Path) -> str:
    """Return the sha256 hex digest of a file's bytes."""
    digest = hashlib.sha256()
    with Path(path).open('rb') as handle:
        for chunk in iter(lambda: handle.read(65536), b''):
            digest.update(chunk)
    return digest.hexdigest()


def _posix_relpath(path: Path, root: Path) -> str:
    """Return ``path`` relative to ``root`` using POSIX separators."""
    return Path(os.path.relpath(path, root)).as_posix()


def scan_template_manifest(template_dir: str | Path) -> dict[str, str]:
    """Build a deterministic ``{posix relative path: sha256}`` manifest.

    Every regular file under ``template_dir`` is hashed.  Directory symlinks
    are not descended into (only the template root itself is walked), so a
    template can safely be a symlink to a versioned directory while no file
    outside the selected tree is ever hashed.
    """
    root = Path(template_dir).absolute()
    if not root.is_dir():
        msg = f'Template directory does not exist: {root}'
        raise HookApprovalError(msg)

    manifest: dict[str, str] = {}
    for dirpath, _dirnames, filenames in os.walk(root):
        for filename in filenames:
            file_path = Path(dirpath, filename)
            if not file_path.is_file():
                continue
            relpath = _posix_relpath(file_path, root)
            manifest[relpath] = sha256_file(file_path)
    return dict(sorted(manifest.items()))


def fingerprint_manifest(manifest: dict[str, str]) -> str:
    """Compute a stable fingerprint over a path/hash manifest."""
    canonical = json.dumps(
        dict(sorted(manifest.items())),
        sort_keys=True,
        separators=(',', ':'),
        ensure_ascii=False,
    )
    return hashlib.sha256(canonical.encode('utf-8')).hexdigest()


@dataclass(frozen=True)
class ApprovedHookFile:
    """A single concrete runnable hook file covered by an approval."""

    phase: str
    relpath: str
    path: str
    sha256: str
    size: int

    def to_dict(self) -> dict[str, Any]:
        """Serialize to a JSON-friendly dictionary."""
        return {
            'phase': self.phase,
            'relpath': self.relpath,
            'path': self.path,
            'sha256': self.sha256,
            'size': self.size,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> ApprovedHookFile:
        """Deserialize from a registration dictionary."""
        return cls(
            phase=str(data['phase']),
            relpath=str(data['relpath']),
            path=str(data['path']),
            sha256=str(data['sha256']),
            size=int(data.get('size', 0)),
        )


@dataclass(frozen=True)
class HookApproval:
    """Immutable lock describing the hook set a pre-review approval is based on.

    :param template: Absolute path of the selected template at registration.
    :param template_fingerprint: Fingerprint of the full template tree content.
    :param manifest: ``{relative path: sha256}`` for every template file.
    :param hooks: Approved concrete hook files grouped by phase.  Every locked
        phase is present, possibly with an empty tuple (meaning no hook was
        approved for that phase).
    :param review_ref: Identifier of the internal pre-review registration.
    :param registered_at: ISO-8601 timestamp of registration.
    """

    template: str
    template_fingerprint: str
    manifest: dict[str, str]
    hooks: dict[str, tuple[ApprovedHookFile, ...]]
    review_ref: str | None = None
    registered_at: str | None = None
    schema_version: int = SCHEMA_VERSION

    @property
    def phases(self) -> tuple[str, ...]:
        """Phases covered by this approval in canonical execution order."""
        return tuple(phase for phase in HOOK_PHASES if phase in self.hooks)

    def approved_hooks(self, phase: str) -> tuple[ApprovedHookFile, ...]:
        """Return the approved hook files for ``phase`` (empty tuple if none)."""
        return self.hooks.get(phase, ())

    def to_registration(self) -> dict[str, Any]:
        """Serialize the approval as the pre-review registration document."""
        return {
            'schema_version': self.schema_version,
            'review_ref': self.review_ref,
            'registered_at': self.registered_at,
            'template': self.template,
            'template_fingerprint': self.template_fingerprint,
            'manifest': dict(self.manifest),
            'hooks': {
                phase: [hook.to_dict() for hook in hooks]
                for phase, hooks in self.hooks.items()
            },
        }

    def write_registration(self, registration_path: str | Path) -> Path:
        """Write the registration document as JSON and return its path."""
        registration_path = Path(registration_path)
        registration_path.parent.mkdir(parents=True, exist_ok=True)
        registration_path.write_text(
            json.dumps(self.to_registration(), indent=2, sort_keys=True) + '\n',
            encoding='utf-8',
        )
        return registration_path

    @classmethod
    def from_registration(cls, data: dict[str, Any]) -> HookApproval:
        """Build an approval from a decoded registration document."""
        schema_version = int(data.get('schema_version', SCHEMA_VERSION))
        if schema_version != SCHEMA_VERSION:
            msg = (
                f'Unsupported hook approval schema version {schema_version}; '
                f'expected {SCHEMA_VERSION}.'
            )
            raise HookApprovalError(msg)

        raw_hooks = data.get('hooks', {})
        hooks: dict[str, tuple[ApprovedHookFile, ...]] = {}
        for phase, entries in raw_hooks.items():
            hooks[phase] = tuple(ApprovedHookFile.from_dict(entry) for entry in entries)

        manifest = dict(data.get('manifest', {}))
        fingerprint = str(data.get('template_fingerprint', ''))
        if not fingerprint:
            fingerprint = fingerprint_manifest(manifest)

        return cls(
            template=str(data['template']),
            template_fingerprint=fingerprint,
            manifest=manifest,
            hooks=hooks,
            review_ref=data.get('review_ref'),
            registered_at=data.get('registered_at'),
            schema_version=schema_version,
        )

    @classmethod
    def load_registration(cls, registration_path: str | Path) -> HookApproval:
        """Load an approval from a JSON registration file written by the reviewer."""
        path = Path(registration_path)
        try:
            data = json.loads(path.read_text(encoding='utf-8'))
        except (OSError, json.JSONDecodeError) as exc:
            msg = f'Cannot read hook approval registration {path}: {exc}'
            raise HookApprovalError(msg) from exc
        approval = cls.from_registration(data)
        logger.debug(
            'Loaded hook approval %s for %s (fingerprint %s)',
            approval.review_ref,
            approval.template,
            approval.template_fingerprint[:12],
        )
        return approval


def build_hook_approval(
    template_dir: str | Path,
    *,
    phases: list[str] | None = None,
    review_ref: str | None = None,
    registered_at: str | None = None,
) -> HookApproval:
    """Register the hooks of ``template_dir`` as a locked approval.

    This is the pre-review side of the contract: it records the selected
    template content fingerprint and the concrete runnable hook files for the
    requested phases (all known phases by default).  The returned
    :class:`HookApproval` is what the generation entry point is locked to.
    """
    root = Path(template_dir).absolute()
    if not root.is_dir():
        msg = f'Template directory does not exist: {root}'
        raise HookApprovalError(msg)

    selected_phases = tuple(phases) if phases is not None else HOOK_PHASES
    unknown = [phase for phase in selected_phases if phase not in HOOK_PHASES]
    if unknown:
        msg = (
            f'Unknown hook phase(s): {", ".join(unknown)}; '
            f'known: {", ".join(HOOK_PHASES)}'
        )
        raise HookApprovalError(msg)

    manifest = scan_template_manifest(root)
    fingerprint = fingerprint_manifest(manifest)

    hooks: dict[str, tuple[ApprovedHookFile, ...]] = {}
    for phase in selected_phases:
        scripts = _find_hook(phase, hooks_dir=str(root / 'hooks')) or []
        approved: list[ApprovedHookFile] = []
        for script in scripts:
            script_path = Path(script)
            relpath = _posix_relpath(script_path, root)
            approved.append(
                ApprovedHookFile(
                    phase=phase,
                    relpath=relpath,
                    path=str(script_path.absolute()),
                    sha256=sha256_file(script_path),
                    size=script_path.stat().st_size,
                )
            )
        hooks[phase] = tuple(sorted(approved, key=lambda hook: hook.relpath))

    approval = HookApproval(
        template=str(root),
        template_fingerprint=fingerprint,
        manifest=manifest,
        hooks=hooks,
        review_ref=review_ref,
        registered_at=registered_at
        or datetime.now(timezone.utc).isoformat(timespec='seconds'),
    )
    logger.info(
        'Registered hook approval %s for template %s: %d phase(s), %d hook file(s)',
        review_ref or '<unreferenced>',
        root,
        len(hooks),
        sum(len(entries) for entries in hooks.values()),
    )
    return approval


def coerce_approval(
    hook_approval: HookApproval | str | Path | None,
) -> HookApproval | None:
    """Normalize an approval argument (object or registration path) to an object."""
    if hook_approval is None or isinstance(hook_approval, HookApproval):
        return hook_approval
    if isinstance(hook_approval, str | Path):
        return HookApproval.load_registration(hook_approval)
    msg = (
        'hook_approval must be a HookApproval, a path to a registration JSON '
        f'file, or None; got {type(hook_approval).__name__}'
    )
    raise HookApprovalError(msg)


@dataclass(frozen=True)
class PhaseVerification:
    """Result of a successful :func:`verify_hook_phase` check."""

    approval: HookApproval
    phase: str
    repo_dir: str
    fingerprint: str
    hooks: tuple[ApprovedHookFile, ...]


def verify_hook_phase(
    approval: HookApproval,
    repo_dir: str | Path,
    phase: str,
) -> PhaseVerification:
    """Re-prove that ``repo_dir`` currently matches the approval for ``phase``.

    The full template tree fingerprint must equal the registered one, and the
    phase's discovered hook files must be exactly the approved set with the
    registered hashes.  Raises :class:`HookApprovalMismatch` on any drift so
    the caller can skip hook execution and dispose of the generated directory
    using the normal hook-failure path.
    """
    root = Path(repo_dir).absolute()
    mismatches: list[str] = []

    try:
        current_manifest = scan_template_manifest(root)
    except HookApprovalError as exc:
        message = f'Hook approval verification failed for phase {phase!r}: {exc}'
        raise HookApprovalMismatch(
            message,
            phase=phase,
            approval_ref=approval.review_ref,
            mismatches=(str(exc),),
            expected_fingerprint=approval.template_fingerprint,
        ) from exc

    current_fingerprint = fingerprint_manifest(current_manifest)
    fingerprint_ok = current_fingerprint == approval.template_fingerprint
    if not fingerprint_ok:
        mismatches.append(
            'template content fingerprint changed '
            f'(approved {approval.template_fingerprint[:12]}, '
            f'current {current_fingerprint[:12]})'
        )

    approved_entries = approval.approved_hooks(phase)
    approved_by_rel = {entry.relpath: entry for entry in approved_entries}

    current_scripts = _find_hook(phase, hooks_dir=str(root / 'hooks')) or []
    current_by_rel: dict[str, Path] = {}
    for script in current_scripts:
        script_path = Path(script)
        relpath = _posix_relpath(script_path, root)
        current_by_rel[relpath] = script_path

        approved_entry = approved_by_rel.get(relpath)
        if approved_entry is None:
            mismatches.append(f'unapproved hook file present for {phase}: {relpath}')
            continue
        try:
            current_hash = sha256_file(script_path)
        except OSError as exc:
            mismatches.append(f'cannot hash hook file {relpath}: {exc}')
            continue
        if current_hash != approved_entry.sha256:
            mismatches.append(
                f'approved hook content changed for {phase}: {relpath} '
                f'(approved {approved_entry.sha256[:12]}, current {current_hash[:12]})'
            )

    missing_hooks = [
        f'approved hook file missing for {phase}: {relpath}'
        for relpath in approved_by_rel
        if relpath not in current_by_rel
    ]
    mismatches.extend(missing_hooks)

    if mismatches:
        logger.warning(
            'Hook approval mismatch at phase %s for approval %s: %s',
            phase,
            approval.review_ref,
            '; '.join(mismatches),
        )
        message = (
            'Current template files do not match the approved hook set for '
            f'phase {phase!r}; refusing to run local hooks. '
            f'{len(mismatches)} mismatch(es): ' + '; '.join(mismatches)
        )
        raise HookApprovalMismatch(
            message,
            phase=phase,
            approval_ref=approval.review_ref,
            mismatches=tuple(mismatches),
            expected_fingerprint=approval.template_fingerprint,
            actual_fingerprint=current_fingerprint,
        )

    logger.debug(
        'Hook approval verified for phase %s (%d hook file(s), fingerprint %s)',
        phase,
        len(approved_entries),
        current_fingerprint[:12],
    )
    return PhaseVerification(
        approval=approval,
        phase=phase,
        repo_dir=str(root),
        fingerprint=current_fingerprint,
        hooks=approved_entries,
    )
