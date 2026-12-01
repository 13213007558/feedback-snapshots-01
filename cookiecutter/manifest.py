"""Provenance manifests and integrity checks for generated projects."""

from __future__ import annotations

import hashlib
import json
import logging
import os
import posixpath
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from cookiecutter import __version__
from cookiecutter.exceptions import (
    IncompleteOutputException,
    OutputPathCollisionException,
    UnsafeOutputPathException,
)

logger = logging.getLogger(__name__)

MANIFEST_SCHEMA_VERSION = 1
MANIFEST_INTERNAL_NAME = ".cookiecutter-manifest.json"

ACTION_RENDER = 'render'
ACTION_COPY = 'copy'
ACTION_PRESERVED = 'preserved'
ACTION_HOOK = 'hook'

STATE_STAGED = 'staged'
STATE_PUBLISHED = 'published'

STATUS_STAGED = 'staged'
STATUS_PUBLISHED = 'published'
STATUS_FAILED = 'failed'

EXISTING_OUTPUT = 'existing-output'


def _parent_paths(path: str) -> list[str]:
    parts = path.split('/')
    return ['/'.join(parts[:index]) for index in range(1, len(parts))]


def normalize_relative_path(path: str) -> str:
    """Return a safe, POSIX-style path relative to the project root.

    Empty components and a leading ``./`` are removed. Paths that escape the
    project root are rejected instead of being written outside it.
    """
    value = str(path).replace('\\', '/')
    if value.startswith('/') or (len(value) > 1 and value[1] == ':'):
        msg = f'Output path must be relative: {path}'
        raise UnsafeOutputPathException(msg)

    normalized = posixpath.normpath(value)
    if normalized in ('', '.'):
        msg = f'Output path is empty: {path}'
        raise UnsafeOutputPathException(msg)
    if normalized == '..' or normalized.startswith('../'):
        msg = f'Output path escapes the project directory: {path}'
        raise UnsafeOutputPathException(msg)
    return normalized


def sha256_file(path: Path | str) -> str:
    """Return the SHA-256 digest of a file's bytes."""
    digest = hashlib.sha256()
    with Path(path).open('rb') as file_handle:
        for chunk in iter(lambda: file_handle.read(1024 * 1024), b''):
            digest.update(chunk)
    return digest.hexdigest()


@dataclass
class ManifestEntry:
    """One final file and the template item that produced it."""

    path: str
    action: str
    source: str | None = None
    source_absolute: str | None = None
    source_template_path: str | None = None
    source_sha256: str | None = None
    sha256: str | None = None
    size: int | None = None
    state: str = STATE_STAGED
    copy_kind: str | None = None
    renamed: bool = False
    details: dict[str, Any] = field(default_factory=dict)

    def as_dict(self) -> dict[str, Any]:
        """Serialize this entry as a JSON-compatible dictionary."""
        data: dict[str, Any] = {
            'path': self.path,
            'destination': self.path,
            'output': self.path,
            'action': self.action,
            'transformation': self.action,
            'source': self.source,
            'source_absolute': self.source_absolute,
            'source_template_path': self.source_template_path,
            'source_sha256': self.source_sha256,
            'sha256': self.sha256,
            'size': self.size,
            'state': self.state,
            'published': self.state == STATE_PUBLISHED,
            'renamed': self.renamed,
        }
        if self.copy_kind is not None:
            data['copy_kind'] = self.copy_kind
        if self.details:
            data['details'] = self.details
        return data


@dataclass
class Manifest:
    """A release-stage inventory of generated files."""

    status: str
    project_name: str
    project_dir: str
    staging_dir: str | None
    template_dir: str
    repo_dir: str
    entries: list[ManifestEntry]
    publishable: bool = False
    error: str | None = None
    conflicts: list[dict[str, str]] = field(default_factory=list)

    def as_dict(self) -> dict[str, Any]:
        """Serialize the manifest as a JSON-compatible dictionary."""
        files = [entry.as_dict() for entry in self.entries]
        published_files = [
            entry.path for entry in self.entries if entry.state == STATE_PUBLISHED
        ]
        staged_files = [
            entry.path for entry in self.entries if entry.state == STATE_STAGED
        ]
        counts = {
            'total': len(files),
            'rendered': sum(1 for item in files if item['action'] == ACTION_RENDER),
            'copied': sum(1 for item in files if item['action'] == ACTION_COPY),
            'preserved': sum(
                1 for item in files if item['action'] == ACTION_PRESERVED
            ),
            'hook': sum(1 for item in files if item['action'] == ACTION_HOOK),
        }
        return {
            'schema_version': MANIFEST_SCHEMA_VERSION,
            'tool': 'cookiecutter',
            'cookiecutter_version': __version__,
            'status': self.status,
            'publishable': self.publishable,
            'complete': self.publishable,
            'release_ready': self.publishable,
            'staged': not self.publishable,
            'published': self.status == STATUS_PUBLISHED,
            'project_name': self.project_name,
            'project_dir': self.project_dir,
            'published_path': self.project_dir,
            'staging_dir': self.staging_dir,
            'template_dir': self.template_dir,
            'repo_dir': self.repo_dir,
            'counts': counts,
            'files': files,
            'entries': files,
            'staged_files': staged_files,
            'published_files': published_files,
            'error': self.error,
            'conflicts': self.conflicts,
            'sources': source_summary(self),
        }


def write_manifest(manifest_path: Path | str, manifest: Manifest) -> None:
    """Atomically write a manifest to disk."""
    destination = Path(manifest_path)
    destination.parent.mkdir(parents=True, exist_ok=True)
    temporary = destination.with_name(f'.{destination.name}.tmp')
    temporary.write_text(
        json.dumps(manifest.as_dict(), indent=2, sort_keys=False) + '\n',
        encoding='utf-8',
    )
    os.replace(temporary, destination)


def load_manifest(manifest_path: Path | str) -> dict[str, Any]:
    """Load a manifest from disk."""
    with Path(manifest_path).open(encoding='utf-8') as file_handle:
        data: dict[str, Any] = json.load(file_handle)
    return data


def render_report(
    manifest_path: Path | str, project_dir: Path | str | None = None
) -> str:
    """Render a human-readable inventory of sources and final files.

    The report says whether the manifest describes a release-ready output and
    lists the final file produced by each source. When ``project_dir`` is
    given, verification runs against that tree.
    """
    data = load_manifest(manifest_path)
    root = Path(project_dir) if project_dir is not None else None
    errors = _manifest_errors(data, root)
    state = 'PUBLISHABLE' if not errors else 'NOT PUBLISHABLE'
    lines = [
        f"Release manifest: {manifest_path}",
        f"Status: {data.get('status')} ({state})",
        f"Project: {data.get('project_dir')}",
        f"Published files: {len(data.get('published_files') or [])}",
        f"Staged files: {len(data.get('staged_files') or [])}",
    ]
    if data.get('error'):
        lines.append(f"Error: {data['error']}")
    for conflict in data.get('conflicts') or []:
        lines.append(
            "Conflict at "
            f"{conflict['path']}: "
            f"{conflict['existing_source']} vs {conflict['incoming_source']}"
        )
    if errors:
        lines.extend(f"Problem: {error}" for error in errors)
    lines.append('')
    lines.append('Sources -> final files')
    for group in data.get('sources') or []:
        outputs = ', '.join(group['outputs']) or '(none)'
        lines.append(f"- [{group['action']}] {group['source']} -> {outputs}")
    return '\n'.join(lines) + '\n'


def _manifest_errors(
    data: dict[str, Any],
    project_dir: Path | None = None,
) -> list[str]:
    errors: list[str] = []
    if data.get('status') != STATUS_PUBLISHED or not data.get('publishable'):
        # A staged or failed manifest is never a release artifact; its files
        # are expected to live in staging, not at the published project path.
        return ['Manifest is not published or not marked publishable']

    root = project_dir
    if root is None:
        root = Path(str(data.get('project_dir', '')))
    files = data.get('files') or []
    if not isinstance(files, list):
        return [*errors, 'Manifest files must be a list']

    listed: set[str] = set()
    for raw_entry in files:
        if not isinstance(raw_entry, dict):
            errors.append('Manifest contains a non-object file entry')
            continue
        try:
            relative = normalize_relative_path(str(raw_entry.get('path', '')))
        except UnsafeOutputPathException as error:
            errors.append(str(error))
            continue
        listed.add(relative)
        output = root / relative
        if not output.is_file():
            errors.append(f"Missing generated file: '{relative}'")
            continue
        expected_hash = raw_entry.get('sha256')
        actual_hash = sha256_file(output)
        if expected_hash and expected_hash != actual_hash:
            errors.append(f"Content hash mismatch for '{relative}'")
            continue
        if raw_entry.get('action') == ACTION_COPY:
            source_absolute = raw_entry.get('source_absolute')
            if source_absolute and Path(str(source_absolute)).is_file():
                if sha256_file(str(source_absolute)) != actual_hash:
                    errors.append(
                        f"Copied file '{relative}' does not match its source"
                    )

    if root.is_dir():
        for root_path, _dirs, files_on_disk in os.walk(root):
            for file_name in files_on_disk:
                relative = Path(root_path, file_name).relative_to(root).as_posix()
                if relative not in listed and relative != MANIFEST_INTERNAL_NAME:
                    errors.append(f"Unlisted generated file: '{relative}'")
    return errors


def verify_manifest(
    manifest_path: Path | str, project_dir: Path | str | None = None
) -> bool:
    """Return whether a manifest describes a complete, published tree.

    Every listed file must exist with the recorded hash. Copied files must
    still match their source. When ``project_dir`` is supplied (or can be
    inferred), every file under it must also be listed.
    """
    data = load_manifest(manifest_path)
    root = Path(project_dir) if project_dir is not None else None
    errors = _manifest_errors(data, root)
    if errors:
        logger.debug('Manifest verification failed: %s', errors)
        return False
    return True


def assert_publishable(
    manifest_path: Path | str, project_dir: Path | str | None = None
) -> None:
    """Raise when a manifest does not describe a complete published tree."""
    data = load_manifest(manifest_path)
    root = Path(project_dir) if project_dir is not None else None
    errors = _manifest_errors(data, root)
    if errors:
        msg = '; '.join(errors)
        raise IncompleteOutputException(msg)


class ManifestBuilder:
    """Collect provenance while a project tree is written to staging."""

    def __init__(
        self,
        *,
        project_name: str,
        project_dir: Path | str,
        staging_dir: Path | str | None,
        template_dir: Path | str,
        repo_dir: Path | str,
    ) -> None:
        self.project_name = project_name
        self.project_dir = str(project_dir)
        self.staging_dir = str(staging_dir) if staging_dir is not None else None
        self.template_dir = str(template_dir)
        self.repo_dir = str(repo_dir)
        self.entries: dict[str, ManifestEntry] = {}
        self.conflicts: list[dict[str, str]] = []
        self._sources: dict[str, str] = {}

    def claim(self, path: str, source: str) -> str:
        """Reserve an output file path for a template item.

        Two different template items may not own the same final path. The
        claim is made before writing so a collision cannot leave one source's
        content silently replacing another's.
        """
        relative = normalize_relative_path(path)
        previous = self._sources.get(relative)
        if previous is not None and previous != source:
            self._register_conflict(relative, previous, source)
        for parent in _parent_paths(relative):
            parent_source = self._sources.get(parent)
            if parent_source is None:
                continue
            if source.startswith(f'{parent_source.rstrip("/")}/'):
                continue
            try:
                is_within = normalize_relative_path(source).startswith(
                    f'{parent_source.rstrip("/")}/'
                )
            except UnsafeOutputPathException:
                is_within = False
            if not is_within and Path(source).is_absolute():
                # An absolute source is a template file; a relative parent
                # source is a directory item that contains it.
                continue
            self._register_conflict(parent, parent_source, source)
        self._sources[relative] = source
        return relative

    def claim_dir(self, path: str, source: str) -> str:
        """Reserve a directory path for a template directory item."""
        relative = normalize_relative_path(path)
        previous = self._sources.get(relative)
        if previous is not None and previous != source:
            self._register_conflict(relative, previous, source)
        prefix = f'{relative}/'
        for known, known_source in self._sources.items():
            if known.startswith(prefix) and not known_source.startswith(
                f'{source.rstrip("/")}/'
            ):
                self._register_conflict(known, known_source, source)
        self._sources[relative] = source
        return relative

    def _register_dir_source(self, relative: str, source: str) -> None:
        self._sources[relative] = source

    def _register_conflict(
        self, path: str, existing_source: str, incoming_source: str
    ) -> None:
        self.conflicts.append(
            {
                'path': path,
                'existing_source': existing_source,
                'incoming_source': incoming_source,
            },
        )
        raise OutputPathCollisionException(path, existing_source, incoming_source)

    def record(
        self,
        path: str,
        *,
        action: str,
        source: str,
        source_absolute: str | None,
        source_template_path: str | None,
        source_sha256: str | None,
        copy_kind: str | None = None,
    ) -> ManifestEntry:
        """Record a file produced from a template item."""
        relative = self.claim(path, source)
        entry = ManifestEntry(
            path=relative,
            action=action,
            source=source,
            source_absolute=source_absolute,
            source_template_path=source_template_path,
            source_sha256=source_sha256,
            copy_kind=copy_kind,
            renamed=bool(source_template_path and source_template_path != relative),
            details={'origin': 'template'},
        )
        self.entries[relative] = entry
        return entry

    def record_copied_dir(
        self,
        path: str,
        *,
        source: str,
        source_absolute: str,
    ) -> list[str]:
        """Record every file in a directory copied without rendering."""
        prefix = source.rstrip('/')
        self._register_dir_source(normalize_relative_path(path), prefix)
        relative = self.claim_dir(path, source)
        source_root = Path(source_absolute)
        recorded: list[str] = []
        for source_file in sorted(source_root.rglob('*')):
            if not source_file.is_file():
                continue
            inner = source_file.relative_to(source_root).as_posix()
            output_relative = normalize_relative_path(f'{relative}/{inner}')
            file_source = f'{source.rstrip("/")}/{inner}'
            self.record(
                output_relative,
                action=ACTION_COPY,
                source=file_source,
                source_absolute=str(source_file),
                source_template_path=file_source,
                source_sha256=sha256_file(source_file),
                copy_kind='file',
            )
            recorded.append(output_relative)
        return recorded

    def record_preserved(self, path: str, *, source_absolute: str) -> ManifestEntry:
        """Record a file carried over from a pre-existing output directory."""
        relative = normalize_relative_path(path)
        entry = ManifestEntry(
            path=relative,
            action=ACTION_PRESERVED,
            source=EXISTING_OUTPUT,
            source_absolute=source_absolute,
            details={'origin': 'existing'},
        )
        self.entries[relative] = entry
        return entry

    def record_preserved_tree(self, root: Path | str) -> list[str]:
        """Record every file in a pre-existing output tree.

        Only file paths are reserved; directory names alone are not output
        paths and must not block a rendered directory from reusing them.
        """
        tree = Path(root)
        recorded: list[str] = []
        for root_path, _dirs, files in os.walk(tree):
            for file_name in files:
                path = Path(root_path, file_name)
                relative = path.relative_to(tree).as_posix()
                self.record_preserved(relative, source_absolute=str(path))
                recorded.append(relative)
        return recorded

    def record_hook_file(self, path: str, *, hook_name: str) -> ManifestEntry:
        """Record a file created or changed by a hook."""
        relative = normalize_relative_path(path)
        entry = self.entries.get(relative)
        if entry is None:
            self.claim(relative, f'hooks/{hook_name}')
            entry = ManifestEntry(
                path=relative,
                action=ACTION_HOOK,
                source=f'hooks/{hook_name}',
                source_absolute=None,
                source_template_path=None,
                source_sha256=None,
                details={'origin': 'hook', 'hook': hook_name},
            )
            self.entries[relative] = entry
        else:
            entry.details['modified_by'] = hook_name
            if entry.action in (ACTION_PRESERVED, ACTION_HOOK):
                entry.action = ACTION_HOOK
                entry.source = f'hooks/{hook_name}'
                entry.details['origin'] = 'hook'
            else:
                # A hook changed template output; keep the template source
                # visible and note the hook that modified it.
                entry.details['origin'] = 'template+hook'
        return entry

    def reconcile_hook(self, hook_name: str) -> list[str]:
        """Record files a hook created or changed in the staged tree."""
        root = Path(self.staging_dir or self.project_dir)
        if not root.is_dir():
            return []
        changed: list[str] = []
        for root_path, _dirs, files in os.walk(root):
            for file_name in files:
                output = Path(root_path, file_name)
                relative = normalize_relative_path(
                    output.relative_to(root).as_posix()
                )
                entry = self.entries.get(relative)
                digest = sha256_file(output)
                if entry is None:
                    entry = self.record_hook_file(relative, hook_name=hook_name)
                    entry.sha256 = digest
                    entry.size = output.stat().st_size
                    changed.append(relative)
                elif entry.sha256 is not None and entry.sha256 != digest:
                    self.record_hook_file(relative, hook_name=hook_name)
                    entry.details.setdefault('hook_modified', []).append(hook_name)
                    entry.sha256 = digest
                    entry.size = output.stat().st_size
                    changed.append(relative)
        return changed

    def forget_missing(self) -> list[str]:
        """Drop entries whose files no longer exist and return their paths."""
        missing: list[str] = []
        root = Path(self.staging_dir or self.project_dir)
        for relative in list(self.entries):
            if not (root / relative).is_file():
                missing.append(relative)
                del self.entries[relative]
        return missing

    def refresh(self) -> None:
        """Update size and SHA-256 for every recorded file."""
        root = Path(self.staging_dir or self.project_dir)
        for relative, entry in self.entries.items():
            output = root / relative
            if output.is_file():
                entry.size = output.stat().st_size
                entry.sha256 = sha256_file(output)

    def set_state(self, state: str) -> None:
        """Set the lifecycle state on every entry."""
        for entry in self.entries.values():
            entry.state = state

    def build(
        self,
        status: str,
        *,
        publishable: bool,
        error: str | None = None,
    ) -> Manifest:
        """Create an immutable manifest snapshot."""
        return Manifest(
            status=status,
            project_name=self.project_name,
            project_dir=self.project_dir,
            staging_dir=self.staging_dir,
            template_dir=self.template_dir,
            repo_dir=self.repo_dir,
            entries=list(self.entries.values()),
            publishable=publishable,
            error=error,
            conflicts=list(self.conflicts),
        )


def tree_errors(manifest: Manifest, root: Path | str) -> list[str]:
    """Return inconsistencies between a manifest and a tree on disk."""
    data = manifest.as_dict()
    data['status'] = STATUS_PUBLISHED
    data['publishable'] = True
    data['project_dir'] = str(root)
    return _manifest_errors(data, Path(root))


def source_summary(manifest: Manifest) -> list[dict[str, Any]]:
    """Group final files by the template or hook source that produced them."""
    groups: dict[tuple[str, str], list[str]] = {}
    for entry in manifest.entries:
        key = (str(entry.source), entry.action)
        groups.setdefault(key, []).append(entry.path)
    return [
        {'source': source, 'action': action, 'outputs': sorted(outputs)}
        for (source, action), outputs in sorted(groups.items())
    ]
