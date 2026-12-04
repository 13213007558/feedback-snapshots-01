"""Regression tests for the managed local discovery/loading convention.

These tests build two temporary plugin directories that ship the same
distribution name and the same entry-module name but return distinct
labels, exactly as described in the task's acceptance scenario:

* the dev-tool copy is loaded first through the ordinary entry-point API;
* the approved copy is then discovered through ``ManagedDiscovery`` and
  loaded through the conflict-aware managed loader;
* the selected metadata, the module actually loaded, the explicit conflict
  report and the default behavior (including a fresh subprocess running
  ``acceptance_managed_entry.py``) are all asserted.

The module is self-contained (only stdlib + pytest + this package) so it
runs in a minimal environment prepared from ``.feedback/requirements.txt``.
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

import importlib_metadata as im  # noqa: E402

DIST_NAME = 'demo-plugin'
DIST_VERSION = '1.0.0'
DIST_INFO_DIR = f'demo_plugin-{DIST_VERSION}.dist-info'
GROUP = 'demo.plugins'
ENTRY_NAME = 'demo'
MODULE_NAME = 'demo_plugin'
APPROVED_TAG = 'approved-label'
DEV_TAG = 'dev-tool-label'


def build_plugin_tree(base: Path, tag: str) -> Path:
    """Create ``base`` as one plugin directory with metadata and a label module."""
    base.mkdir(parents=True, exist_ok=True)
    info = base / DIST_INFO_DIR
    info.mkdir(parents=True, exist_ok=True)
    (info / 'METADATA').write_text(
        f'Name: {DIST_NAME}\nVersion: {DIST_VERSION}\n',
        encoding='utf-8',
    )
    (info / 'entry_points.txt').write_text(
        f'[{GROUP}]\n{ENTRY_NAME} = {MODULE_NAME}:label\n',
        encoding='utf-8',
    )
    (base / f'{MODULE_NAME}.py').write_text(
        f'LABEL = {tag!r}\n\n' 'def label():\n' '    return LABEL\n',
        encoding='utf-8',
    )
    return base


@pytest.fixture(autouse=True)
def _isolate_plugin_modules():
    """Drop the shared fixture module names between tests in this process."""
    canonical = sys.modules.pop(MODULE_NAME, None)
    aliases = [
        name
        for name in list(sys.modules)
        if name.startswith('_importlib_metadata_managed_')
    ]
    for name in aliases:
        sys.modules.pop(name, None)
    yield
    sys.modules.pop(MODULE_NAME, None)
    for name in [
        name
        for name in list(sys.modules)
        if name.startswith('_importlib_metadata_managed_')
    ]:
        sys.modules.pop(name, None)
    if canonical is not None:
        sys.modules[MODULE_NAME] = canonical


@pytest.fixture
def two_plugin_dirs(tmp_path: Path):
    approved = build_plugin_tree(tmp_path / 'approved', APPROVED_TAG)
    devtool = build_plugin_tree(tmp_path / 'devtool', DEV_TAG)
    return approved, devtool


def _load_dev_copy_ordinarily(devtool: Path, monkeypatch: pytest.MonkeyPatch):
    """Simulate the development tool having loaded the unapproved copy."""
    monkeypatch.syspath_prepend(str(devtool))
    ep = next(iter(im.entry_points(group=GROUP, name=ENTRY_NAME)))
    label_fn = ep.load()
    assert label_fn() == DEV_TAG
    assert (
        Path(sys.modules[MODULE_NAME].__file__).resolve()
        == (devtool / f'{MODULE_NAME}.py').resolve()
    )
    return ep, label_fn


def test_managed_discovery_is_scoped_to_approved_root(two_plugin_dirs, monkeypatch):
    approved, devtool = two_plugin_dirs
    monkeypatch.syspath_prepend(str(devtool))

    # Default/ambient discovery can see the dev copy because it is on sys.path.
    ambient = list(im.distributions(name=DIST_NAME))
    assert {Path(str(d._path)).parent.resolve() for d in ambient} == {devtool.resolve()}

    # Managed discovery with only the approved root sees exactly the approved dist.
    discovery = im.ManagedDiscovery(approved)
    managed = discovery.distributions()
    assert len(managed) == 1
    selected = managed[0]
    assert selected.metadata['Name'] == DIST_NAME
    assert selected.version == DIST_VERSION
    assert Path(str(selected._path)).parent.resolve() == approved.resolve()

    # The managed entry is bound to that selected distribution.
    ep = discovery.entry(ENTRY_NAME, group=GROUP)
    assert ep.name == ENTRY_NAME and ep.group == GROUP
    assert ep.dist is not None
    assert Path(str(ep.dist._path)).parent.resolve() == approved.resolve()

    # The dev directory is not part of the managed scope even though on sys.path.
    assert all(
        Path(str(d._path)).parent.resolve() != devtool.resolve()
        for d in discovery.distributions()
    )


def test_managed_load_delivers_approved_module_under_conflict(
    two_plugin_dirs, monkeypatch
):
    approved, devtool = two_plugin_dirs
    dev_ep, dev_label_fn = _load_dev_copy_ordinarily(devtool, monkeypatch)

    # The diagnostic sees the collision before any managed load.
    managed_ep = im.ManagedDiscovery(approved).entry(ENTRY_NAME, group=GROUP)
    conflict = im.inspect_entry_conflict(managed_ep)
    assert conflict is not None
    assert conflict.module == MODULE_NAME
    assert (
        Path(conflict.existing_file).resolve()
        == (devtool / f'{MODULE_NAME}.py').resolve()
    )
    assert (
        Path(conflict.selected_file).resolve()
        == (approved / f'{MODULE_NAME}.py').resolve()
    )

    result = im.ManagedDiscovery(approved).load(ENTRY_NAME, group=GROUP)

    # Pillar 1: selected metadata is the approved distribution.
    assert result.distribution.metadata['Name'] == DIST_NAME
    assert result.distribution.version == DIST_VERSION
    assert result.entry_point.dist is result.distribution
    assert result.distribution_root == str(approved.resolve())

    # Pillar 2: the module that actually executed is the approved file.
    assert result.resolution == 'isolated'
    assert result.conflict is not None
    assert result.module_file == str((approved / f'{MODULE_NAME}.py').resolve())
    assert (
        Path(result.loaded_module.__file__).resolve()
        == (approved / f'{MODULE_NAME}.py').resolve()
    )
    assert result.loaded_module_name != MODULE_NAME
    assert result.loaded_module_name in sys.modules
    assert result.value() == APPROVED_TAG
    assert result.invoke() == APPROVED_TAG

    # The conflicting canonical module (the dev tool's copy) is untouched
    # and remains the default for ordinary entry-point loading.
    assert (
        Path(sys.modules[MODULE_NAME].__file__).resolve()
        == (devtool / f'{MODULE_NAME}.py').resolve()
    )
    assert sys.modules[MODULE_NAME].label() == DEV_TAG
    assert dev_label_fn() == DEV_TAG
    assert next(iter(im.entry_points(group=GROUP, name=ENTRY_NAME))).load()() == DEV_TAG

    # The explicit result is JSON-friendly and carries the full provenance.
    payload = result.as_dict()
    json.dumps(payload, ensure_ascii=False)
    assert payload['distribution_name'] == DIST_NAME
    assert payload['conflict']['existing_file'].endswith(f'devtool/{MODULE_NAME}.py')
    assert payload['conflict']['selected_file'].endswith(f'approved/{MODULE_NAME}.py')


def test_conflict_policy_raise_reports_explicit_error(two_plugin_dirs, monkeypatch):
    approved, devtool = two_plugin_dirs
    _load_dev_copy_ordinarily(devtool, monkeypatch)

    with pytest.raises(im.ManagedConflictError) as exc_info:
        im.managed_entry(approved, ENTRY_NAME, group=GROUP, policy='raise')

    conflict = exc_info.value.conflict
    assert isinstance(conflict, im.ModuleConflict)
    assert (
        Path(conflict.existing_file).resolve()
        == (devtool / f'{MODULE_NAME}.py').resolve()
    )
    assert (
        Path(conflict.selected_file).resolve()
        == (approved / f'{MODULE_NAME}.py').resolve()
    )
    # The strict policy must not register the selected module under the canonical name.
    assert (
        Path(sys.modules[MODULE_NAME].__file__).resolve()
        == (devtool / f'{MODULE_NAME}.py').resolve()
    )


def test_conflict_policy_replace_binds_canonical_name(two_plugin_dirs, monkeypatch):
    approved, devtool = two_plugin_dirs
    _load_dev_copy_ordinarily(devtool, monkeypatch)

    result = im.ManagedDiscovery(approved).load(
        ENTRY_NAME, group=GROUP, policy='replace'
    )
    assert result.resolution == 'replaced'
    assert result.conflict is not None
    assert result.value() == APPROVED_TAG
    assert (
        Path(sys.modules[MODULE_NAME].__file__).resolve()
        == (approved / f'{MODULE_NAME}.py').resolve()
    )


def test_direct_load_without_conflict_uses_canonical_name(two_plugin_dirs):
    approved, _devtool = two_plugin_dirs
    # The approved directory is never put on sys.path and nothing is preloaded.
    assert MODULE_NAME not in sys.modules

    result = im.managed_entry([approved], ENTRY_NAME, group=GROUP)
    assert result.resolution == 'direct'
    assert result.conflict is None
    assert result.loaded_module_name == MODULE_NAME
    assert result.value() == APPROVED_TAG
    assert (
        Path(sys.modules[MODULE_NAME].__file__).resolve()
        == (approved / f'{MODULE_NAME}.py').resolve()
    )


def test_managed_discovery_accepts_single_path_and_multiple_roots(two_plugin_dirs):
    approved, devtool = two_plugin_dirs

    single = im.managed_entry_points(approved, group=GROUP, name=ENTRY_NAME)
    assert len(single) == 1

    both = im.managed_entry_points([approved, devtool], group=GROUP, name=ENTRY_NAME)
    assert len(both) == 2
    roots = {Path(str(ep.dist._path)).parent.resolve() for ep in both}
    assert roots == {approved.resolve(), devtool.resolve()}


def test_missing_and_ambiguous_managed_entries_are_explicit(two_plugin_dirs, tmp_path):
    approved, _devtool = two_plugin_dirs
    discovery = im.ManagedDiscovery(approved)

    with pytest.raises(im.ManagedEntryNotFound):
        discovery.entry('does-not-exist', group=GROUP)

    # A root that carries a distribution but no matching entry raises NotFound.
    metadata_only = tmp_path / 'metadata-only'
    info = metadata_only / DIST_INFO_DIR
    info.mkdir(parents=True)
    (info / 'METADATA').write_text(
        f'Name: {DIST_NAME}\nVersion: {DIST_VERSION}\n', encoding='utf-8'
    )
    with pytest.raises(im.ManagedEntryNotFound):
        im.ManagedDiscovery(metadata_only).entry(ENTRY_NAME, group=GROUP)

    # Two approved roots both shipping the same entry name is an ambiguous choice.
    extra = build_plugin_tree(tmp_path / 'extra-approved', 'extra-tag')
    with pytest.raises(im.ManagedCandidateError):
        im.ManagedDiscovery(approved, extra).entry(ENTRY_NAME, group=GROUP)

    with pytest.raises(ValueError):
        im.ManagedDiscovery()
    with pytest.raises(ValueError):
        im.managed_distributions([])


def test_unknown_conflict_policy_is_rejected(two_plugin_dirs):
    approved, _devtool = two_plugin_dirs
    ep = im.ManagedDiscovery(approved).entry(ENTRY_NAME, group=GROUP)
    with pytest.raises(ValueError):
        im.load_managed_entry(ep, policy='rewrite-history')


def test_acceptance_script_passes_end_to_end():
    """Run the task's reproducible acceptance script in a fresh subprocess."""
    script = REPO_ROOT / 'acceptance_managed_entry.py'
    env = {**os.environ, 'PYTHONPATH': str(REPO_ROOT)}
    completed = subprocess.run(
        [sys.executable, '-B', str(script)],
        cwd=str(REPO_ROOT),
        env=env,
        capture_output=True,
        text=True,
        timeout=120,
    )
    assert completed.returncode == 0, completed.stderr
    assert 'ACCEPTANCE PASSED' in completed.stdout
    assert 'fresh default-behavior child exited successfully' in completed.stdout
    assert 'child reported default behavior unchanged' in completed.stdout
    # The nested fresh-interpreter default check must itself have passed.
    assert 'DEFAULT_BEHAVIOR_OK' in completed.stdout
    assert 'approved-label' in completed.stdout
    assert 'dev-tool-label' in completed.stdout


def test_default_only_child_mode_checks_stock_behavior(two_plugin_dirs):
    approved, devtool = two_plugin_dirs
    script = REPO_ROOT / 'acceptance_managed_entry.py'
    env = {**os.environ, 'PYTHONPATH': str(REPO_ROOT)}
    completed = subprocess.run(
        [
            sys.executable,
            '-B',
            str(script),
            '--default-only',
            str(devtool),
            str(approved),
        ],
        cwd=str(REPO_ROOT),
        env=env,
        capture_output=True,
        text=True,
        timeout=60,
    )
    assert completed.returncode == 0, completed.stderr
    assert 'DEFAULT_BEHAVIOR_OK' in completed.stdout
    assert f"label='{DEV_TAG}'" in completed.stdout
    assert 'approved managed root is absent from default discovery' in completed.stdout
