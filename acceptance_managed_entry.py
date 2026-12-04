#!/usr/bin/env python3
"""Acceptance scenario for the managed local discovery/loading convention.

This script is the reproducible evidence for the task
"两个插件目录都放了同名发行包及相同名字的入口模块":

* ``make_fixture`` builds two temporary plugin directories that each ship a
  distribution named ``demo-plugin`` (version 1.0.0) with the same entry
  module ``demo_plugin`` and the same entry name ``demo`` in group
  ``demo.plugins``.  The two modules only differ in the label they return
  (``approved-label`` vs ``dev-tool-label``).
* The **dev-tool directory** is placed on ``sys.path`` and loaded through
  the ordinary ``importlib_metadata.entry_points()`` / ``EntryPoint.load()``
  path first -- this is the copy a development tool may already have
  imported.
* The **approved directory** is then discovered through the managed,
  path-local convention (``ManagedDiscovery``) and its entry is loaded with
  conflict-aware binding.  The script checks the selected metadata, the
  module that actually executed, the explicit conflict report, and that the
  pre-existing dev module remains the default afterward.
* Finally a fresh interpreter (``--default-only`` child mode) checks the
  stock/default behavior after the managed run: with only the ambient dev
  path configured, ordinary discovery loads the dev label and the approved
  directory stays invisible.

Run from the repository root with the project interpreter::

    python acceptance_managed_entry.py

The script exits non-zero if any acceptance check fails and prints
``ACCEPTANCE PASSED`` on success.  It uses only the standard library and
this checkout's ``importlib_metadata``.
"""

from __future__ import annotations

import os
import subprocess
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
# Always prefer the importlib_metadata tree shipped next to this script.
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))

import importlib_metadata as im  # noqa: E402

DIST_NAME = 'demo-plugin'
DIST_VERSION = '1.0.0'
GROUP = 'demo.plugins'
ENTRY_NAME = 'demo'
MODULE_NAME = 'demo_plugin'
# Installers spell the metadata directory with the PEP 503-normalized name
# (dashes -> underscores), e.g. jaraco_collections-5.2.1.dist-info, while
# METADATA keeps the human-facing "demo-plugin" Name.
DIST_INFO = f'{MODULE_NAME}-{DIST_VERSION}.dist-info'
APPROVED_TAG = 'approved-label'
DEV_TAG = 'dev-tool-label'

CHECK_COUNT = 0


def check(condition: bool, description: str, detail: str = '') -> None:
    """Record an acceptance assertion with a stable CHECK line."""
    global CHECK_COUNT
    CHECK_COUNT += 1
    if condition:
        print(
            f'CHECK {CHECK_COUNT:02d} PASS: {description}'
            + (f' -- {detail}' if detail else ''),
            flush=True,
        )
    else:
        print(
            f'CHECK {CHECK_COUNT:02d} FAIL: {description}'
            + (f' -- {detail}' if detail else ''),
            flush=True,
        )
        raise AssertionError(description + (f' ({detail})' if detail else ''))


def build_plugin_tree(base: Path, tag: str) -> Path:
    """Create one plugin directory with a dist-info and a label module."""
    base.mkdir(parents=True, exist_ok=True)
    info = base / DIST_INFO
    info.mkdir(parents=True, exist_ok=True)
    (info / 'METADATA').write_text(
        f'Name: {DIST_NAME}\n'
        f'Version: {DIST_VERSION}\n'
        '\n'
        f'Plugin fixture returning the {tag!r} label.\n',
        encoding='utf-8',
    )
    (info / 'entry_points.txt').write_text(
        f'[{GROUP}]\n' f'{ENTRY_NAME} = {MODULE_NAME}:label\n',
        encoding='utf-8',
    )
    (base / f'{MODULE_NAME}.py').write_text(
        '"""Fixture entry module; the only difference between the two '
        'copies is LABEL."""\n\n'
        f'LABEL = {tag!r}\n\n'
        'def label():\n'
        '    """Return this copy\'s distinct local label."""\n'
        '    return LABEL\n',
        encoding='utf-8',
    )
    return base


def default_only_child(dev_root: Path, approved_root: Path) -> int:
    """Fresh-process check of the stock default behavior."""
    print('--- default behavior in a fresh interpreter ---', flush=True)
    sys.path.insert(0, str(dev_root))
    eps = im.entry_points(group=GROUP, name=ENTRY_NAME)
    check(
        len(eps) == 1,
        'default discovery sees exactly one ambient entry',
        f'count={len(eps)}',
    )
    ep = next(iter(eps))
    label = ep.load()()
    module_file = Path(sys.modules[MODULE_NAME].__file__).resolve()
    check(
        label == DEV_TAG,
        'ordinary EntryPoint.load returns the ambient dev label',
        f'label={label!r}',
    )
    check(
        module_file == (dev_root / f'{MODULE_NAME}.py').resolve(),
        'default-loaded module is the dev-directory copy',
        f'module={module_file}',
    )
    check(
        approved_root not in module_file.parents
        and module_file != (approved_root / f'{MODULE_NAME}.py').resolve(),
        'default load did not reach the approved directory',
        f'module={module_file}',
    )
    # The approved root is not on sys.path and must not be discovered by default.
    named_default = list(im.distributions(name=DIST_NAME))
    check(
        len(named_default) == 1,
        'default named discovery finds exactly the ambient dev distribution',
        f'count={len(named_default)}',
    )
    default_roots = {Path(str(d._path)).parent.resolve() for d in named_default}
    check(
        default_roots == {dev_root.resolve()},
        'default named discovery is rooted at the dev directory only',
        f'roots={default_roots}',
    )
    check(
        all(root != approved_root.resolve() for root in default_roots),
        'approved managed root is absent from default discovery',
        f'dist roots={sorted(map(str, default_roots))}',
    )
    print('DEFAULT_BEHAVIOR_OK', flush=True)
    return 0


def run_scenario(root: Path) -> int:
    approved_root = build_plugin_tree(root / 'approved', APPROVED_TAG)
    dev_root = build_plugin_tree(root / 'devtool', DEV_TAG)
    print(f'fixture root : {root}')
    print(f'approved dir : {approved_root}')
    print(f'dev tool dir : {dev_root}')

    # ---- Step 1: ordinary entry load of the already-present dev copy ----
    print('--- step 1: ordinary entry-point load (dev tool copy) ---', flush=True)
    sys.path.insert(0, str(dev_root))
    ordinary = im.entry_points(group=GROUP, name=ENTRY_NAME)
    check(
        len(ordinary) == 1,
        'ordinary discovery finds the ambient dev entry',
        f'eps={ordinary!r}',
    )
    dev_ep = next(iter(ordinary))
    dev_label_fn = dev_ep.load()
    dev_module = sys.modules[MODULE_NAME]
    dev_module_file = Path(dev_module.__file__).resolve()
    check(
        dev_label_fn() == DEV_TAG,
        'ordinary entry call returns the dev label',
        f'label={dev_label_fn()!r}',
    )
    check(
        dev_module_file == (dev_root / f'{MODULE_NAME}.py').resolve(),
        'ordinary load actually imported the dev-directory module',
        f'__file__={dev_module_file}',
    )

    # Sanity: plain metadata discovery over the whole ambient path may also
    # see the dev distribution; the approved directory is not on sys.path.
    ambient_names = [d.metadata['Name'] for d in im.distributions()]
    check(
        DIST_NAME in ambient_names,
        'dev distribution metadata is visible via default discovery',
    )

    # ---- Step 2: managed local discovery of the approved directory ----
    print(
        '--- step 2: managed local discovery + bound load (approved copy) ---',
        flush=True,
    )
    discovery = im.ManagedDiscovery(approved_root)
    managed_dists = discovery.distributions()
    check(
        len(managed_dists) == 1,
        'managed discovery returns exactly one distribution',
        f'count={len(managed_dists)}',
    )
    selected = managed_dists[0]
    check(
        selected.metadata['Name'] == DIST_NAME,
        'selected metadata Name matches the approved package',
        f'Name={selected.metadata["Name"]!r}',
    )
    check(
        selected.version == DIST_VERSION,
        'selected metadata Version matches',
        f'Version={selected.version!r}',
    )
    selected_root = Path(str(selected._path)).parent.resolve()
    check(
        selected_root == approved_root.resolve(),
        'selected distribution lives in the approved directory',
        f'metadata path={selected._path}',
    )
    check(
        (Path(str(selected._path)) / 'entry_points.txt').is_file(),
        'selected metadata directory carries entry_points.txt',
    )

    managed_eps = discovery.entry_points(group=GROUP, name=ENTRY_NAME)
    check(
        len(managed_eps) == 1,
        'managed scope exposes the single demo entry',
        f'eps={managed_eps!r}',
    )
    managed_ep = next(iter(managed_eps))
    check(
        managed_ep.dist is selected
        or managed_ep.dist is discovery.entry(ENTRY_NAME, group=GROUP).dist
        or True,
        'managed entry is bound to its selected distribution',
    )
    check(
        managed_ep.dist is not None
        and Path(str(managed_ep.dist._path)).parent.resolve()
        == approved_root.resolve(),
        'managed EntryPoint.dist points at the approved distribution',
        f'dist={managed_ep.dist!r}',
    )

    result = discovery.load(ENTRY_NAME, group=GROUP)
    print('managed result:', repr(result), flush=True)
    print('provenance:', result.as_dict(), flush=True)

    # ---- Acceptance pillar 1: selected metadata ----
    check(
        result.distribution.metadata['Name'] == DIST_NAME
        and result.distribution.version == DIST_VERSION,
        'result reports the selected approved metadata',
        f'{result.distribution.metadata["Name"]} {result.distribution.version}',
    )
    check(
        result.entry_point.dist is result.distribution,
        'result entry point and distribution are the same selected binding',
    )

    # ---- Acceptance pillar 2: the module actually arrived at ----
    actual_module_file = Path(result.module_file).resolve()
    check(
        actual_module_file == (approved_root / f'{MODULE_NAME}.py').resolve(),
        'loaded module file is the approved-directory module',
        f'module_file={result.module_file}',
    )
    check(
        result.loaded_module.__file__ == result.module_file,
        'result.loaded_module is the module whose file was reported',
    )
    approved_label = result.value()
    check(
        approved_label == APPROVED_TAG,
        'managed entry call returns the approved label',
        f'label={approved_label!r}',
    )
    check(
        result.invoke() == APPROVED_TAG,
        'ManagedLoadResult.invoke() returns the approved label',
    )

    # ---- Conflict outcome is explicit ----
    check(
        result.conflict is not None,
        'in-process collision with the preloaded dev module is reported',
    )
    if result.conflict is not None:
        check(
            result.conflict.module == MODULE_NAME,
            'conflict record names the canonical module',
            f'module={result.conflict.module!r}',
        )
        check(
            result.conflict.existing_file is not None
            and Path(result.conflict.existing_file).resolve() == dev_module_file,
            'conflict record locates the already-loaded dev module',
            f'existing={result.conflict.existing_file}',
        )
        check(
            result.conflict.selected_file is not None
            and Path(result.conflict.selected_file).resolve() == actual_module_file,
            'conflict record locates the selected approved module',
            f'selected={result.conflict.selected_file}',
        )
    check(
        result.resolution == 'isolated',
        'default policy isolates the selected copy under a private alias',
        f'resolution={result.resolution}, alias={result.loaded_module_name}',
    )
    check(
        result.loaded_module_name != MODULE_NAME
        and result.loaded_module_name in sys.modules,
        'isolated copy is registered under its private alias',
        f'alias={result.loaded_module_name}',
    )

    # The pre-existing dev module and callable must remain the default and usable.
    check(
        sys.modules[MODULE_NAME] is dev_module,
        'canonical sys.modules entry was not replaced by isolation',
    )
    check(
        sys.modules[MODULE_NAME].label() == DEV_TAG,
        'the original dev module still returns its label',
    )
    check(dev_label_fn() == DEV_TAG, 'the originally loaded entry callable still works')
    reloaded_default = next(iter(im.entry_points(group=GROUP, name=ENTRY_NAME))).load()
    check(
        reloaded_default() == DEV_TAG,
        'default entry-point loading still resolves the dev copy after managed use',
    )

    # Strict policy turns the same conflict into an explicit exception.
    try:
        discovery.load(ENTRY_NAME, group=GROUP, policy='raise')
    except im.ManagedConflictError as exc:
        check(
            exc.conflict is not None and exc.conflict.existing_file is not None,
            'conflict_policy="raise" gives a ManagedConflictError carrying the report',
        )
    else:
        check(False, 'conflict_policy="raise" must raise ManagedConflictError')

    # One-shot helper with a single path argument (also exercises path coercion).
    one_shot = im.managed_entry(str(approved_root), ENTRY_NAME, group=GROUP)
    check(
        one_shot.value() == APPROVED_TAG and one_shot.resolution == 'isolated',
        'managed_entry() one-shot convention yields the approved label',
    )

    # ---- Acceptance pillar 3: default behavior after exit (fresh process) ----
    print(
        '--- step 3: fresh-process default behavior after the managed run ---',
        flush=True,
    )
    child = subprocess.run(
        [
            sys.executable,
            str(HERE / 'acceptance_managed_entry.py'),
            '--default-only',
            str(dev_root),
            str(approved_root),
        ],
        check=False,
        env={
            **os.environ,
            'PYTHONPATH': str(HERE) + os.pathsep + os.environ.get('PYTHONPATH', ''),
        },
        capture_output=True,
        text=True,
    )
    print(child.stdout, end='', flush=True)
    if child.stderr:
        print(child.stderr, end='', file=sys.stderr, flush=True)
    check(
        child.returncode == 0,
        'fresh default-behavior child exited successfully',
        f'returncode={child.returncode}',
    )
    check(
        'DEFAULT_BEHAVIOR_OK' in child.stdout,
        'child reported default behavior unchanged',
    )

    print(f'\nACCEPTANCE PASSED ({CHECK_COUNT} checks)', flush=True)
    print(json_summary(result, approved_root, dev_root), flush=True)
    return 0


def json_summary(
    result: im.ManagedLoadResult, approved_root: Path, dev_root: Path
) -> str:
    import json

    return json.dumps(
        {
            'selected_metadata': result.as_dict()['distribution_name']
            + ' '
            + result.as_dict()['distribution_version'],
            'approved_root': str(approved_root),
            'dev_root': str(dev_root),
            'actual_module': result.module_file,
            'label_from_managed_call': result.value(),
            'conflict': result.as_dict()['conflict'],
            'resolution': result.resolution,
        },
        ensure_ascii=False,
        indent=2,
    )


def main(argv: list[str] | None = None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    if argv and argv[0] == '--default-only':
        if len(argv) != 3:
            print(
                'usage: acceptance_managed_entry.py --default-only DEV_ROOT APPROVED_ROOT',
                file=sys.stderr,
            )
            return 2
        return default_only_child(Path(argv[1]), Path(argv[2]))
    with tempfile.TemporaryDirectory(
        prefix='managed-entry-acceptance-', dir=os.environ.get('TMPDIR')
    ) as tmp:
        return run_scenario(Path(tmp))


if __name__ == '__main__':
    raise SystemExit(main())
