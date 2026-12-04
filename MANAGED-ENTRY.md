# Managed local discovery and loading for `importlib_metadata`

This delivery implements the task convention described by the prompt:
two plugin directories ship the same distribution name and the same entry
module name; only one directory is approved (the **managed root**), while a
development tool may already have imported the other copy. Metadata
discovery alone cannot fix that -- `EntryPoint.load()` resolves the module
through `sys.modules`/`sys.path` and can still execute the preloaded copy.
The new convention adds path-local discovery **and** distribution-bound,
conflict-aware loading, with an explicit result for every collision.

## Implementation

- `importlib_metadata/managed.py` -- the convention (re-exported from
  `importlib_metadata` and documented in `docs/managed.rst` /
  `docs/api.rst`):
  - `ManagedDiscovery(*paths)` with `.distributions()`, `.entry_points()`,
    `.entry(name, group=...)` and `.load(name, group=..., policy=...)`.
  - `managed_distributions(paths, name=...)`,
    `managed_entry_points(paths, group=..., name=...)`,
    `managed_entry(paths, name, group=..., policy=...)`,
    `load_managed_entry(ep, policy=...)`, `inspect_entry_conflict(ep)`.
  - `ManagedLoadResult` carries the selected `distribution` metadata, the
    `loaded_module` and its real `module_file`, the `resolution`
    (`direct` / `reused` / `isolated` / `replaced`) and a
    `ModuleConflict` report (`existing_file` vs `selected_file`).
  - Policies: `"isolate"` (default; load the selected copy under a private
    alias and leave the conflicting canonical module untouched), `"raise"`
    (`ManagedConflictError` carrying the report), `"replace"` (load under
    the canonical name).
- `importlib_metadata/__init__.py` -- exports the new public names in
  `__all__` and re-imports the module at the end of initialization.
- `tests/test_managed_entry.py` -- 10 self-contained pytest tests building
  the two temporary label packages and covering scope, metadata selection,
  the in-process `sys.modules` collision, all three policies, missing/
  ambiguous candidates, the end-to-end acceptance script and the fresh
  default-only child check.
- `acceptance_managed_entry.py` -- the reproducible acceptance scenario from
  the prompt (two temp packages returning `approved-label` and
  `dev-tool-label`; ordinary load first, managed discovery/call second;
  checks selected metadata, the actual module file, the explicit conflict,
  and fresh-process default behavior via `--default-only`).
- `newsfragments/57240.feature.rst` -- release note.

## Run the acceptance evidence

From the repository root with the project interpreter:

```sh
python acceptance_managed_entry.py
```

Expected tail: `ACCEPTANCE PASSED (32 checks)` and a nested child printing
`DEFAULT_BEHAVIOR_OK`.

Run the regression tests (they only need pytest plus the standard library
and this checkout):

```sh
python -m pytest tests/test_managed_entry.py -q
```

Expected: `10 passed`.

A reviewer probe can use the public API directly, for example:

```python
import pathlib
import sys

sys.path.insert(0, "<path-to-this-repo>")
import importlib_metadata as im

approved_file = pathlib.Path(approved_dir) / "demo_plugin.py"
result = im.managed_entry(approved_dir, "demo", group="demo.plugins")
assert result.distribution.name == "demo-plugin"  # selected metadata
assert pathlib.Path(result.module_file).resolve() == approved_file.resolve()
assert result.value() == "approved-label"
assert result.conflict.existing_file  # the already-loaded dev copy is reported
```

The feature is opt-in and performs no permanent global mutation: it never
edits `sys.path` and (under the default `isolate` policy) never overwrites a
conflicting canonical `sys.modules` entry, so stock
`importlib_metadata.entry_points()` / `EntryPoint.load()` behavior is
unchanged in the same process after a managed call and in a fresh interpreter
after exit.
