"""Subprocess which inspects a build backend without running any build hook.

This is the probing half of the optional "probe commitment". It reuses the
exact backend loading machinery of the real hook subprocess
(:mod:`pyproject_hooks._in_process._in_process`), so a backend resolves here
in precisely the same way it will resolve when a hook is actually executed.

It expects:
- Command line args: control_dir
- Environment variables:
      _PYPROJECT_HOOKS_BUILD_BACKEND=entry.point[:spec]
      _PYPROJECT_HOOKS_BACKEND_PATH_JSON=paths (JSON encoded, optional)
- control_dir/input.json:
  - {"kwargs": {}}

Results are written to control_dir/output.json as a snapshot describing the
backend that was actually loaded, the code it was loaded from, the hooks it
exposes and the fallbacks its missing hooks would trigger.
"""

import hashlib
import json
import os
import os.path
import sys
import traceback
from os.path import join as pjoin
from types import ModuleType

# This file is executed as a script (its package directory is put on
# sys.path), so import the hook subprocess module by file location rather than
# relying on the package import machinery.
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from pyproject_hooks._in_process._in_process import (  # noqa: E402
    HOOK_NAMES,
    _build_backend,
)

# PEP 517 hooks a frontend may call (the pseudo hook ``_supported_features``
# is intentionally excluded; it is not a backend-defined hook).
PROBE_HOOK_NAMES = sorted(name for name in HOOK_NAMES if not name.startswith("_"))

# PEP 517 hooks whose absence is silently papered over by returning a default
# instead of raising ``HookMissing``.
EMPTY_LIST_FALLBACK_HOOKS = frozenset(
    {
        "get_requires_for_build_wheel",
        "get_requires_for_build_editable",
        "get_requires_for_build_sdist",
    }
)

# PEP 517 metadata hooks which fall back to building a wheel (or editable
# wheel) and extracting the ``.dist-info`` directory from it. The exact mapping
# is computed in :func:`_capabilities`.


def write_json(obj, path, **kwargs):
    with open(path, "w", encoding="utf-8") as f:
        json.dump(obj, f, **kwargs)


def read_json(path):
    with open(path, encoding="utf-8") as f:
        return json.load(f)


def _hash_file(path):
    """Return a cheap content fingerprint for a single file."""
    digest = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _package_dir(module):
    """Return the directory backing a regular package, else ``None``."""
    spec = getattr(module, "__spec__", None)
    if spec is None or not spec.submodule_search_locations:
        return None
    locations = list(spec.submodule_search_locations)
    return locations[0] if locations else None


def _fingerprint_backend(backend, backend_path):
    """Fingerprint the code the backend was actually loaded from.

    Both the concrete module(s) of the imported backend and every entry on
    ``backend-path`` are fingerprinted. Hashing the in-tree directories catches
    the case where an updated environment keeps the same module name / relative
    ``backend-path`` but ships different content.
    """
    files = {}

    def add_file(path):
        path = os.path.realpath(path)
        if path not in files and os.path.isfile(path):
            files[path] = _hash_file(path)

    if isinstance(backend, ModuleType):
        module = backend
    else:
        module_name = getattr(backend, "__module__", None)
        module = sys.modules.get(module_name) if module_name else None

    origin = getattr(module, "__file__", None) if module is not None else None
    if origin:
        add_file(origin)

    package_dir = _package_dir(module) if module is not None else None
    walk_roots = []
    if package_dir:
        walk_roots.append(package_dir)
    # Also cover any in-tree backend directories explicitly supplied.
    for entry in backend_path or []:
        if os.path.isdir(entry):
            walk_roots.append(entry)

    for root in walk_roots:
        for dirpath, dirnames, filenames in os.walk(root):
            dirnames.sort()
            for filename in sorted(filenames):
                if filename.endswith(".py"):
                    add_file(os.path.join(dirpath, filename))

    return {
        "module_origin": os.path.realpath(origin) if origin else None,
        "package_dir": os.path.realpath(package_dir) if package_dir else None,
        "files": files,
    }


def _capabilities(backend):
    available = frozenset(name for name in PROBE_HOOK_NAMES if hasattr(backend, name))
    fallbacks = {}
    for name in PROBE_HOOK_NAMES:
        if name in available:
            fallbacks[name] = None
        elif name in EMPTY_LIST_FALLBACK_HOOKS:
            fallbacks[name] = "empty_list"
        elif name == "prepare_metadata_for_build_wheel":
            fallbacks[name] = (
                "build_wheel" if hasattr(backend, "build_wheel") else "hook_missing"
            )
        elif name == "prepare_metadata_for_build_editable":
            fallbacks[name] = (
                "build_editable"
                if hasattr(backend, "build_editable")
                else "hook_missing"
            )
        else:
            fallbacks[name] = "hook_missing"

    return {
        "available_hooks": sorted(available),
        "fallbacks": fallbacks,
        "supported_features": (
            ["build_editable"] if hasattr(backend, "build_editable") else []
        ),
    }


def probe():
    backend_path_json = os.environ.get("_PYPROJECT_HOOKS_BACKEND_PATH_JSON")
    backend_path = json.loads(backend_path_json) if backend_path_json else []
    backend_spec = os.environ["_PYPROJECT_HOOKS_BUILD_BACKEND"]
    module_name, _, obj_path = backend_spec.partition(":")

    snapshot = {
        "backend_spec": backend_spec,
        "backend_module": module_name,
        "backend_object": obj_path or None,
        "resolved_backend_path": [os.path.realpath(p) for p in backend_path],
        "no_backend": False,
    }
    try:
        backend = _build_backend()
    except Exception:
        snapshot["no_backend"] = True
        snapshot["traceback"] = traceback.format_exc()
        return snapshot

    # Use the stable backend spec as the identity rather than ``repr``, which
    # for object backends can include a per-process memory address.
    snapshot["backend_repr"] = backend_spec
    snapshot["fingerprint"] = _fingerprint_backend(backend, backend_path)
    snapshot["capabilities"] = _capabilities(backend)
    return snapshot


def main():
    if len(sys.argv) < 2:
        sys.exit("Needs arg: control_dir")
    control_dir = sys.argv[1]
    read_json(pjoin(control_dir, "input.json"))  # Mirror the hook subprocess contract.

    here = os.path.normcase(os.path.realpath(os.path.dirname(__file__)))
    sys.path[:] = [
        path for path in sys.path if os.path.normcase(os.path.realpath(path)) != here
    ]

    output = probe()
    write_json(output, pjoin(control_dir, "output.json"), indent=2)


if __name__ == "__main__":
    main()
