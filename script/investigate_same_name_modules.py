# Licensed under the LGPL: https://www.gnu.org/licenses/old-licenses/lgpl-2.1.en.html
# For details: https://github.com/pylint-dev/astroid/blob/main/LICENSE
# Copyright (c) https://github.com/pylint-dev/astroid/blob/main/CONTRIBUTORS.txt

"""Investigate same-named modules in Astroid's manager.

Two source trees have a package ``sharedpkg`` with different
``constants.VALUE`` values. Tree A is warmed through a package-relative
import, then ``sys.path`` points at tree B. The same manager is asked for
the consumer by module name, by file, and by module name with an explicit
``context_file``.

The report shows which tree built each module, where the inferred constant
was defined, and whether ``file_from_module_name`` was served by the
manager cache or re-resolved. A final builtin case covers a construct with
no source file. ``--check`` asserts these observations for this checkout.
"""

from __future__ import annotations

import argparse
import json
import os
import shutil
import sys
import tempfile
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any

from astroid import Uninferable
from astroid.interpreter._import import spec
from astroid.manager import AstroidManager

PACKAGE = "sharedpkg"


@dataclass
class Probe:
    label: str
    entry: str
    module_name: str | None
    module_file: str | None
    pure_python: bool | None
    local: str
    imported: str
    imported_from: str | None
    imported_module: str | None
    provenance: str
    active_tree: str | None
    file_resolution_log: list[tuple[tuple[str, str | None], bool, str]]
    caches: dict[str, Any]
    spec_finder: dict[str, Any]


def write_tree(root: Path, value: str) -> Path:
    package = root / PACKAGE
    package.mkdir(parents=True)
    (package / "__init__.py").write_text("", encoding="utf-8")
    (package / "constants.py").write_text(f"VALUE = {value!r}\n", encoding="utf-8")
    (package / "consumer.py").write_text(
        f"LOCAL = {value + '-local'!r}\nfrom .constants import VALUE\n",
        encoding="utf-8",
    )
    return root


def infer(module: Any, attribute: str) -> Any:
    try:
        return next(module.igetattr(attribute))
    except Exception as exc:  # noqa: BLE001 - inference failures are observations
        return exc


def render(inferred: Any) -> str:
    if inferred is Uninferable:
        return "Uninferable"
    if isinstance(inferred, Exception):
        return f"<{type(inferred).__name__}: {inferred}>"
    if hasattr(inferred, "value"):
        return repr(inferred.value)
    return repr(inferred)


def origin(inferred: Any) -> tuple[str | None, str | None]:
    if inferred is Uninferable or isinstance(inferred, Exception):
        return None, None
    if not hasattr(inferred, "root"):
        return None, None
    root = inferred.root()
    return root.file, root.name


def provenance(module: Any, imported: Any, imported_from: str | None, tree: str | None) -> str:
    if module.file is None:
        return "no source file (runtime-built representation)"
    if isinstance(imported, Exception):
        return "inference failed; no source location"
    if imported is Uninferable:
        return "uninferable; no source location"
    if imported_from is None:
        return "value has no source location"
    if tree is not None:
        try:
            if os.path.commonpath((imported_from, tree)) == tree:
                return "current tree"
        except ValueError:
            pass
    return "previously cached tree"


def cache_state(manager: AstroidManager) -> dict[str, Any]:
    return {
        "astroid_cache": {name: module.file for name, module in sorted(manager.astroid_cache.items())},
        "_mod_file_cache": {
            f"{name} @ {context}": getattr(found, "location", None)
            for (name, context), found in sorted(
                manager._mod_file_cache.items(),
                key=lambda item: (item[0][0], item[0][1] or ""),
            )
        },
    }


def finder_state() -> dict[str, Any]:
    return {
        "find_spec": list(spec._find_spec.cache_info()),
        "finders": {finder.__name__: list(finder.find_module.cache_info()) for finder in spec._SPEC_FINDERS},
    }


class Trace:
    """Record file_from_module_name calls without changing resolution."""

    def __init__(self, manager: AstroidManager) -> None:
        self.manager = manager
        self.log: list[tuple[tuple[str, str | None], bool, str]] = []
        self._original = manager.file_from_module_name

    def __enter__(self) -> Trace:
        original = self._original
        manager = self.manager

        def traced(modname: str, contextfile: str | None):
            key = (modname, contextfile)
            cached_before = key in manager._mod_file_cache
            try:
                found = original(modname, contextfile)
            except Exception as exc:  # noqa: BLE001
                self.log.append((key, cached_before, f"ERROR {type(exc).__name__}"))
                raise
            self.log.append((key, cached_before, f"{found.type.name} {found.location}"))
            return found

        manager.file_from_module_name = traced  # type: ignore[method-assign]
        return self

    def __exit__(self, *exc_info: object) -> None:
        self.manager.file_from_module_name = self._original  # type: ignore[method-assign]


def probe(
    label: str,
    entry: str,
    manager: AstroidManager,
    tree: str | None,
    action,
    attribute: str = "VALUE",
) -> Probe:
    with Trace(manager) as trace:
        module = action()
    local = infer(module, "LOCAL")
    imported = infer(module, attribute)
    imported_from, imported_module = origin(imported)
    return Probe(
        label=label,
        entry=entry,
        module_name=module.name,
        module_file=module.file,
        pure_python=module.pure_python,
        local=render(local),
        imported=render(imported),
        imported_from=imported_from,
        imported_module=imported_module,
        provenance=provenance(module, imported, imported_from, tree),
        active_tree=tree,
        file_resolution_log=trace.log,
        caches=cache_state(manager),
        spec_finder=finder_state(),
    )


def resolve_directly(manager: AstroidManager, modname: str, context_file: str, tree: str) -> dict[str, Any]:
    with Trace(manager) as trace:
        try:
            found = manager.file_from_module_name(modname, context_file)
            location, error = found.location, None
            module_type = found.type.name
        except Exception as exc:  # noqa: BLE001
            location, error, module_type = None, f"{type(exc).__name__}: {exc}", None
    return {
        "modname": modname,
        "context_file": context_file,
        "tree": tree,
        "type": module_type,
        "location": location,
        "error": error,
        "log": trace.log,
    }


def run() -> tuple[list[Probe], list[dict[str, Any]], AstroidManager, str]:
    root = Path(tempfile.mkdtemp(prefix="astroid-same-name-"))
    tree_a = write_tree(root / "tree-a", "A")
    tree_b = write_tree(root / "tree-b", "B")
    manager = AstroidManager()
    manager.clear_cache()
    original_path = list(sys.path)
    probes: list[Probe] = []
    direct: list[dict[str, Any]] = []

    try:
        sys.path.insert(0, str(tree_a))
        probes.append(
            probe(
                "warm-up: module-name entry on tree A",
                f"ast_from_module_name({PACKAGE}.consumer)",
                manager,
                str(tree_a),
                lambda: manager.ast_from_module_name(f"{PACKAGE}.consumer"),
            )
        )

        sys.path.remove(str(tree_a))
        sys.path.insert(0, str(tree_b))

        probes.append(
            probe(
                "module-name entry after sys.path points at tree B",
                f"ast_from_module_name({PACKAGE}.consumer)",
                manager,
                str(tree_b),
                lambda: manager.ast_from_module_name(f"{PACKAGE}.consumer"),
            )
        )

        probes.append(
            probe(
                "file entry for tree B consumer",
                f"ast_from_file({PACKAGE}/consumer.py)",
                manager,
                str(tree_b),
                lambda: manager.ast_from_file(str(tree_b / PACKAGE / "consumer.py")),
            )
        )

        probes.append(
            probe(
                "module-name entry with tree B context_file",
                f"ast_from_module_name({PACKAGE}.consumer, context_file=...)",
                manager,
                str(tree_b),
                lambda: manager.ast_from_module_name(
                    f"{PACKAGE}.consumer",
                    context_file=str(tree_b / PACKAGE / "consumer.py"),
                ),
            )
        )

        # Separate the three layers that can keep answering "tree A":
        # _mod_file_cache, the per-finder LRUs, and _find_spec's LRU.
        direct.append(
            resolve_directly(
                manager,
                f"{PACKAGE}.constants",
                str(tree_b / PACKAGE / "constants.py"),
                str(tree_b),
            )
        )
        manager._mod_file_cache.clear()
        direct.append(
            resolve_directly(
                manager,
                f"{PACKAGE}.constants",
                str(tree_b / PACKAGE / "constants.py"),
                str(tree_b),
            )
        )
        for finder in spec._SPEC_FINDERS:
            finder.find_module.cache_clear()
        direct.append(
            resolve_directly(
                manager,
                f"{PACKAGE}.constants",
                str(tree_b / PACKAGE / "constants.py"),
                str(tree_b),
            )
        )
        manager._mod_file_cache.clear()
        for finder in spec._SPEC_FINDERS:
            finder.find_module.cache_clear()
        spec._find_spec.cache_clear()
        direct.append(
            resolve_directly(
                manager,
                f"{PACKAGE}.constants",
                str(tree_b / PACKAGE / "constants.py"),
                str(tree_b),
            )
        )

        # Control: clear all caches, then leave only tree B on sys.path.
        manager.clear_cache()
        sys.path[:] = [str(tree_b)] + [
            entry for entry in original_path if entry not in (str(tree_a), str(tree_b))
        ]
        probes.append(
            probe(
                "control: cleared caches, only tree B on sys.path",
                f"ast_from_module_name({PACKAGE}.consumer)",
                manager,
                str(tree_b),
                lambda: manager.ast_from_module_name(f"{PACKAGE}.consumer"),
            )
        )

        # No-source: a builtin has a confirmable spec but no source tree.
        probes.append(
            probe(
                "no-source: builtin sys",
                'ast_from_module_name("sys", use_cache=False)',
                manager,
                None,
                lambda: manager.ast_from_module_name("sys", use_cache=False),
                attribute="maxsize",
            )
        )
    finally:
        sys.path[:] = original_path

    return probes, direct, manager, str(root)


def describe(item: Probe) -> str:
    lines = [
        f"{item.label}",
        f"  entry                = {item.entry}",
        f"  module.name          = {item.module_name}",
        f"  module.file          = {item.module_file}",
        f"  module.pure_python   = {item.pure_python}",
        f"  LOCAL                = {item.local}",
        f"  imported VALUE       = {item.imported}",
        f"  VALUE defined in     = {item.imported_from} " f"(module {item.imported_module})",
        f"  provenance           = {item.provenance}",
        "  file_from_module_name calls:",
    ]
    if not item.file_resolution_log:
        lines.append("    <none: astroid_cache short-circuited>")
    for key, cached, result in item.file_resolution_log:
        lines.append(f"    {key!r} cache_hit={cached} -> {result}")
    return "\n".join(lines)


def check(probes: list[Probe], direct: list[dict[str, Any]]) -> list[str]:
    failures: list[str] = []

    def expect(condition: bool, message: str) -> None:
        if not condition:
            failures.append(message)

    warm, by_name, by_file, by_context, control, builtin = probes
    expect(warm.local == "'A-local'" and warm.imported == "'A'", "warm-up values")
    expect(warm.provenance == "current tree", "warm-up resolves tree A")
    expect(by_name.module_file == warm.module_file, "name entry returns cached tree A module")
    expect(by_name.local == "'A-local'" and by_name.imported == "'A'", "name entry values come from tree A")
    expect(by_name.provenance == "previously cached tree", "name entry is a cache reuse, not tree B")
    expect(not by_name.file_resolution_log, "name entry must not call file_from_module_name")

    expect(
        by_file.module_file is not None and by_file.module_file.startswith(by_file.active_tree or ""),
        "file entry builds tree B consumer",
    )
    expect(by_file.local == "'B-local'", "file entry's own constant must come from tree B")
    expect(by_file.imported == "'A'", "file entry's relative import reuses tree A constants")
    expect(by_file.provenance == "previously cached tree", "file entry import is a stale cache reuse")

    expect(
        by_context.module_name == by_name.module_name and by_context.module_file == by_name.module_file,
        "explicit context_file still returns the astroid_cache module",
    )
    expect(by_context.imported == "'A'", "context_file entry keeps cached value")

    expect(
        direct[0]["location"] is not None and direct[0]["location"].startswith(warm.active_tree or ""),
        "direct resolution reuses tree A through the spec LRU",
    )
    expect(
        direct[1]["location"] is not None and direct[1]["location"].startswith(warm.active_tree or ""),
        "clearing _mod_file_cache is not enough while _find_spec is warm",
    )
    expect(
        direct[2]["location"] is not None and direct[2]["location"].startswith(warm.active_tree or ""),
        "clearing finder LRUs is not enough while _find_spec is warm",
    )
    expect(
        direct[3]["location"] is not None and direct[3]["location"].startswith(by_file.active_tree or ""),
        "clearing all spec caches resolves tree B",
    )

    expect(
        control.module_file is not None and control.module_file.startswith(control.active_tree or ""),
        "control builds tree B",
    )
    expect(control.local == "'B-local'" and control.imported == "'B'", "control must infer B")
    expect(control.provenance == "current tree", "control is not a cache reuse")
    expect(control.file_resolution_log, "control resolves files")

    expect(
        builtin.module_file is None and builtin.pure_python is False,
        "builtin has no source file and is not pure Python",
    )
    expect(builtin.local.startswith("<InferenceError"), "builtin has no LOCAL")
    expect(builtin.imported == repr(sys.maxsize), "builtin VALUE is introspected")
    expect(builtin.provenance.startswith("no source file"), "builtin is classified as no-source")
    return failures


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true", help="assert current behavior")
    parser.add_argument("--json", action="store_true", help="emit one JSON document")
    parser.add_argument("--keep", action="store_true", help="keep the temporary trees")
    args = parser.parse_args()

    probes, direct, manager, root = run()
    failures = check(probes, direct) if args.check else []
    tree_state = "kept" if args.keep else "removed after this run"

    if args.json:
        print(
            json.dumps(
                {
                    "temp_root": root,
                    "temp_root_state": tree_state,
                    "probes": [asdict(item) for item in probes],
                    "direct_resolution": direct,
                    "check": None
                    if not args.check
                    else {
                        "passed": not failures,
                        "failures": failures,
                    },
                },
                indent=2,
                default=str,
            )
        )
    else:
        for item in probes:
            print(describe(item))
            print()
        print("direct file_from_module_name (after the swap):")
        for item in direct:
            print(f"  context_file = {item['context_file']}")
            print(f"  tree         = {item['tree']}")
            print(f"  result       = {item['type'] or item['error']} {item['location']}")
            for key, cached, result in item["log"]:
                print(f"  log          = {key!r} cache_hit={cached} -> {result}")
        print()
        print("final cache snapshot:")
        for name, filepath in cache_state(manager)["astroid_cache"].items():
            print(f"  astroid_cache[{name!r}] = {filepath}")
        print(f"  temporary trees = {root} ({tree_state})")
        if args.check:
            if failures:
                print("\nCHECK FAILURES:")
                for failure in failures:
                    print(f"  - {failure}")
            else:
                print("\nchecks passed")

    if not args.keep:
        shutil.rmtree(root, ignore_errors=True)
    return 1 if failures else 0


if __name__ == "__main__":
    raise SystemExit(main())
