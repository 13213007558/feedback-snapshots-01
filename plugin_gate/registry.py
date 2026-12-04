"""Live registration discovery and real module loading.

This layer deliberately talks to the installed metadata registry (the same
``entry_points.txt`` parsing used by ``importlib.metadata``) rather than to
the signed plan. Discovery cache invalidation is invoked before every scan so
that a metadata rewrite made after an earlier scan is observed.
"""

from __future__ import annotations

import importlib
import importlib.util
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Sequence

from .model import LoadEvidence, RegisteredEntry, PURPOSE_AUTHORIZED, PURPOSE_DIAGNOSTIC


def active_backend() -> str:
    try:
        import importlib_metadata  # noqa: F401

        return "importlib_metadata"
    except ImportError:  # pragma: no cover - environment always has the repo package
        return "importlib.metadata"


def invalidate_discovery_caches() -> None:
    """Drop both the import system caches and the metadata finder caches."""

    importlib.invalidate_caches()
    try:
        import importlib_metadata as im
    except ImportError:  # pragma: no cover
        return
    finder = getattr(im, "MetadataPathFinder", None)
    cache_clear = getattr(finder, "invalidate_caches", None)
    if callable(cache_clear):
        try:
            cache_clear()
        except Exception:  # pragma: no cover - cache clearing is best effort
            pass


def ensure_import_path(paths: Sequence[str | Path]) -> list[str]:
    """Make metadata search roots importable for ``EntryPoint.load``."""

    inserted: list[str] = []
    for raw_path in paths:
        path = str(Path(raw_path))
        if path not in sys.path:
            sys.path.insert(0, path)
            inserted.append(path)
    if inserted:
        importlib.invalidate_caches()
    return inserted


@dataclass
class DiscoveredEntry:
    record: RegisteredEntry
    entry_point: Any


def _parse_target_parts(value: str) -> tuple[str, str | None]:
    if ":" in value:
        module, attr = value.split(":", 1)
        return module.strip(), attr.strip().split("[", 1)[0].strip() or None
    return value.strip(), None


def discover_registered(
    group: str,
    paths: Sequence[str | Path],
) -> list[DiscoveredEntry]:
    """Return every entry point in ``group`` registered under ``paths``.

    ``paths`` are metadata search roots (typically a temporary distribution's
    ``site-packages`` directory). The scan is scoped to those roots so the
    simulation cannot be satisfied by unrelated environment plugins.
    """

    invalidate_discovery_caches()
    str_paths = [str(Path(path)) for path in paths]
    backend = active_backend()

    if backend == "importlib_metadata":
        import importlib_metadata as im

        distributions = list(im.Distribution.discover(path=str_paths))
    else:  # pragma: no cover - fallback for a plain stdlib interpreter
        from importlib import metadata as im  # type: ignore[no-redef]

        for path in reversed(str_paths):
            if path not in sys.path:
                sys.path.insert(0, path)
        importlib.invalidate_caches()
        distributions = list(im.distributions())

    discovered: list[DiscoveredEntry] = []
    for distribution in distributions:
        try:
            entry_points = list(distribution.entry_points)
        except Exception:
            continue
        for ep in entry_points:
            if getattr(ep, "group", None) != group:
                continue
            try:
                module_name = ep.module
            except Exception:
                module_name, _ = _parse_target_parts(str(getattr(ep, "value", "")))
            try:
                attr_name = ep.attr or None
            except Exception:
                _, attr_name = _parse_target_parts(str(getattr(ep, "value", "")))
            metadata_path = str(
                getattr(distribution, "_path", None)
                or getattr(distribution, "path", None)
                or type(distribution).__name__
            )
            try:
                dist_name = str(distribution.metadata["Name"])
            except Exception:
                dist_name = "unknown-distribution"
            try:
                dist_version = str(distribution.version)
            except Exception:
                dist_version = "0.0.0"
            record = RegisteredEntry(
                distribution=dist_name,
                distribution_version=dist_version,
                group=group,
                name=str(ep.name),
                value=str(ep.value),
                module=module_name,
                attr=attr_name,
                metadata_path=metadata_path,
                backend=backend,
            )
            discovered.append(DiscoveredEntry(record=record, entry_point=ep))

    discovered.sort(key=lambda item: item.record.identity_key())
    return discovered


def _marker_and_reference(loaded: Any, record: RegisteredEntry) -> tuple[Any, str]:
    if callable(loaded):
        marker = loaded()
        reference = (
            f"{getattr(loaded, '__module__', record.module)}"
            f".{getattr(loaded, '__qualname__', type(loaded).__name__)}"
        )
    else:
        marker = loaded
        reference = f"{record.module}::{type(loaded).__name__}"
    return marker, reference


def load_and_prove(
    discovered: DiscoveredEntry,
    *,
    authorized: bool,
    purpose: str,
) -> LoadEvidence:
    """Call the registered ``EntryPoint.load()`` and capture load evidence.

    The evidence records the real imported module file and the local marker
    returned by the test plugin. It never substitutes a name-based lookup.
    """

    ep = discovered.entry_point
    record = discovered.record
    loaded = ep.load()
    marker, loaded_reference = _marker_and_reference(loaded, record)

    module = sys.modules.get(record.module)
    module_file = getattr(module, "__file__", None) if module is not None else None
    if module_file is None:
        try:
            spec = importlib.util.find_spec(record.module)
            module_file = getattr(spec, "origin", None) if spec is not None else None
        except (ImportError, ValueError):
            module_file = None

    return LoadEvidence(
        target_value=record.value,
        module_name=record.module,
        module_file=module_file,
        marker=marker,
        marker_repr=repr(marker),
        authorized=authorized,
        purpose=purpose,
        loaded_object=loaded_reference,
        in_sys_modules=record.module in sys.modules,
    )


def authorized_load(discovered: DiscoveredEntry) -> LoadEvidence:
    return load_and_prove(discovered, authorized=True, purpose=PURPOSE_AUTHORIZED)


def diagnostic_probe(discovered: DiscoveredEntry) -> LoadEvidence:
    """Resolve a live entry without granting it old-plan authority."""

    return load_and_prove(
        discovered, authorized=False, purpose=PURPOSE_DIAGNOSTIC
    )
