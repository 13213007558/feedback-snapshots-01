"""Local (managed-root) discovery and conflict-aware entry-point loading.

The ordinary :func:`importlib_metadata.entry_points` API discovers
distributions along ``sys.path`` through every registered distribution
finder, and :meth:`EntryPoint.load` resolves the entry module with
:func:`importlib.import_module`.  That is the correct default for an
interpreter's ambient environment, but it cannot express the managed
plugin scenario:

* two plugin directories ship the *same* distribution name and the
  *same* entry-module name;
* an internal service approves exactly one of the directories (the
  **managed root**), while a development tool may already have imported
  the same-named module from the unapproved directory;
* metadata discovery can select the approved distribution while a plain
  ``EntryPoint.load()`` still returns the already-imported module from the
  other directory, because module resolution is driven by
  ``sys.modules``/``sys.path`` rather than by the distribution that owns
  the entry point.

This module adds the convention that closes that gap:

1. :func:`managed_distributions` / :class:`ManagedDiscovery` perform
   **local discovery** restricted to caller-supplied managed roots.  The
   ambient ``sys.path`` and other meta-path finders are never consulted, so
   the candidate distributions are exactly those the operator approved.
2. :func:`load_managed_entry` loads an entry point from the files of the
   very distribution its metadata was selected from.  When the canonical
   module name is already occupied in ``sys.modules`` by a module from a
   different location, the conflict is reported explicitly in a
   :class:`ManagedLoadResult` and the selected copy is loaded under a
   private alias (default policy ``"isolate"``), so the approved entry
   really executes while the pre-existing module stays untouched and
   usable.  Policy ``"raise"`` turns the conflict into
   :class:`ManagedConflictError`; policy ``"replace"`` loads the selected
   module under its canonical name.

The convention is fully opt-in and performs no permanent global mutation:
it never edits ``sys.path`` and never overwrites a conflicting canonical
``sys.modules`` entry under the default policy.  A fresh interpreter (or
the default APIs after a managed call) therefore keeps the stock behavior.

Typical usage::

    discovery = ManagedDiscovery(approved_dir)
    result = discovery.load("demo", group="demo.plugins")
    assert result.distribution.name == "demo-plugin"
    assert result.module_file.startswith(str(approved_dir))
    assert result.conflict is not None      # dev copy was already imported
    label = result.value()                 # the approved entry's callable

The module is re-exported from :mod:`importlib_metadata` as
``ManagedDiscovery``, ``ManagedLoadResult``, ``ModuleConflict`` and the
``managed_*`` helpers.
"""

from __future__ import annotations

import contextlib
import functools
import importlib.util
import os
import pathlib
import sys
import uuid
from collections.abc import Iterable
from types import ModuleType
from typing import Any, Literal, NamedTuple

from . import (
    Distribution,
    DistributionFinder,
    EntryPoint,
    EntryPoints,
    IDistribution,
    MetadataPathFinder,
)

__all__ = [
    'ManagedCandidateError',
    'ManagedConflictError',
    'ManagedDiscovery',
    'ManagedEntryNotFound',
    'ManagedLoadResult',
    'ModuleConflict',
    'inspect_entry_conflict',
    'load_managed_entry',
    'managed_entry',
    'managed_entry_points',
    'managed_distributions',
]

ConflictPolicy = Literal['isolate', 'raise', 'replace']

_ISOLATE: ConflictPolicy = 'isolate'
_RAISE: ConflictPolicy = 'raise'
_REPLACE: ConflictPolicy = 'replace'
_POLICIES = frozenset({_ISOLATE, _RAISE, _REPLACE})


class ManagedEntryError(Exception):
    """Base class for failures of managed local discovery and loading."""


class ManagedEntryNotFound(ManagedEntryError, KeyError):
    """No entry point with the requested identity exists in the managed roots."""

    def __str__(self) -> str:
        return f'Managed entry point not found: {super().__str__()}'


class ManagedCandidateError(ManagedEntryError):
    """The managed scope contains more than one matching entry point.

    Narrow the request with ``group``/``name`` or pass only the approved
    root directory so the selected distribution is unambiguous.
    """


class ModuleConflict(NamedTuple):
    """The explicit record of a same-named module collision.

    Carries the canonical entry module name, the location of the module
    already registered in ``sys.modules`` (if its origin is known), the
    file the selected distribution supplies for that module, and the
    occupying module object itself.
    """

    module: str
    existing_file: str | None
    selected_file: str | None
    existing_module: ModuleType | None = None


class ManagedConflictError(ManagedEntryError):
    """Raised by ``conflict_policy="raise"`` when a module name collides.

    The attached :attr:`conflict` is the same explicit report that a
    successful :class:`ManagedLoadResult` carries.
    """

    def __init__(self, conflict: ModuleConflict) -> None:
        self.conflict = conflict
        super().__init__(str(conflict))

    def __str__(self) -> str:
        conflict = self.conflict
        return (
            f"managed entry module {conflict.module!r} is already loaded from "
            f"{conflict.existing_file or '<unknown location>'}, while the selected "
            f"distribution provides {conflict.selected_file or '<unknown file>'}; "
            "refusing to load under conflict policy 'raise'"
        )


class ManagedLoadResult:
    """The explicit outcome of a managed entry-point load.

    The fields record both sides of the selection/loading chain so a caller
    (or an acceptance check) can verify that the metadata came from the
    approved distribution *and* that the module which actually executed
    came from that same distribution:

    ``entry_point``
        The selected :class:`~importlib_metadata.EntryPoint`, bound to its
        selected :class:`~importlib_metadata.Distribution`.
    ``distribution``
        The distribution discovered inside the managed roots.
    ``loaded_module``
        The module object the entry attribute was resolved from.
    ``value``
        The entry-point target itself (the named attribute, or the module
        when the entry point names only a module) -- the same object
        ``EntryPoint.load()`` would return.
    ``module``
        The canonical dotted module name declared by the entry point.
    ``loaded_module_name``
        The name under which ``loaded_module`` was registered in
        ``sys.modules``; it differs from ``module`` for an isolated load.
    ``module_file``
        The real on-disk path of the module that executed (``__file__``).
    ``distribution_root``
        The filesystem root of the selected distribution (the directory
        containing its metadata directory).
    ``resolution``
        One of ``"direct"`` (loaded the canonical name from the selected
        file), ``"reused"`` (``sys.modules`` already held the selected
        module), ``"isolated"`` (conflict; selected copy loaded under a
        private alias) or ``"replaced"`` (conflict; canonical name
        overwritten with the selected copy).
    ``conflict``
        A :class:`ModuleConflict` when the canonical name was occupied by a
        module from a different origin, otherwise ``None``.
    ``policy``
        The conflict policy in effect.
    """

    __slots__ = (
        'entry_point',
        'distribution',
        'loaded_module',
        'value',
        'module',
        'loaded_module_name',
        'module_file',
        'distribution_root',
        'resolution',
        'conflict',
        'policy',
    )

    def __init__(
        self,
        *,
        entry_point: EntryPoint,
        distribution: IDistribution,
        loaded_module: ModuleType,
        value: Any,
        module: str,
        loaded_module_name: str,
        module_file: str | None,
        distribution_root: str | None,
        resolution: str,
        conflict: ModuleConflict | None,
        policy: ConflictPolicy,
    ) -> None:
        self.entry_point = entry_point
        self.distribution = distribution
        self.loaded_module = loaded_module
        self.value = value
        self.module = module
        self.loaded_module_name = loaded_module_name
        self.module_file = module_file
        self.distribution_root = distribution_root
        self.resolution = resolution
        self.conflict = conflict
        self.policy = policy

    def invoke(self, *args: Any, **kwargs: Any) -> Any:
        """Call the loaded entry target when it is callable."""
        if not callable(self.value):
            raise TypeError(
                f'managed entry {self.entry_point.name!r} resolves to '
                f'{self.value!r}, which is not callable'
            )
        return self.value(*args, **kwargs)

    @property
    def conflicted(self) -> bool:
        """Whether a same-named module from another origin was encountered."""
        return self.conflict is not None

    def as_dict(self) -> dict[str, Any]:
        """A JSON-friendly summary of the provenance and conflict outcome."""
        return {
            'entry_name': self.entry_point.name,
            'entry_group': self.entry_point.group,
            'entry_value': self.entry_point.value,
            'distribution_name': self.distribution.name,
            'distribution_version': self.distribution.version,
            'distribution_path': str(self.entry_point.dist),
            'module': self.module,
            'loaded_module_name': self.loaded_module_name,
            'module_file': self.module_file,
            'distribution_root': self.distribution_root,
            'resolution': self.resolution,
            'conflict': None
            if self.conflict is None
            else {
                'module': self.conflict.module,
                'existing_file': self.conflict.existing_file,
                'selected_file': self.conflict.selected_file,
            },
            'policy': self.policy,
        }

    def __repr__(self) -> str:
        return (
            'ManagedLoadResult('
            f'entry={self.entry_point.name!r}, '
            f'distribution={self.distribution.name!r} {self.distribution.version!r}, '
            f'resolution={self.resolution!r}, '
            f'module_file={self.module_file!r}, '
            f'conflict={self.conflict is not None})'
        )


def _coerce_roots(
    paths: str | os.PathLike[str] | Iterable[str | os.PathLike[str]],
) -> list[str]:
    """Normalize a single path or a sequence of paths into strings."""
    if isinstance(paths, (str, os.PathLike)):
        roots = [os.fspath(paths)]
    else:
        roots = [os.fspath(path) for path in paths]
    roots = [root for root in roots if root]
    if not roots:
        raise ValueError('at least one managed root directory is required')
    return roots


def managed_distributions(
    paths: str | os.PathLike[str] | Iterable[str | os.PathLike[str]],
    *,
    name: str | None = None,
) -> list[Distribution]:
    """Discover distributions strictly inside the managed root directories.

    Each root is scanned directly for ``*.dist-info`` / ``*.egg-info``
    metadata directories, using the same heuristic as the default
    filesystem finder.  Unlike :func:`importlib_metadata.distributions`,
    this never walks ``sys.meta_path`` resolvers and never falls back to
    ``sys.path``, so a distribution living in an unapproved directory is
    invisible even if that directory is on ``sys.path``.

    :param paths: one approved directory or a sequence of them.
    :param name: optional distribution name to match (PEP 503 normalized).
    :return: concrete :class:`~importlib_metadata.Distribution` objects for
        the metadata found under the managed roots.
    """
    roots = _coerce_roots(paths)
    context = DistributionFinder.Context(name=name, path=roots)
    return list(MetadataPathFinder.find_distributions(context))


def managed_entry_points(
    paths: str | os.PathLike[str] | Iterable[str | os.PathLike[str]],
    *,
    group: str | None = None,
    name: str | None = None,
) -> EntryPoints:
    """Return entry points discovered only from the managed roots.

    Every returned :class:`~importlib_metadata.EntryPoint` is bound via
    its ``dist`` attribute to the :class:`~importlib_metadata.Distribution`
    its ``entry_points.txt`` was read from.  Pass ``group`` and/or ``name``
    to select, mirroring :meth:`EntryPoints.select`.
    """
    entry_points: list[EntryPoint] = []
    for distribution in managed_distributions(paths):
        entry_points.extend(distribution.entry_points)
    found = EntryPoints(entry_points)
    if group is None and name is None:
        return found
    return found.select(**{
        key: value
        for key, value in (('group', group), ('name', name))
        if value is not None
    })


class ManagedDiscovery:
    """A local discovery scope bound to an operator-approved set of roots.

    Construct one with the approved plugin directories and use
    :meth:`distributions`, :meth:`entry_points`, :meth:`entry` or
    :meth:`load`.  The scope holds no global state and installs no finder:
    all discovery is path-local and all loading is bound to the selected
    distribution.
    """

    def __init__(self, *paths: str | os.PathLike[str]) -> None:
        if not paths:
            raise ValueError(
                'ManagedDiscovery requires at least one managed root directory'
            )
        self.paths: list[str] = [os.fspath(path) for path in paths]

    def distributions(self, *, name: str | None = None) -> list[Distribution]:
        """List the distributions visible inside this scope."""
        return managed_distributions(self.paths, name=name)

    def entry_points(
        self, *, group: str | None = None, name: str | None = None
    ) -> EntryPoints:
        """List (and optionally select) the entry points in this scope."""
        return managed_entry_points(self.paths, group=group, name=name)

    def entry(self, name: str, *, group: str | None = None) -> EntryPoint:
        """Select exactly one entry point by ``name`` (and optional ``group``).

        :raises ManagedEntryNotFound: when nothing matches.
        :raises ManagedCandidateError: when several managed candidates match.
        """
        matches = self.entry_points(group=group, name=name)
        if not matches:
            scope = ', '.join(self.paths)
            raise ManagedEntryNotFound(
                f'name={name!r}'
                + (f' group={group!r}' if group else '')
                + f' in managed roots [{scope}]'
            )
        if len(matches) > 1:
            candidates = '; '.join(
                f'{ep.group}/{ep.name} from {ep.dist}' for ep in matches
            )
            raise ManagedCandidateError(
                f'multiple managed entry points match name={name!r}'
                + (f' group={group!r}' if group else '')
                + f': {candidates}'
            )
        return next(iter(matches))

    def load(
        self,
        name: str,
        *,
        group: str | None = None,
        policy: ConflictPolicy = _ISOLATE,
        entry_point: EntryPoint | None = None,
    ) -> ManagedLoadResult:
        """Discover the named entry in this scope and load it bound to its dist.

        ``entry_point`` may be supplied to load an already selected
        :class:`EntryPoint`; otherwise :meth:`entry` performs selection.
        See :func:`load_managed_entry` for the conflict policies.
        """
        selected = entry_point or self.entry(name, group=group)
        return load_managed_entry(selected, policy=policy)


def managed_entry(
    paths: str | os.PathLike[str] | Iterable[str | os.PathLike[str]],
    name: str,
    *,
    group: str | None = None,
    policy: ConflictPolicy = _ISOLATE,
) -> ManagedLoadResult:
    """One-shot local discovery + bound loading for a named managed entry.

    This is the shortest form of the convention::

        result = managed_entry(approved_dir, 'demo', group='demo.plugins')
        return result.value()
    """
    discovery = ManagedDiscovery(*_coerce_roots(paths))
    return discovery.load(name, group=group, policy=policy)


def _distribution_root(distribution: IDistribution) -> pathlib.Path | None:
    """Return the filesystem root that contains the distribution's package."""
    locate_file = getattr(distribution, 'locate_file', None)
    if locate_file is None:
        return None
    try:
        located = locate_file('')
    except Exception:
        return None
    try:
        root = pathlib.Path(os.fspath(located))
    except (TypeError, ValueError):
        return None
    return root.resolve() if root.is_dir() else None


def _resolve_module_file(root: pathlib.Path, module: str) -> pathlib.Path | None:
    """Resolve a dotted entry module to its ``.py`` file inside ``root``.

    Supports both ``pkg.mod`` (``root/pkg/mod.py``) and package modules
    (``root/pkg/__init__.py``).
    """
    parts = module.split('.')
    if not parts or any(not part for part in parts):
        return None
    relative = pathlib.Path(*parts)
    candidates = (
        root / relative.with_suffix('.py'),
        root / relative / '__init__.py',
    )
    for candidate in candidates:
        with contextlib.suppress(OSError):
            if candidate.is_file():
                return candidate.resolve()
    return None


def _module_origin(module: ModuleType) -> str | None:
    origin = getattr(module, '__file__', None)
    if isinstance(origin, str) and origin:
        return os.path.realpath(origin)
    return None


def inspect_entry_conflict(entry_point: EntryPoint) -> ModuleConflict | None:
    """Report whether the entry module is already imported from elsewhere.

    This is the diagnostic that exposes the metadata-vs-load gap without
    loading anything: it compares the canonical ``sys.modules`` occupant
    with the module file the selected distribution ships.  Returns
    ``None`` when the name is unoccupied or already occupied by the
    selected distribution's own module.
    """
    distribution = entry_point.dist
    if distribution is None:
        raise ManagedEntryError(
            'entry point is not bound to a Distribution; select it through '
            'managed_entry_points()/ManagedDiscovery first'
        )
    module_name = entry_point.module
    root = _distribution_root(distribution)
    selected_file = (
        _resolve_module_file(root, module_name) if root is not None else None
    )
    return _build_conflict(module_name, sys.modules.get(module_name), selected_file)


def _build_conflict(
    module_name: str,
    existing: ModuleType | None,
    selected_file: pathlib.Path | None,
) -> ModuleConflict | None:
    if existing is None:
        return None
    existing_file = _module_origin(existing)
    if selected_file is not None and existing_file is not None:
        try:
            if pathlib.Path(existing_file).resolve() == selected_file:
                return None
        except OSError:
            pass
    return ModuleConflict(
        module=module_name,
        existing_file=existing_file,
        selected_file=str(selected_file) if selected_file is not None else None,
        existing_module=existing,
    )


def _load_module_from_file(module_name: str, file_path: pathlib.Path) -> ModuleType:
    """Load a module object directly from ``file_path`` under ``module_name``."""
    spec = importlib.util.spec_from_file_location(module_name, file_path)
    if spec is None or spec.loader is None:
        raise ImportError(
            f'cannot build a module spec for {module_name!r} from {file_path}'
        )
    module = importlib.util.module_from_spec(spec)
    sys.modules[module_name] = module
    try:
        spec.loader.exec_module(module)
    except BaseException:
        sys.modules.pop(module_name, None)
        raise
    return module


def _resolve_entry_target(module: ModuleType, attr: str | None) -> Any:
    attrs = filter(None, (attr or '').split('.'))
    return functools.reduce(getattr, attrs, module)


def load_managed_entry(
    entry_point: EntryPoint,
    *,
    policy: ConflictPolicy = _ISOLATE,
) -> ManagedLoadResult:
    """Load an entry point from its bound distribution's own files.

    The entry point must have been produced by :func:`managed_entry_points`
    or :class:`ManagedDiscovery` (so ``entry_point.dist`` is the selected
    distribution).  The entry module is resolved on disk inside that
    distribution's root and loaded by file location, never through a
    ``sys.path`` search.

    Conflict handling for the canonical module name already present in
    ``sys.modules``:

    * ``"isolate"`` (default): the selected module is loaded under a
      private unique alias; the conflicting canonical entry is left
      exactly as the development tool left it.  The result carries the
      :class:`ModuleConflict` and ``resolution="isolated"``.
    * ``"raise"``: raise :class:`ManagedConflictError` carrying the
      :class:`ModuleConflict`; nothing is loaded.
    * ``"replace"``: load the selected file under the canonical name,
      replacing the ``sys.modules`` entry (already-held module objects
      remain valid).  The result carries the conflict and
      ``resolution="replaced"``.

    When no foreign occupant exists the module is loaded under its
    canonical name from the selected file (``resolution="direct"``); when
    ``sys.modules`` already holds the selected distribution's own module it
    is reused (``resolution="reused"``).
    """
    if policy not in _POLICIES:
        raise ValueError(
            f'unknown conflict policy {policy!r}; expected one of {sorted(_POLICIES)}'
        )
    distribution = entry_point.dist
    if distribution is None:
        raise ManagedEntryError(
            'entry point is not bound to a Distribution; obtain it from '
            'managed_entry_points()/ManagedDiscovery so the selected '
            'metadata and files are known'
        )

    module_name = entry_point.module
    root = _distribution_root(distribution)
    selected_file = (
        _resolve_module_file(root, module_name) if root is not None else None
    )
    if selected_file is None:
        raise ManagedEntryError(
            f'cannot resolve entry module {module_name!r} to a file inside '
            f'the selected distribution {distribution!r} '
            f'(root={str(root) if root is not None else None!r})'
        )

    existing = sys.modules.get(module_name)
    conflict = _build_conflict(module_name, existing, selected_file)

    if conflict is not None and policy == _RAISE:
        raise ManagedConflictError(conflict)

    resolution: str
    loaded_name = module_name

    if conflict is None and existing is not None:
        loaded_module = existing
        resolution = 'reused'
    elif conflict is not None and policy == _REPLACE:
        loaded_module = _load_module_from_file(module_name, selected_file)
        resolution = 'replaced'
    elif conflict is not None and policy == _ISOLATE:
        alias = (
            f'_importlib_metadata_managed_{uuid.uuid4().hex[:12]}_'
            f'{module_name.split(".")[-1]}'
        )
        loaded_module = _load_module_from_file(alias, selected_file)
        loaded_name = alias
        resolution = 'isolated'
    else:
        loaded_module = _load_module_from_file(module_name, selected_file)
        resolution = 'direct'

    value = _resolve_entry_target(loaded_module, entry_point.attr)
    module_file = _module_origin(loaded_module) or str(selected_file)

    return ManagedLoadResult(
        entry_point=entry_point,
        distribution=distribution,
        loaded_module=loaded_module,
        value=value,
        module=module_name,
        loaded_module_name=loaded_name,
        module_file=module_file,
        distribution_root=str(root) if root is not None else None,
        resolution=resolution,
        conflict=conflict,
        policy=policy,
    )
