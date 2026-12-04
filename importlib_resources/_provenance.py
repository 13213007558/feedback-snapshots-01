"""
Optional provenance receipts for merged (namespace) resource paths.

A namespace package may be *multihomed*: several directories on the path
contribute entries under the same package name. :class:`~.readers.MultiplexedPath`
presents those fragments as one merged tree, hiding which fragment actually
supplies an entry. This module is an opt-in layer on top of that merge that
records, for every logical entry, where it came from.

Nothing in the default loading path imports this module. A receipt is only
collected when a caller explicitly wraps a traversable in a
:class:`ResourceProvenance` (or calls the convenience helpers), so ordinary
:func:`files` / :func:`open_binary` behavior is unchanged.
"""

from __future__ import annotations

import enum
import itertools
import operator
import pathlib
from collections.abc import Iterator, Sequence
from typing import Any, BinaryIO, Literal, TextIO, overload

from . import abc
from .abc import Traversable
from .readers import MultiplexedPath

__all__ = ['ResourceProvenance', 'Receipt', 'ReceiptState', 'trace_resources']


class ReceiptState(enum.Enum):
    """Lifecycle stage recorded on a :class:`Receipt`."""

    listed = 'listed'
    opened = 'opened'


class Receipt:
    """
    Provenance record for one logical entry of a merged tree.

    A receipt answers two audit questions: *where* does an entry live, and
    *how far* has it been used. ``origins`` lists every fragment that
    contributes an entry under :attr:`name` (in merge order); :attr:`source`
    is the single fragment that actually wins the merge and therefore backs
    reads. :attr:`state` distinguishes an entry that was merely listed from
    one whose bytes were opened.
    """

    __slots__ = ('path', 'name', 'origins', 'source', 'state')

    def __init__(
        self,
        path: str,
        origins: Sequence[Traversable],
        source: Traversable,
        state: ReceiptState = ReceiptState.listed,
    ) -> None:
        self.path = path
        self.name = path.rpartition('/')[2]
        self.origins = tuple(origins)
        self.source = source
        self.state = state

    @property
    def is_listed(self) -> bool:
        """True if the entry was encountered during a directory listing."""
        return self.state is ReceiptState.listed

    @property
    def is_opened(self) -> bool:
        """True if the winning fragment was actually opened for reading."""
        return self.state is ReceiptState.opened

    def mark_opened(self) -> None:
        self.state = ReceiptState.opened

    def __repr__(self) -> str:
        return (
            f'Receipt(path={self.path!r}, state={self.state.name}, '
            f'source={self.source!r}, origins={len(self.origins)})'
        )


class TracedPath(abc.Traversable):
    """
    A :class:`~.abc.Traversable` view that reports provenance as it is used.

    It mirrors the merge represented by a :class:`MultiplexedPath` while
    holding a reference back to its :class:`ResourceProvenance` ledger so that
    listing and opening events are recorded as receipts.
    """

    def __init__(
        self,
        provenance: ResourceProvenance,
        fragments: Sequence[Traversable],
        relpath: str,
        receipt: Receipt,
    ) -> None:
        self._provenance = provenance
        self._fragments = tuple(fragments)
        self._relpath = relpath
        self._receipt = receipt

    @property
    def receipt(self) -> Receipt:
        return self._receipt

    @property
    def name(self) -> str:
        return self._receipt.name

    def is_dir(self) -> bool:
        return self._select().is_dir()

    def is_file(self) -> bool:
        return self._select().is_file()

    def iterdir(self) -> Iterator[TracedPath]:
        return self._provenance._iterdir(self)

    def joinpath(self, *descendants: abc.StrPath) -> TracedPath:
        if not descendants:
            return self
        return self._provenance._joinpath(self, descendants)

    @overload
    def open(self, mode: Literal['r'] = 'r', *args: Any, **kwargs: Any) -> TextIO: ...

    @overload
    def open(self, mode: Literal['rb'], *args: Any, **kwargs: Any) -> BinaryIO: ...

    def open(self, mode: str = 'r', *args: Any, **kwargs: Any) -> TextIO | BinaryIO:
        return self._provenance._open(self, mode, args, kwargs)

    def _select(self) -> Traversable:
        """The fragment that wins the merge at this location."""
        return self._provenance._select(self._fragments)

    def __repr__(self) -> str:
        return f'TracedPath({self._relpath!r}, {self._receipt!r})'


class ResourceProvenance:
    """
    Collect :class:`Receipt` objects while traversing a merged resource tree.

    Construct one around the :class:`~.abc.Traversable` returned by
    :func:`files` for a (typically namespace) package, then walk :attr:`root`
    like any other traversable. Each entry is recorded exactly once, keyed by
    its path relative to the anchor; opening an entry advances its receipt
    from :data:`ReceiptState.listed` to :data:`ReceiptState.opened`.
    """

    def __init__(self, anchor: Traversable) -> None:
        fragments = self._fragments_of(anchor)
        name = anchor.name
        root_receipt = Receipt(name, fragments, self._select(fragments))
        self._by_path: dict[str, Receipt] = {}
        self.root = TracedPath(self, fragments, name, root_receipt)
        self._by_path[name] = root_receipt

    @staticmethod
    def _fragments_of(anchor: Traversable) -> tuple[Traversable, ...]:
        """Return the underlying fragments backing a (possibly merged) path."""
        if isinstance(anchor, MultiplexedPath):
            return tuple(anchor._paths)
        return (anchor,)

    @staticmethod
    def _unwrap(fragments: Sequence[Traversable]) -> tuple[Traversable, ...]:
        """Flatten any merged paths back into their individual fragments."""
        return tuple(
            part
            for fragment in fragments
            for part in (
                fragment._paths
                if isinstance(fragment, MultiplexedPath)
                else (fragment,)
            )
        )

    @staticmethod
    def _group(children: Sequence[Traversable]) -> list[list[Traversable]]:
        by_name = operator.attrgetter('name')
        ordered = sorted(children, key=by_name)
        groups = itertools.groupby(ordered, key=by_name)
        return [list(locs) for _, locs in groups]

    def _select(self, fragments: Sequence[Traversable]) -> Traversable:
        """
        Pick the fragment that wins the merge.

        Mirrors :meth:`MultiplexedPath._follow`: a file/directory clash is
        resolved in favor of the first entry in merge order, and several
        directories also collapse onto the first. A receipt's ``source`` only
        needs the concrete fragment that backs reads; ``origins`` keeps every
        contributing fragment.
        """
        return fragments[0]

    def _iterdir(self, node: TracedPath) -> Iterator[TracedPath]:
        children = [
            child
            for fragment in node._fragments
            if fragment.is_dir()
            for child in self._safe_iterdir(fragment)
        ]
        for group in self._group(children):
            yield self._materialize(node, group)

    @staticmethod
    def _safe_iterdir(fragment: Traversable) -> Iterator[Traversable]:
        # A fragment that loses a file/directory clash may be a file where a
        # directory is expected; its iterdir() is simply not applicable.
        try:
            return iter(fragment.iterdir())
        except (NotADirectoryError, FileNotFoundError):
            return iter(())

    def _materialize(
        self,
        parent: TracedPath,
        group: Sequence[Traversable],
    ) -> TracedPath:
        name = group[0].name
        relpath = f'{parent._relpath}/{name}'
        fragments = self._unwrap(group)
        receipt = self._by_path.get(relpath)
        if receipt is None:
            receipt = Receipt(relpath, fragments, self._select(fragments))
            self._by_path[relpath] = receipt
        return TracedPath(self, fragments, relpath, receipt)

    def _joinpath(
        self,
        node: TracedPath,
        descendants: Sequence[abc.StrPath],
    ) -> TracedPath:
        names = itertools.chain.from_iterable(
            path.parts for path in map(pathlib.PurePosixPath, descendants)
        )
        current = node
        for name in names:
            current = self._descend(current, name)
        return current

    def _descend(self, node: TracedPath, name: str) -> TracedPath:
        relpath = f'{node._relpath}/{name}'
        existing = self._by_path.get(relpath)
        group = [
            child
            for fragment in node._fragments
            if fragment.is_dir()
            for child in self._safe_iterdir(fragment)
            if child.name == name
        ]
        if not group:
            raise abc.TraversalError('Target not found during traversal.', name)
        fragments = self._unwrap(group)
        if existing is not None:
            return TracedPath(self, fragments, relpath, existing)
        receipt = Receipt(relpath, fragments, self._select(fragments))
        self._by_path[relpath] = receipt
        return TracedPath(self, fragments, relpath, receipt)

    def _open(
        self,
        node: TracedPath,
        mode: str,
        args: tuple[Any, ...],
        kwargs: dict[str, Any],
    ) -> TextIO | BinaryIO:
        # ``source`` is always a concrete fragment; opening a directory simply
        # raises the same OSError the underlying traversable would raise.
        opener = node._receipt.source.open
        stream: TextIO | BinaryIO = opener(mode, *args, **kwargs)  # type: ignore[call-overload]
        node._receipt.mark_opened()
        return stream

    def receipts(self) -> Iterator[Receipt]:
        """Yield every receipt collected so far, in first-seen order."""
        return iter(self._by_path.values())

    def receipt(self, *path_names: abc.StrPath) -> Receipt:
        """
        Return the receipt for an entry, traversing (and recording) it if
        it has not been listed yet.
        """
        return self.root.joinpath(*path_names).receipt

    @overload
    def open(
        self,
        *path_names: abc.StrPath,
        mode: Literal['r'] = 'r',
        **kwargs: Any,
    ) -> TextIO: ...

    @overload
    def open(
        self,
        *path_names: abc.StrPath,
        mode: Literal['rb'],
        **kwargs: Any,
    ) -> BinaryIO: ...

    def open(
        self,
        *path_names: abc.StrPath,
        mode: str = 'r',
        **kwargs: Any,
    ) -> TextIO | BinaryIO:
        """Open an entry by relative path, recording an opened receipt."""
        return self.root.joinpath(*path_names).open(mode, **kwargs)  # type: ignore[call-overload]


def trace_resources(anchor: Traversable) -> ResourceProvenance:
    """
    Wrap a resource traversable to capture provenance receipts.

    Typical use with a namespace package::

        provenance = trace_resources(files('some_namespace'))
        for entry in provenance.root.iterdir():
            print(entry.receipt)
    """
    return ResourceProvenance(anchor)
