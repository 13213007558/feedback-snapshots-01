# Copyright Amethyst Reese
# Licensed under the MIT license

import sqlite3
from collections.abc import AsyncIterator, Iterable
from typing import Any, Callable, Optional, Sequence, TYPE_CHECKING, Union

if TYPE_CHECKING:
    from .core import Connection


_Description = tuple[tuple[str, None, None, None, None, None, None], ...]
_Projection = Optional[tuple[str, ...]]
_ProjectionArg = Union[None, str, Sequence[str]]


def _normalize_projection(value: _ProjectionArg) -> _Projection:
    if value is None:
        return None
    if isinstance(value, str):
        labels = (value,)
    else:
        labels = tuple(value)

    if not all(isinstance(label, str) for label in labels):
        raise TypeError("projection labels must be strings")

    unique: list[str] = []
    for label in labels:
        if label not in unique:
            unique.append(label)
    return tuple(unique)


def _quote_identifier(name: str) -> str:
    if "\x00" in name:
        raise ValueError("projection labels must not contain null characters")
    return '"' + name.replace('"', '""') + '"'


def _select_shape_sql(labels: Sequence[str]) -> str:
    return "SELECT " + ", ".join(
        "NULL AS " + _quote_identifier(label) for label in labels
    )


def _match_projection(
    description: Sequence[tuple[Any, ...]], labels: Sequence[str]
) -> tuple[tuple[int, ...], _Description]:
    """Map public labels onto the result columns SQLite actually returned.

    The projection is a label allowlist.  Every result column carrying one of
    the requested labels is public, in the order SQLite returned it.  A result
    may therefore legitimately expose the same public label more than once.
    Columns whose labels were not requested stay out of both the public rows
    and the public metadata.
    """
    available = tuple(column[0] for column in description)
    missing = [label for label in labels if label not in available]
    if missing:
        names = ", ".join(repr(label) for label in missing)
        raise sqlite3.ProgrammingError(f"no columns named {names} in projected result")

    public = set(labels)
    indices = tuple(index for index, name in enumerate(available) if name in public)
    projected = tuple(
        (available[index], None, None, None, None, None, None) for index in indices
    )
    return indices, projected


class Cursor:
    def __init__(self, conn: "Connection", cursor: sqlite3.Cursor) -> None:
        self.iter_chunk_size = conn._iter_chunk_size
        self._conn = conn
        self._cursor = cursor
        self._projection: _Projection = None
        self._projection_indices: Optional[tuple[int, ...]] = None
        self._projection_description: Optional[_Description] = None
        self._shape_cursor: Optional[sqlite3.Cursor] = None
        self._shape_labels: Optional[tuple[str, ...]] = None
        self._shape_dirty = False

    def __aiter__(self) -> AsyncIterator[sqlite3.Row]:
        """The cursor proxy is also an async iterator."""
        return self._fetch_chunked()

    async def _fetch_chunked(self):
        while True:
            rows = await self.fetchmany(self.iter_chunk_size)
            if not rows:
                return
            for row in rows:
                yield row

    async def _execute(self, fn, *args, **kwargs):
        """Execute the given function on the shared connection's thread."""
        return await self._conn._execute(fn, *args, **kwargs)

    def _invalidate_result(self) -> None:
        """Forget the previous result's projection on the caller's thread."""
        self._projection_indices = None
        self._projection_description = None
        self._shape_dirty = True

    def _close_shape_cursor(self) -> None:
        """Close the shape cursor.  Must run on the connection worker thread."""
        shape_cursor = self._shape_cursor
        self._shape_cursor = None
        self._shape_labels = None
        self._shape_dirty = False
        if shape_cursor is not None:
            shape_cursor.close()

    def _resolve_projection(self) -> tuple[tuple[int, ...], Optional[sqlite3.Cursor]]:
        """Resolve the public projection on the connection worker thread."""
        projection = self._projection
        if projection is None:
            return (), None

        if self._projection_indices is None:
            description = self._cursor.description
            if not description:
                raise sqlite3.ProgrammingError(
                    "projection requires a result set with columns"
                )
            indices, projected = _match_projection(description, projection)
            self._projection_indices = indices
            self._projection_description = projected

        indices = self._projection_indices
        assert indices is not None
        projected = self._projection_description
        assert projected is not None

        labels = tuple(column[0] for column in projected)
        factory = self._cursor.row_factory
        if factory is not None and (self._shape_dirty or self._shape_labels != labels):
            self._close_shape_cursor()
            shape_cursor = self._cursor.connection.cursor()
            shape_cursor.row_factory = None
            if labels:
                shape_cursor.execute(_select_shape_sql(labels))
            self._shape_cursor = shape_cursor
            self._shape_labels = labels
            self._shape_dirty = False
        return indices, self._shape_cursor

    def _fetch_raw(self, method: Callable[..., Any], *args: Any) -> Any:
        """Fetch rows before the external row_factory can observe them."""
        factory = self._cursor.row_factory
        if factory is None:
            return method(*args)

        self._cursor.row_factory = None
        try:
            return method(*args)
        finally:
            self._cursor.row_factory = factory

    @staticmethod
    def _project(rows: Iterable[Any], indices: Sequence[int]) -> list[tuple[Any, ...]]:
        return [tuple(row[index] for index in indices) for row in rows]

    @staticmethod
    def _apply_factory(
        rows: list[tuple[Any, ...]],
        factory: Optional[Callable[[sqlite3.Cursor, tuple], object]],
        shape_cursor: Optional[sqlite3.Cursor],
    ) -> list[Any]:
        if factory is None:
            return rows
        assert shape_cursor is not None
        return [factory(shape_cursor, row) for row in rows]

    def _prepare_fetch(
        self,
    ) -> tuple[tuple[int, ...], Optional[sqlite3.Cursor], Optional[Callable]]:
        indices, shape_cursor = self._resolve_projection()
        return indices, shape_cursor, self._cursor.row_factory

    async def execute(
        self,
        sql: str,
        parameters: Optional[Iterable[Any]] = None,
        *,
        projection: _ProjectionArg = None,
    ) -> "Cursor":
        """Execute the given query."""
        if parameters is None:
            parameters = []
        if projection is not None:
            self.projection = projection

        def execute() -> None:
            self._cursor.execute(sql, parameters)
            self._projection_indices = None
            self._projection_description = None
            self._shape_dirty = True

        await self._execute(execute)
        return self

    async def executemany(
        self, sql: str, parameters: Iterable[Iterable[Any]]
    ) -> "Cursor":
        """Execute the given multiquery."""

        def executemany() -> None:
            self._cursor.executemany(sql, parameters)
            self._projection_indices = None
            self._projection_description = None
            self._shape_dirty = True

        await self._execute(executemany)
        return self

    async def executescript(self, sql_script: str) -> "Cursor":
        """Execute a user script."""

        def executescript() -> None:
            self._cursor.executescript(sql_script)
            self._projection_indices = None
            self._projection_description = None
            self._shape_dirty = True

        await self._execute(executescript)
        return self

    async def fetchone(self) -> Optional[sqlite3.Row]:
        """Fetch a single row."""
        if self._projection is None:
            return await self._execute(self._cursor.fetchone)

        def fetchone():
            indices, shape_cursor, factory = self._prepare_fetch()
            row = self._fetch_raw(self._cursor.fetchone)
            if row is None:
                return None
            projected = tuple(row[index] for index in indices)
            return self._apply_factory([projected], factory, shape_cursor)[0]

        return await self._execute(fetchone)

    async def fetchmany(self, size: Optional[int] = None) -> Iterable[sqlite3.Row]:
        """Fetch up to `cursor.arraysize` number of rows."""
        args: tuple[int, ...] = ()
        if size is not None:
            args = (size,)

        if self._projection is None:
            return await self._execute(self._cursor.fetchmany, *args)

        def fetchmany():
            indices, shape_cursor, factory = self._prepare_fetch()
            rows = self._fetch_raw(self._cursor.fetchmany, *args)
            return self._apply_factory(
                self._project(rows, indices), factory, shape_cursor
            )

        return await self._execute(fetchmany)

    async def fetchall(self) -> Iterable[sqlite3.Row]:
        """Fetch all remaining rows."""
        if self._projection is None:
            return await self._execute(self._cursor.fetchall)

        def fetchall():
            indices, shape_cursor, factory = self._prepare_fetch()
            rows = self._fetch_raw(self._cursor.fetchall)
            return self._apply_factory(
                self._project(rows, indices), factory, shape_cursor
            )

        return await self._execute(fetchall)

    async def close(self) -> None:
        """Close the cursor."""

        def close() -> None:
            try:
                self._close_shape_cursor()
            finally:
                self._cursor.close()

        await self._execute(close)

    def project(self, *labels: _ProjectionArg) -> "Cursor":
        """Select the public result columns for this cursor."""
        if not labels:
            self.projection = None
        elif len(labels) == 1 and not isinstance(labels[0], str):
            self.projection = labels[0]
        else:
            self.projection = labels  # type: ignore[assignment]
        return self

    @property
    def projection(self) -> _Projection:
        return self._projection

    @projection.setter
    def projection(self, value: _ProjectionArg) -> None:
        self._projection = _normalize_projection(value)
        self._invalidate_result()

    @property
    def rowcount(self) -> int:
        return self._cursor.rowcount

    @property
    def lastrowid(self) -> Optional[int]:
        return self._cursor.lastrowid

    @property
    def arraysize(self) -> int:
        return self._cursor.arraysize

    @arraysize.setter
    def arraysize(self, value: int) -> None:
        self._cursor.arraysize = value

    @property
    def description(self) -> Optional[_Description]:
        if self._projection is None:
            return self._cursor.description

        if self._projection_description is None:
            description = self._cursor.description
            if not description:
                raise sqlite3.ProgrammingError(
                    "projection requires a result set with columns"
                )
            indices, projected = _match_projection(description, self._projection)
            self._projection_indices = indices
            self._projection_description = projected
        return self._projection_description

    @property
    def row_factory(self) -> Optional[Callable[[sqlite3.Cursor, sqlite3.Row], object]]:
        return self._cursor.row_factory

    @row_factory.setter
    def row_factory(self, factory: Optional[type]) -> None:
        self._cursor.row_factory = factory

    @property
    def connection(self) -> sqlite3.Connection:
        return self._cursor.connection

    async def __aenter__(self):
        return self

    async def __aexit__(self, exc_type, exc_val, exc_tb):
        await self.close()
