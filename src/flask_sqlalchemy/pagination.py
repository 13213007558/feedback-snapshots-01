from __future__ import annotations

import typing as t
from math import ceil

import sqlalchemy as sa
import sqlalchemy.orm as sa_orm
from flask import abort
from flask import request
from sqlalchemy.sql import operators

_ORDER_MODIFIERS = (
    operators.desc_op,
    operators.asc_op,
    operators.nulls_first_op,
    operators.nulls_last_op,
)


class Pagination:
    """Apply an offset and limit to the query based on the current page and number of
    items per page.

    Don't create pagination objects manually. They are created by
    :meth:`.SQLAlchemy.paginate` and :meth:`.Query.paginate`.

    This is a base class, a subclass must implement :meth:`_query_items` and
    :meth:`_query_count`. Those methods will use arguments passed as ``kwargs`` to
    perform the queries.

    :param page: The current page, used to calculate the offset. Defaults to the
        ``page`` query arg during a request, or 1 otherwise.
    :param per_page: The maximum number of items on a page, used to calculate the
        offset and limit. Defaults to the ``per_page`` query arg during a request,
        or 20 otherwise.
    :param max_per_page: The maximum allowed value for ``per_page``, to limit a
        user-provided value. Use ``None`` for no limit. Defaults to 100.
    :param error_out: Abort with a ``404 Not Found`` error if no items are returned
        and ``page`` is not 1, or if ``page`` or ``per_page`` is less than 1, or if
        either are not ints.
    :param count: Calculate the total number of values by issuing an extra count
        query. For very complex queries this may be inaccurate or slow, so it can be
        disabled and set manually if necessary.
    :param kwargs: Information about the query to paginate. Different subclasses will
        require different arguments.

    .. versionchanged:: 3.0
        Iterating over a pagination object iterates over its items.

    .. versionchanged:: 3.0
        Creating instances manually is not a public API.
    """

    def __init__(
        self,
        page: int | None = None,
        per_page: int | None = None,
        max_per_page: int | None = 100,
        error_out: bool = True,
        count: bool = True,
        **kwargs: t.Any,
    ) -> None:
        self._query_args = kwargs
        page, per_page = self._prepare_page_args(
            page=page,
            per_page=per_page,
            max_per_page=max_per_page,
            error_out=error_out,
        )

        self.page: int = page
        """The current page."""

        self.per_page: int = per_page
        """The maximum number of items on a page."""

        self.max_per_page: int | None = max_per_page
        """The maximum allowed value for ``per_page``."""

        items = self._query_items()

        if not items and page != 1 and error_out:
            abort(404)

        self.items: list[t.Any] = items
        """The items on the current page. Iterating over the pagination object is
        equivalent to iterating over the items.
        """

        if count:
            total = self._query_count()
        else:
            total = None

        self.total: int | None = total
        """The total number of items across all pages."""

    @staticmethod
    def _prepare_page_args(
        *,
        page: int | None = None,
        per_page: int | None = None,
        max_per_page: int | None = None,
        error_out: bool = True,
    ) -> tuple[int, int]:
        if request:
            if page is None:
                try:
                    page = int(request.args.get("page", 1))
                except (TypeError, ValueError):
                    if error_out:
                        abort(404)

                    page = 1

            if per_page is None:
                try:
                    per_page = int(request.args.get("per_page", 20))
                except (TypeError, ValueError):
                    if error_out:
                        abort(404)

                    per_page = 20
        else:
            if page is None:
                page = 1

            if per_page is None:
                per_page = 20

        if max_per_page is not None:
            per_page = min(per_page, max_per_page)

        if page < 1:
            if error_out:
                abort(404)
            else:
                page = 1

        if per_page < 1:
            if error_out:
                abort(404)
            else:
                per_page = 20

        return page, per_page

    @property
    def _query_offset(self) -> int:
        """The index of the first item to query, passed to ``offset()``.

        :meta private:

        .. versionadded:: 3.0
        """
        return (self.page - 1) * self.per_page

    def _query_items(self) -> list[t.Any]:
        """Execute the query to get the items on the current page.

        Uses init arguments stored in :attr:`_query_args`.

        :meta private:

        .. versionadded:: 3.0
        """
        raise NotImplementedError

    def _query_count(self) -> int:
        """Execute the query to get the total number of items.

        Uses init arguments stored in :attr:`_query_args`.

        :meta private:

        .. versionadded:: 3.0
        """
        raise NotImplementedError

    @property
    def first(self) -> int:
        """The number of the first item on the page, starting from 1, or 0 if there are
        no items.

        .. versionadded:: 3.0
        """
        if len(self.items) == 0:
            return 0

        return (self.page - 1) * self.per_page + 1

    @property
    def last(self) -> int:
        """The number of the last item on the page, starting from 1, inclusive, or 0 if
        there are no items.

        .. versionadded:: 3.0
        """
        first = self.first
        return max(first, first + len(self.items) - 1)

    @property
    def pages(self) -> int:
        """The total number of pages."""
        if self.total == 0 or self.total is None:
            return 0

        return ceil(self.total / self.per_page)

    @property
    def has_prev(self) -> bool:
        """``True`` if this is not the first page."""
        return self.page > 1

    @property
    def prev_num(self) -> int | None:
        """The previous page number, or ``None`` if this is the first page."""
        if not self.has_prev:
            return None

        return self.page - 1

    def prev(self, *, error_out: bool = False) -> Pagination:
        """Query the :class:`Pagination` object for the previous page.

        :param error_out: Abort with a ``404 Not Found`` error if no items are returned
            and ``page`` is not 1, or if ``page`` or ``per_page`` is less than 1, or if
            either are not ints.
        """
        p = type(self)(
            page=self.page - 1,
            per_page=self.per_page,
            error_out=error_out,
            count=False,
            **self._query_args,
        )
        p.total = self.total
        return p

    @property
    def has_next(self) -> bool:
        """``True`` if this is not the last page."""
        return self.page < self.pages

    @property
    def next_num(self) -> int | None:
        """The next page number, or ``None`` if this is the last page."""
        if not self.has_next:
            return None

        return self.page + 1

    def next(self, *, error_out: bool = False) -> Pagination:
        """Query the :class:`Pagination` object for the next page.

        :param error_out: Abort with a ``404 Not Found`` error if no items are returned
            and ``page`` is not 1, or if ``page`` or ``per_page`` is less than 1, or if
            either are not ints.
        """
        p = type(self)(
            page=self.page + 1,
            per_page=self.per_page,
            max_per_page=self.max_per_page,
            error_out=error_out,
            count=False,
            **self._query_args,
        )
        p.total = self.total
        return p

    def iter_pages(
        self,
        *,
        left_edge: int = 2,
        left_current: int = 2,
        right_current: int = 4,
        right_edge: int = 2,
    ) -> t.Iterator[int | None]:
        """Yield page numbers for a pagination widget. Skipped pages between the edges
        and middle are represented by a ``None``.

        For example, if there are 20 pages and the current page is 7, the following
        values are yielded.

        .. code-block:: python

            1, 2, None, 5, 6, 7, 8, 9, 10, 11, None, 19, 20

        :param left_edge: How many pages to show from the first page.
        :param left_current: How many pages to show left of the current page.
        :param right_current: How many pages to show right of the current page.
        :param right_edge: How many pages to show from the last page.

        .. versionchanged:: 3.0
            Improved efficiency of calculating what to yield.

        .. versionchanged:: 3.0
            ``right_current`` boundary is inclusive.

        .. versionchanged:: 3.0
            All parameters are keyword-only.
        """
        pages_end = self.pages + 1

        if pages_end == 1:
            return

        left_end = min(1 + left_edge, pages_end)
        yield from range(1, left_end)

        if left_end == pages_end:
            return

        mid_start = max(left_end, self.page - left_current)
        mid_end = min(self.page + right_current + 1, pages_end)

        if mid_start - left_end > 0:
            yield None

        yield from range(mid_start, mid_end)

        if mid_end == pages_end:
            return

        right_start = max(mid_end, pages_end - right_edge)

        if right_start - mid_end > 0:
            yield None

        yield from range(right_start, pages_end)

    def __iter__(self) -> t.Iterator[t.Any]:
        yield from self.items


class SelectPagination(Pagination):
    """Returned by :meth:`.SQLAlchemy.paginate`. Takes ``select`` and ``session``
    arguments in addition to the :class:`Pagination` arguments.

    When ``per_entity`` is enabled, the select is expected to select a model
    class. One row per primary key is kept before applying the page limit and
    offset, so joined rows for the same entity do not create short pages or an
    incorrect total.

    .. versionadded:: 3.0
    """

    def _query_items(self) -> list[t.Any]:
        select = self._query_args["select"]
        session = self._query_args["session"]

        if self._query_args.get("per_entity", False):
            select = self._entity_select(select)
            select = select.limit(self.per_page).offset(self._query_offset)
        else:
            select = select.limit(self.per_page).offset(self._query_offset)

        return list(session.execute(select).unique().scalars())

    def _query_count(self) -> int:
        select = self._query_args["select"]
        session = self._query_args["session"]

        if self._query_args.get("per_entity", False):
            count = self._entity_count(select)
        else:
            count = sa.select(sa.func.count()).select_from(
                select.options(sa_orm.lazyload("*")).order_by(None).subquery()
            )

        out = session.execute(count).scalar()
        return out  # type: ignore[no-any-return]

    def _entity_rows(
        self, select: sa.sql.Select[t.Any]
    ) -> tuple[
        t.Any,
        list[sa.ColumnElement[t.Any]],
        list[str],
        list[tuple[str, list[t.Any]]],
        sa.sql.Subquery,
    ]:
        """Rank rows per entity and keep the first row for each primary key.

        The statement ranks each entity's rows with the original ordering and
        a primary key tie-breaker, then keeps one row per primary key. The
        returned labels and modifiers let the item and count queries use the
        same stable order.

        :meta private:
        """
        entity: t.Any = select.column_descriptions[0]["entity"]
        inspected = sa.inspect(entity)
        primary_keys: list[sa.ColumnElement[t.Any]] = [
            inspected.selectable.c[column.key]
            for column in inspected.mapper.primary_key
        ]
        pk_labels = [f"_fsa_pk_{i}" for i in range(len(primary_keys))]
        order_exprs = list(select._order_by_clauses)
        sort_columns: list[sa.ColumnElement[t.Any]] = []
        sort_order: list[tuple[str, list[t.Any]]] = []

        for index, order_expr in enumerate(order_exprs):
            expr, modifiers = _unwrap_order(order_expr)
            label = f"_fsa_order_{index}"
            sort_columns.append(expr.label(label))
            sort_order.append((label, modifiers))

        base = (
            select.options(sa_orm.lazyload("*")).order_by(None).limit(None).offset(None)
        )
        rank = (
            sa.func.row_number()
            .over(
                partition_by=primary_keys,
                order_by=[*order_exprs, *[pk.asc() for pk in primary_keys]],
            )
            .label("_fsa_row_number")
        )
        ranked = base.with_only_columns(
            *[pk.label(name) for pk, name in zip(primary_keys, pk_labels)],
            *sort_columns,
            rank,
            maintain_column_froms=True,
        ).subquery("_fsa_ranked")
        deduped = (
            sa.select(
                *[ranked.c[name] for name in pk_labels],
                *[ranked.c[name] for name, _ in sort_order],
            )
            .where(ranked.c._fsa_row_number == 1)
            .subquery("_fsa_deduped")
        )

        return entity, primary_keys, pk_labels, sort_order, deduped

    def _entity_select(self, select: sa.sql.Select[t.Any]) -> sa.sql.Select[t.Any]:
        """Select full entities in the deduplicated, stable entity order.

        :meta private:
        """
        entity, primary_keys, pk_labels, sort_order, deduped = self._entity_rows(select)
        conditions = [
            primary_key == deduped.c[name]
            for primary_key, name in zip(primary_keys, pk_labels)
        ]
        out = sa.select(entity).join(deduped, sa.and_(*conditions))

        for name, modifiers in sort_order:
            out = out.order_by(_apply_order(deduped.c[name], modifiers))

        for name in pk_labels:
            out = out.order_by(deduped.c[name].asc())

        return out

    def _entity_count(self, select: sa.sql.Select[t.Any]) -> sa.sql.Select[t.Any]:
        """Count the same deduplicated entity rows used for items.

        :meta private:
        """
        _, _, _, _, deduped = self._entity_rows(select)
        return sa.select(sa.func.count()).select_from(deduped)


def _unwrap_order(
    expr: sa.ColumnElement[t.Any],
) -> tuple[sa.ColumnElement[t.Any], list[t.Any]]:
    modifiers = []

    while (
        isinstance(expr, sa.sql.elements.UnaryExpression)
        and expr.modifier in _ORDER_MODIFIERS
    ):
        modifiers.append(expr.modifier)
        expr = expr.element

    return expr, modifiers


def _apply_order(
    expr: sa.ColumnElement[t.Any], modifiers: list[t.Any]
) -> sa.ColumnElement[t.Any]:
    for modifier in reversed(modifiers):
        if modifier is _ORDER_MODIFIERS[0]:
            expr = expr.desc()
        elif modifier is _ORDER_MODIFIERS[1]:
            expr = expr.asc()
        elif modifier is _ORDER_MODIFIERS[2]:
            expr = expr.nulls_first()
        elif modifier is _ORDER_MODIFIERS[3]:
            expr = expr.nulls_last()

    return expr


class QueryPagination(Pagination):
    """Returned by :meth:`.Query.paginate`. Takes a ``query`` argument in addition to
    the :class:`Pagination` arguments.

    .. versionadded:: 3.0
    """

    def _query_items(self) -> list[t.Any]:
        query = self._query_args["query"]
        out = query.limit(self.per_page).offset(self._query_offset).all()
        return out  # type: ignore[no-any-return]

    def _query_count(self) -> int:
        # Query.count automatically disables eager loads
        out = self._query_args["query"].order_by(None).count()
        return out  # type: ignore[no-any-return]
