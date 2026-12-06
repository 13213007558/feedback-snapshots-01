from __future__ import annotations

import typing as t

import pytest
import sqlalchemy as sa
import sqlalchemy.orm as sa_orm
from flask import Flask
from werkzeug.exceptions import NotFound

from flask_sqlalchemy import SQLAlchemy
from flask_sqlalchemy.pagination import Pagination


class RangePagination(Pagination):
    def __init__(
        self, total: int | None = 150, page: int = 1, per_page: int = 10
    ) -> None:
        if total is None:
            self._data = range(150)
        else:
            self._data = range(total)

        super().__init__(total=total, page=page, per_page=per_page)

        if total is None:
            self.total = None

    def _query_items(self) -> list[t.Any]:
        first = self._query_offset
        last = first + self.per_page + 1
        return list(self._data[first:last])

    def _query_count(self) -> int:
        return len(self._data)


def test_first_page() -> None:
    p = RangePagination()
    assert p.page == 1
    assert p.per_page == 10
    assert p.total == 150
    assert p.pages == 15
    assert not p.has_prev
    assert p.prev_num is None
    assert p.has_next
    assert p.next_num == 2


def test_last_page() -> None:
    p = RangePagination(page=15)
    assert p.page == 15
    assert p.has_prev
    assert p.prev_num == 14
    assert not p.has_next
    assert p.next_num is None


def test_item_numbers_first_page() -> None:
    p = RangePagination()
    p.items = list(range(10))
    assert p.first == 1
    assert p.last == 10


def test_item_numbers_last_page() -> None:
    p = RangePagination(page=15)
    p.items = list(range(5))
    assert p.first == 141
    assert p.last == 145


def test_item_numbers_0() -> None:
    p = RangePagination(total=0)
    assert p.first == 0
    assert p.last == 0


@pytest.mark.parametrize("total", [0, None])
def test_0_pages(total: int | None) -> None:
    p = RangePagination(total=total)
    assert p.pages == 0
    assert not p.has_prev
    assert not p.has_next


@pytest.mark.parametrize(
    ("page", "expect"),
    [
        (1, [1, 2, 3, 4, 5, None, 14, 15]),
        (2, [1, 2, 3, 4, 5, 6, None, 14, 15]),
        (3, [1, 2, 3, 4, 5, 6, 7, None, 14, 15]),
        (4, [1, 2, 3, 4, 5, 6, 7, 8, None, 14, 15]),
        (5, [1, 2, 3, 4, 5, 6, 7, 8, 9, None, 14, 15]),
        (6, [1, 2, None, 4, 5, 6, 7, 8, 9, 10, None, 14, 15]),
        (7, [1, 2, None, 5, 6, 7, 8, 9, 10, 11, None, 14, 15]),
        (8, [1, 2, None, 6, 7, 8, 9, 10, 11, 12, None, 14, 15]),
        (9, [1, 2, None, 7, 8, 9, 10, 11, 12, 13, 14, 15]),
        (10, [1, 2, None, 8, 9, 10, 11, 12, 13, 14, 15]),
        (11, [1, 2, None, 9, 10, 11, 12, 13, 14, 15]),
        (12, [1, 2, None, 10, 11, 12, 13, 14, 15]),
        (13, [1, 2, None, 11, 12, 13, 14, 15]),
        (14, [1, 2, None, 12, 13, 14, 15]),
        (15, [1, 2, None, 13, 14, 15]),
    ],
)
def test_iter_pages(page: int, expect: list[int | None]) -> None:
    p = RangePagination(page=page)
    assert list(p.iter_pages()) == expect


def test_iter_0_pages() -> None:
    p = RangePagination(total=0)
    assert list(p.iter_pages()) == []


@pytest.mark.parametrize("page", [1, 2, 3, 4])
def test_iter_pages_short(page: int) -> None:
    p = RangePagination(page=page, total=40)
    assert list(p.iter_pages()) == [1, 2, 3, 4]


class _PaginateCallable:
    def __init__(self, app: Flask, db: SQLAlchemy, Todo: t.Any) -> None:
        self.app = app
        self.db = db
        self.Todo = Todo

    def __call__(
        self,
        page: int | None = None,
        per_page: int | None = None,
        max_per_page: int | None = None,
        error_out: bool = True,
        count: bool = True,
    ) -> Pagination:
        qs = {"page": page, "per_page": per_page}
        with self.app.test_request_context(query_string=qs):
            return self.db.paginate(
                self.db.select(self.Todo),
                max_per_page=max_per_page,
                error_out=error_out,
                count=count,
            )


@pytest.fixture
def paginate(app: Flask, db: SQLAlchemy, Todo: t.Any) -> _PaginateCallable:
    with app.app_context():
        for i in range(1, 251):
            db.session.add(Todo(title=f"task {i}"))

        db.session.commit()

    return _PaginateCallable(app, db, Todo)


def test_paginate(paginate: _PaginateCallable) -> None:
    p = paginate()
    assert p.page == 1
    assert p.per_page == 20
    assert len(p.items) == 20
    assert p.total == 250
    assert p.pages == 13


def test_paginate_qs(paginate: _PaginateCallable) -> None:
    p = paginate(page=2, per_page=10)
    assert p.page == 2
    assert p.per_page == 10


def test_paginate_max(paginate: _PaginateCallable) -> None:
    p = paginate(per_page=100, max_per_page=50)
    assert p.per_page == 50


@pytest.mark.usefixtures("app_ctx")
def test_next_page_size(paginate: _PaginateCallable) -> None:
    p = paginate(per_page=110, max_per_page=250)
    assert p.page == 1
    assert p.per_page == 110
    p = p.next()
    assert p.page == 2
    assert p.per_page == 110


def test_no_count(paginate: _PaginateCallable) -> None:
    p = paginate(count=False)
    assert p.total is None


@pytest.mark.parametrize(
    ("page", "per_page"), [("abc", None), (None, "abc"), (0, None), (None, -1)]
)
def test_error_out(paginate: _PaginateCallable, page: t.Any, per_page: t.Any) -> None:
    with pytest.raises(NotFound):
        paginate(page=page, per_page=per_page)


@pytest.mark.usefixtures("app_ctx")
def test_no_items_404(db: SQLAlchemy, Todo: t.Any) -> None:
    p = db.paginate(db.select(Todo))
    assert len(p.items) == 0

    with pytest.raises(NotFound):
        db.paginate(db.select(Todo), page=2)


def _paginate_models(db: SQLAlchemy) -> tuple[t.Any, t.Any]:
    if issubclass(db.Model, sa_orm.MappedAsDataclass):

        class Customer(db.Model):
            id: sa_orm.Mapped[int] = sa_orm.mapped_column(
                sa.Integer, primary_key=True, init=False
            )
            name: sa_orm.Mapped[str] = sa_orm.mapped_column(sa.String, init=False)

        class Event(db.Model):
            id: sa_orm.Mapped[int] = sa_orm.mapped_column(
                sa.Integer, primary_key=True, init=False
            )
            customer_id: sa_orm.Mapped[int] = sa_orm.mapped_column(
                sa.ForeignKey(Customer.id), init=False
            )
            score: sa_orm.Mapped[int] = sa_orm.mapped_column(sa.Integer, init=False)
            kind: sa_orm.Mapped[str] = sa_orm.mapped_column(sa.String, init=False)

    elif issubclass(db.Model, (sa_orm.DeclarativeBase, sa_orm.DeclarativeBaseNoMeta)):

        class Customer(db.Model):  # type: ignore[no-redef]
            id: sa_orm.Mapped[int] = sa_orm.mapped_column(sa.Integer, primary_key=True)
            name: sa_orm.Mapped[str] = sa_orm.mapped_column(sa.String)

        class Event(db.Model):  # type: ignore[no-redef]
            id: sa_orm.Mapped[int] = sa_orm.mapped_column(sa.Integer, primary_key=True)
            customer_id: sa_orm.Mapped[int] = sa_orm.mapped_column(
                sa.ForeignKey(Customer.id)
            )
            score: sa_orm.Mapped[int] = sa_orm.mapped_column(sa.Integer)
            kind: sa_orm.Mapped[str] = sa_orm.mapped_column(sa.String)

    else:

        class Customer(db.Model):  # type: ignore[no-redef]
            id = sa.Column(sa.Integer, primary_key=True)
            name = sa.Column(sa.String)

        class Event(db.Model):  # type: ignore[no-redef]
            id = sa.Column(sa.Integer, primary_key=True)
            customer_id = sa.Column(sa.Integer, sa.ForeignKey(Customer.id))
            score = sa.Column(sa.Integer)
            kind = sa.Column(sa.String)

    return Customer, Event


def _add(db: SQLAlchemy, model: t.Any, **values: t.Any) -> t.Any:
    item = model()

    for key, value in values.items():
        setattr(item, key, value)

    db.session.add(item)
    return item


@pytest.fixture
def paginate_models(db: SQLAlchemy) -> tuple[t.Any, t.Any]:
    Customer, Event = _paginate_models(db)
    db.create_all()
    _add(db, Customer, id=1, name="alpha")
    _add(db, Customer, id=2, name="beta")
    _add(db, Customer, id=3, name="gamma")
    _add(db, Customer, id=4, name="delta")
    _add(db, Customer, id=5, name="epsilon")
    _add(db, Customer, id=6, name="zeta")
    _add(db, Customer, id=7, name="eta")
    _add(db, Event, id=11, customer_id=1, score=30, kind="kept")
    _add(db, Event, id=12, customer_id=1, score=10, kind="kept")
    _add(db, Event, id=21, customer_id=3, score=20, kind="kept")
    _add(db, Event, id=22, customer_id=3, score=20, kind="kept")
    _add(db, Event, id=31, customer_id=4, score=20, kind="kept")
    _add(db, Event, id=41, customer_id=5, score=20, kind="kept")
    _add(db, Event, id=51, customer_id=6, score=100, kind="blocked")
    _add(db, Event, id=52, customer_id=7, score=40, kind="kept")
    _add(db, Event, id=53, customer_id=7, score=15, kind="blocked")
    db.session.commit()
    return Customer, Event


def _joined_select(
    db: SQLAlchemy, Customer: t.Any, Event: t.Any, *, order_by: t.Any
) -> sa.sql.Select[t.Any]:
    blocked_customers = sa.select(Event.customer_id).where(Event.kind == "blocked")

    return (  # type: ignore[no-any-return]
        db.select(Customer)
        .outerjoin(Event, Event.customer_id == Customer.id)
        .where(Customer.id.notin_(blocked_customers))
        .order_by(order_by)
    )


@pytest.mark.usefixtures("app_ctx")
def test_paginate_per_entity_reads_joined_rows_by_entity(
    db: SQLAlchemy, paginate_models: tuple[t.Any, t.Any]
) -> None:
    Customer, Event = paginate_models
    select = _joined_select(
        db, Customer, Event, order_by=Event.score.desc().nulls_last()
    )

    pages: list[int] = []
    page = db.paginate(select, per_page=2, per_entity=True)
    assert page.total == 5
    assert page.pages == 3
    assert page.first == 1
    assert page.last == 2
    assert [item.id for item in page.items] == [1, 3]
    pages.extend(item.id for item in page.items)

    page = page.next()
    assert page.page == 2
    assert page.total == 5
    assert page.first == 3
    assert page.last == 4
    assert [item.id for item in page.items] == [4, 5]
    pages.extend(item.id for item in page.items)

    page = page.next()
    assert page.page == 3
    assert page.total == 5
    assert not page.has_next
    assert page.next_num is None
    assert page.first == 5
    assert page.last == 5
    assert [item.id for item in page.items] == [2]
    pages.extend(item.id for item in page.items)

    assert pages == [1, 3, 4, 5, 2]
    assert all(isinstance(item, Customer) for item in page.items)


@pytest.mark.usefixtures("app_ctx")
def test_paginate_per_entity_empty_page(
    db: SQLAlchemy, paginate_models: tuple[t.Any, t.Any]
) -> None:
    Customer, Event = paginate_models
    select = _joined_select(
        db, Customer, Event, order_by=Event.score.desc().nulls_last()
    )
    page = db.paginate(select, page=4, per_page=2, per_entity=True, error_out=False)
    assert page.total == 5
    assert page.pages == 3
    assert page.first == 0
    assert page.last == 0
    assert page.items == []


@pytest.mark.usefixtures("app_ctx")
def test_paginate_per_entity_keeps_tie_order_across_pages(
    db: SQLAlchemy, paginate_models: tuple[t.Any, t.Any]
) -> None:
    Customer, Event = paginate_models
    select = _joined_select(db, Customer, Event, order_by=Event.score.desc())

    seen: list[int] = []

    for page_number in range(1, 6):
        page = db.paginate(
            select, page=page_number, per_page=1, per_entity=True, error_out=False
        )
        seen.extend(item.id for item in page.items)

    assert seen == [1, 3, 4, 5, 2]


@pytest.mark.usefixtures("app_ctx")
def test_paginate_per_entity_multiple_tie_breakers(
    db: SQLAlchemy, paginate_models: tuple[t.Any, t.Any]
) -> None:
    Customer, Event = paginate_models
    blocked_customers = sa.select(Event.customer_id).where(Event.kind == "blocked")
    select = (
        db.select(Customer)
        .outerjoin(Event, Event.customer_id == Customer.id)
        .where(Customer.id.notin_(blocked_customers))
        .order_by(Event.score.desc(), Customer.name.desc())
    )

    seen: list[int] = []

    for page_number in range(1, 6):
        page = db.paginate(
            select, page=page_number, per_page=1, per_entity=True, error_out=False
        )
        seen.extend(item.id for item in page.items)

    assert seen == [1, 3, 5, 4, 2]


@pytest.mark.usefixtures("app_ctx")
def test_paginate_default_still_paginates_sql_rows(
    db: SQLAlchemy, paginate_models: tuple[t.Any, t.Any]
) -> None:
    Customer, Event = paginate_models
    select = _joined_select(db, Customer, Event, order_by=Customer.id)

    page = db.paginate(select, per_page=3)

    assert page.total == 7
    assert page.pages == 3
    assert [item.id for item in page.items] == [1, 2]


@pytest.mark.usefixtures("app_ctx")
def test_paginate_no_join_per_entity_matches_existing_behavior(
    db: SQLAlchemy, Todo: t.Any
) -> None:
    db.session.add_all(Todo(title=f"task {index}") for index in range(5))
    db.session.commit()
    select = db.select(Todo).order_by(Todo.id)

    plain = db.paginate(select, per_page=2)
    by_entity = db.paginate(select, per_page=2, per_entity=True)

    assert plain.total == by_entity.total == 5
    assert plain.pages == by_entity.pages == 3
    assert [item.id for item in plain.items] == [1, 2]
    assert [item.id for item in by_entity.items] == [1, 2]
