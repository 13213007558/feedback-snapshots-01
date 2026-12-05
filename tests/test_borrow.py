from __future__ import annotations

import typing as t

import pytest
import sqlalchemy as sa
from flask import Flask
from sqlalchemy import event
from sqlalchemy import orm

from flask_sqlalchemy_lite import BorrowedSession
from flask_sqlalchemy_lite import BorrowedSessionContextError
from flask_sqlalchemy_lite import BorrowedSessionExpiredError
from flask_sqlalchemy_lite import BorrowedSessionReleasedError
from flask_sqlalchemy_lite import SQLAlchemy


class _Marker(orm.DeclarativeBase):
    pass


class First(_Marker):
    __tablename__ = "first"
    id: orm.Mapped[int] = orm.mapped_column(primary_key=True)
    name: orm.Mapped[str]


class Second(_Marker):
    __tablename__ = "second"
    id: orm.Mapped[int] = orm.mapped_column(primary_key=True)
    name: orm.Mapped[str]


@pytest.fixture
def apps(app: Flask, db: SQLAlchemy) -> t.Iterator[tuple[Flask, Flask]]:
    """Two applications sharing one extension and separate databases."""
    other = Flask(f"{app.name}-other", instance_path=f"{app.instance_path}-other")
    other.config |= {
        "TESTING": True,
        "SQLALCHEMY_ENGINES": {"default": "sqlite://"},
        "SQLALCHEMY_ASYNC_ENGINES": {"default": "sqlite+aiosqlite://"},
    }
    db.init_app(other)
    yield app, other
    with app.app_context():
        engines = list(db.engines.values())

    with other.app_context():
        engines += list(db.engines.values())

    for engine in engines:
        engine.dispose()


def _execute_count(engine: sa.Engine) -> list[str]:
    statements: list[str] = []

    @event.listens_for(engine, "before_cursor_execute")
    def _record(
        conn: sa.Connection,
        cursor: t.Any,
        statement: str,
        parameters: t.Any,
        context: t.Any,
        executemany: bool,
    ) -> None:
        statements.append(statement)

    return statements


def test_borrow_isolated_to_borrowing_context(
    db: SQLAlchemy, apps: tuple[Flask, Flask]
) -> None:
    """A borrow held while switching apps is refused before executing SQL, and
    remains usable after returning to the original context.

    The two apps have distinct engines, and each SQL statement is recorded so
    the test can prove the refused call never reached either database.
    """
    app, other = apps

    with app.app_context():
        first_engine = db.engine
        statements = _execute_count(first_engine)
        borrowed = db.borrow_session()
        assert isinstance(borrowed, BorrowedSession)
        assert borrowed.execute(sa.text("select 1")).scalar() == 1
        assert len(statements) == 1

        # Switch to another app while the original context is still pushed.
        with other.app_context():
            other_engine = db.engine
            assert other_engine is not first_engine

            before = len(statements)
            with pytest.raises(BorrowedSessionContextError):
                borrowed.execute(sa.text("select 2"))
            assert len(statements) == before

            # The second app can borrow its own session independently.
            second = db.borrow_session()
            assert second is not borrowed
            assert second.execute(sa.text("select 3")).scalar() == 3

        # Returning to the original context restores the borrow's permission.
        assert borrowed.execute(sa.text("select 4")).scalar() == 4
        assert len(statements) == 2

    # The context has ended, so the old reference is permanently unusable and
    # cannot quietly open a new connection for the next app.
    with other.app_context():
        with pytest.raises(BorrowedSessionExpiredError):
            borrowed.execute(sa.text("select 5"))


def test_borrow_released_on_close(db: SQLAlchemy, apps: tuple[Flask, Flask]) -> None:
    """Closing a borrow releases it permanently even inside the original
    context. SQLAlchemy sessions normally reset and can be reused after close;
    a borrowed session must not start a new transaction.
    """
    app, _ = apps

    with app.app_context():
        engine = db.engine
        statements = _execute_count(engine)

        with db.borrow_session() as borrowed:
            assert borrowed.execute(sa.text("select 1")).scalar() == 1

        before = len(statements)

        with pytest.raises(BorrowedSessionReleasedError):
            borrowed.execute(sa.text("select 2"))

        assert len(statements) == before

        # A new borrow is not the released instance.
        replacement = db.borrow_session()
        assert replacement is not borrowed
        assert replacement.execute(sa.text("select 3")).scalar() == 3


def test_borrow_expires_with_context(db: SQLAlchemy, apps: tuple[Flask, Flask]) -> None:
    """The borrow ends automatically when the borrowing context ends. Pushing
    the same context object again does not revive it.
    """
    app, other = apps
    context = app.app_context()
    context.push()
    borrowed = db.borrow_session("named")
    assert borrowed.execute(sa.text("select 1")).scalar() == 1
    context.pop()

    with pytest.raises(BorrowedSessionExpiredError):
        borrowed.execute(sa.text("select 2"))

    # Re-entering the same AppContext object is still a different life.
    context.push()

    with pytest.raises(BorrowedSessionExpiredError):
        borrowed.execute(sa.text("select 3"))

    context.pop()

    with other.app_context():
        with pytest.raises(BorrowedSessionExpiredError):
            borrowed.execute(sa.text("select 4"))


def test_borrow_cached_by_name(db: SQLAlchemy, apps: tuple[Flask, Flask]) -> None:
    app, _ = apps

    with app.app_context():
        borrowed = db.borrow_session()
        assert db.borrow_session() is borrowed
        other_borrow = db.borrow_session("other")
        assert db.borrow_session("other") is other_borrow
        assert other_borrow is not borrowed


def test_borrow_orm_operations(db: SQLAlchemy, apps: tuple[Flask, Flask]) -> None:
    """ORM operations go through the same guard as Core statements."""
    app, _ = apps

    with app.app_context():
        _Marker.metadata.create_all(db.engine)
        borrowed = db.borrow_session()
        borrowed.add(First(id=1, name="a"))
        assert borrowed.get(First, 1).name == "a"
        borrowed.commit()

    with app.app_context():
        borrowed = db.borrow_session()
        assert borrowed.scalar(sa.select(sa.func.count(First.id))) == 1


def test_borrow_sessionmaker_unchanged(
    db: SQLAlchemy, apps: tuple[Flask, Flask]
) -> None:
    """The ordinary sessionmaker still creates normal sessions that can be
    closed and reused. Borrowing does not configure or replace it.
    """
    app, _ = apps

    with app.app_context():
        session = db.sessionmaker()
        assert not isinstance(session, BorrowedSession)
        assert session.execute(sa.text("select 1")).scalar() == 1
        session.close()
        # Ordinary SQLAlchemy close semantics remain: the session can reopen.
        assert session.execute(sa.text("select 2")).scalar() == 2
        session.close()


def test_borrow_custom_session_class(app: Flask) -> None:
    """A configured custom session class is preserved by the borrow."""
    session_class = type("CustomSession", (orm.Session,), {})
    own_db = SQLAlchemy(app, session_options={"class_": session_class})
    with app.app_context():
        borrowed = own_db.borrow_session()
        assert isinstance(borrowed, session_class)
        assert isinstance(borrowed, BorrowedSession)
        assert borrowed.execute(sa.text("select 1")).scalar() == 1
