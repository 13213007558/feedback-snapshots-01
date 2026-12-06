from __future__ import annotations

import os
import typing as t
from pathlib import Path

import pytest
import sqlalchemy as sa
import sqlalchemy.event as sa_event
import sqlalchemy.orm as sa_orm
from flask import Flask
from flask.ctx import AppContext

from flask_sqlalchemy import SQLAlchemy
from flask_sqlalchemy.record_queries import get_query_report
from flask_sqlalchemy.record_queries import get_recorded_queries
from flask_sqlalchemy.record_queries import QueryReport


@pytest.mark.usefixtures("app_ctx")
def test_query_info(app: Flask) -> None:
    app.config["SQLALCHEMY_RECORD_QUERIES"] = True
    db = SQLAlchemy(app)

    # Copied and pasted from conftest.py
    if issubclass(db.Model, (sa_orm.MappedAsDataclass)):

        class Todo(db.Model):
            id: sa_orm.Mapped[int] = sa_orm.mapped_column(
                sa.Integer, init=False, primary_key=True
            )
            title: sa_orm.Mapped[str] = sa_orm.mapped_column(
                sa.String, nullable=True, default=None
            )

    elif issubclass(db.Model, (sa_orm.DeclarativeBase, sa_orm.DeclarativeBaseNoMeta)):

        class Todo(db.Model):  # type: ignore[no-redef]
            id: sa_orm.Mapped[int] = sa_orm.mapped_column(sa.Integer, primary_key=True)
            title: sa_orm.Mapped[str] = sa_orm.mapped_column(sa.String, nullable=True)

    else:

        class Todo(db.Model):  # type: ignore[no-redef]
            id = sa.Column(sa.Integer, primary_key=True)
            title = sa.Column(sa.String)

    db.create_all()
    db.session.execute(sa.select(Todo).filter(Todo.id < 5)).scalars()
    info = get_recorded_queries()[-1]
    assert info.statement is not None
    assert "SELECT" in info.statement
    assert "FROM todo" in info.statement
    assert info.parameters[0][0] == 5
    assert info.duration == info.end_time - info.start_time
    assert os.path.join("tests", "test_record_queries.py:") in info.location
    assert "(test_query_info)" in info.location


def test_nested_context_reports(app: Flask, tmp_path: Path) -> None:
    app.config["SQLALCHEMY_DATABASE_URI"] = f"sqlite:///{tmp_path / 'test.db'}"
    app.config["SQLALCHEMY_RECORD_QUERIES"] = True
    db = SQLAlchemy(app)

    events: list[tuple[str, str]] = []
    responses: dict[str, t.Any] = {}
    inner_ctxs: list[AppContext] = []
    inner_reports: list[QueryReport] = []

    outer_ctx = app.app_context()
    outer_ctx.push()
    engine = db.engine

    @sa_event.listens_for(engine, "before_cursor_execute", named=True)
    def log_start(statement: str, **kwargs: t.Any) -> None:
        events.append(("start", statement))

    @sa_event.listens_for(engine, "after_cursor_execute", named=True)
    def log_end(statement: str, **kwargs: t.Any) -> None:
        events.append(("end", statement))

    @sa_event.listens_for(engine, "handle_error")
    def log_error(exception_context: sa.engine.ExceptionContext) -> None:
        events.append(("error", exception_context.statement))

    @sa_event.listens_for(engine, "before_cursor_execute", named=True)
    def enter_inner(
        conn: sa.engine.Connection, statement: str, **kwargs: t.Any
    ) -> None:
        if statement != "SELECT 'outer'":
            return

        inner_ctx = app.app_context()
        inner_ctx.push()
        inner_ctxs.append(inner_ctx)

        with pytest.raises(sa.exc.OperationalError) as exc_info:
            conn.exec_driver_sql("SELECT * FROM missing_table")

        responses["inner_error"] = exc_info.value
        responses["inner_rows"] = conn.exec_driver_sql("SELECT 'inner'").scalar()
        responses["inner_internal"] = get_recorded_queries()
        inner_reports.append(get_query_report())
        # The inner context stays active, so the outer query's after_cursor_execute
        # event fires while it is on the stack.

    @sa_event.listens_for(engine, "after_cursor_execute", named=True)
    def exit_inner(statement: str, **kwargs: t.Any) -> None:
        if statement == "SELECT 'outer'":
            inner_ctx = inner_ctxs.pop()
            inner_ctx.pop()

    with engine.connect() as conn:
        responses["outer_rows"] = conn.execute(sa.text("SELECT 'outer'")).scalar()

    responses["outer_internal"] = get_recorded_queries()
    outer_report = get_query_report()
    outer_ctx.pop()

    with app.test_request_context():
        with engine.connect() as conn:
            conn.execute(sa.text("SELECT 'later'"))

        later_report = get_query_report()

    # The app received the expected responses for each query.
    assert responses["outer_rows"] == "outer"
    assert responses["inner_rows"] == "inner"
    assert "missing_table" in str(responses["inner_error"])

    # The engine emitted the interleaved events: the outer query starts first and
    # ends last, with the inner queries in between.
    assert events == [
        ("start", "SELECT 'outer'"),
        ("start", "SELECT * FROM missing_table"),
        ("error", "SELECT * FROM missing_table"),
        ("start", "SELECT 'inner'"),
        ("end", "SELECT 'inner'"),
        ("end", "SELECT 'outer'"),
        ("start", "SELECT 'later'"),
        ("end", "SELECT 'later'"),
    ]

    # The outer report only has the outer query, even though it ended while the
    # inner context was active.
    assert outer_report.query_count == 1
    outer_summary = outer_report.queries[0]
    assert outer_summary.statement == "SELECT 'outer'"
    assert outer_summary.error is None
    assert outer_summary.duration > 0
    assert outer_report.total_duration == outer_summary.duration
    assert outer_report.failures == []

    # The inner report has the failed query and the inner successful query.
    inner_report = inner_reports[0]
    assert inner_report.query_count == 2
    fail_summary, ok_summary = inner_report.queries
    assert fail_summary.statement == "SELECT * FROM missing_table"
    assert fail_summary.error == "execute: OperationalError"
    assert fail_summary.duration >= 0
    assert ok_summary.statement == "SELECT 'inner'"
    assert ok_summary.error is None
    assert ok_summary.duration > 0
    assert inner_report.failures == [fail_summary]
    assert inner_report.total_duration == fail_summary.duration + ok_summary.duration

    # The internal panel still sees the full authorized content.
    outer_internal = responses["outer_internal"]
    assert len(outer_internal) == 1
    assert outer_internal[0].statement == "SELECT 'outer'"
    assert outer_internal[0].duration == outer_summary.duration
    assert os.path.join("tests", "test_record_queries.py:") in (
        outer_internal[0].location
    )
    inner_internal = responses["inner_internal"]
    assert len(inner_internal) == 2
    assert not hasattr(outer_summary, "parameters")

    # Durations match the interleaved engine events: the outer query started first
    # and ended last.
    assert outer_internal[0].start_time <= inner_internal[0].start_time
    assert outer_internal[0].end_time >= inner_internal[1].end_time
    assert outer_summary.duration >= ok_summary.duration

    # The later request gets its own report and does not append to the old ones.
    assert later_report.query_count == 1
    assert later_report.queries[0].statement == "SELECT 'later'"
    assert outer_report.query_count == 1
    assert inner_report.query_count == 2
