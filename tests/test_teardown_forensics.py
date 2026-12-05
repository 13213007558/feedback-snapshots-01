"""Forensic regressions for request teardown versus real resource close.

Service logs commonly say "database connection released" as soon as a request
returns. With Flask-SQLAlchemy-Lite that one line conflates three moments that
do not have to coincide, especially for async sessions:

1. Application context end -- the request context pops and Flask runs the
   registered teardown callbacks. This only proves the *context* ended; by
   itself it proves nothing about a connection being back in the pool.
2. Sync session release -- ``_close_sessions`` calls the blocking
   :meth:`Session.close <sqlalchemy.orm.Session.close>` on the request thread,
   which synchronously returns its connection to the pool.
3. Async real close -- ``_close_async_sessions`` awaits
   :meth:`AsyncSession.close <sqlalchemy.ext.asyncio.AsyncSession.close>`. Under
   a WSGI worker Flask wraps that coroutine with asgiref ``async_to_sync`` and
   runs it on a separate event-loop thread, so the real close (and the pool
   ``checkin``) happens later and off the request thread.

The tests below use local stand-ins only (an in-process Flask test client, file
SQLite, a queue pool and gated ``close`` methods). They record real,
independently observable artifacts -- pool ``checkout``/``checkin`` events,
executing thread ids, the exception handed to teardown, and the identity of the
session handed to a second request -- instead of trusting one teardown log
line. They are deterministic and rerunnable.

Cross-thread note: the request runs on a worker thread while the test thread
drives a second request. The extension's attributes (``db.async_engine`` etc.)
resolve through Flask's ``current_app`` and therefore only work inside an app
context. The harness captures direct engine references up front so the test
thread never touches a context-bound proxy.
"""

from __future__ import annotations

import asyncio
import os
import threading
import typing as t
from pathlib import Path

import pytest
import sqlalchemy as sa
from flask import Flask
from sqlalchemy import event
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import Session

from flask_sqlalchemy_lite import SQLAlchemy
from flask_sqlalchemy_lite._extension import _close_async_sessions
from flask_sqlalchemy_lite._extension import _close_sessions


class Timeline:
    """Append-only record of ordered events and the thread that observed each."""

    def __init__(self) -> None:
        self.events: list[tuple[str, int]] = []

    def add(self, label: str) -> None:
        self.events.append((label, threading.get_ident()))

    def labels(self) -> list[str]:
        return [label for label, _thread_id in self.events]

    def thread_of(self, label: str) -> int:
        for candidate, thread_id in self.events:
            if candidate == label:
                return thread_id

        raise KeyError(label)


class ForensicHarness:
    """App, extension, direct engine references and an observed timeline."""

    def __init__(
        self,
        app: Flask,
        db: SQLAlchemy,
        timeline: Timeline,
        async_engine: sa.Engine,
        sync_engine: sa.Engine,
    ) -> None:
        self.app = app
        self.db = db
        self.timeline = timeline
        # Direct references: safe to read from the test thread without an app
        # context, unlike ``db.async_engine`` which goes through current_app.
        self.async_engine = async_engine
        self.sync_engine = sync_engine
        self.client = app.test_client()


def _harness(tmp_path: Path) -> t.Iterator[ForensicHarness]:
    db_path = os.fspath(tmp_path / "forensic.db")
    app = Flask(__name__)
    app.config |= {
        "TESTING": True,
        "SQLALCHEMY_ENGINES": {"default": "sqlite:///" + db_path},
        "SQLALCHEMY_ASYNC_ENGINES": {
            "default": {
                "url": "sqlite+aiosqlite:///" + db_path,
                # StaticPool keeps and reuses a single connection and cannot
                # report a checkout count; a queue pool exposes the real
                # acquire/release lifecycle we need to observe.
                "poolclass": sa.pool.AsyncAdaptedQueuePool,
            }
        },
    }
    db = SQLAlchemy(app)
    timeline = Timeline()

    with app.app_context():
        async_engine = db.async_engine.sync_engine
        sync_engine = db.engine

    event.listen(async_engine, "checkout", lambda *args: timeline.add("async checkout"))
    event.listen(async_engine, "checkin", lambda *args: timeline.add("async checkin"))
    event.listen(sync_engine, "checkout", lambda *args: timeline.add("sync checkout"))
    event.listen(sync_engine, "checkin", lambda *args: timeline.add("sync checkin"))

    harness = ForensicHarness(app, db, timeline, async_engine, sync_engine)
    yield harness

    # Dispose both engines so aiosqlite worker connections are closed and no
    # ResourceWarning leaks across tests. The async engine must be disposed on
    # a fresh event loop (its dispose is a coroutine); do not reuse the asgiref
    # loop thread, whose Flask request context has already been torn down.
    sync_engine.dispose()

    async def _dispose_async() -> None:
        async_engines = db.async_engines

        for engine in async_engines.values():
            await engine.dispose()

    with app.app_context():
        asyncio.run(_dispose_async())


@pytest.fixture
def forensic_harness(tmp_path: Path) -> t.Iterator[ForensicHarness]:
    yield from _harness(tmp_path)


def _gate_async_close(
    timeline: Timeline, monkeypatch: pytest.MonkeyPatch
) -> tuple[threading.Event, threading.Event]:
    """Make ``AsyncSession.close`` pause until the test releases it.

    Returns ``(started, release)``: ``started`` fires once the real teardown has
    entered the close on the event-loop thread; setting ``release`` lets it
    finish. This is the local stand-in for "async close is still pending".
    """
    started = threading.Event()
    release = threading.Event()
    original = AsyncSession.close

    async def gated_close(self: AsyncSession) -> None:
        timeline.add("async close enter")
        started.set()
        assert release.wait(timeout=10), "async close was never released"
        timeline.add("async close resume")
        await original(self)
        timeline.add("async close done")

    monkeypatch.setattr(AsyncSession, "close", gated_close)
    return started, release


def _trace_sync_close(
    timeline: Timeline,
    monkeypatch: pytest.MonkeyPatch,
    tracked: t.Container[Session],
) -> None:
    """Trace only the standalone sync session(s) in ``tracked``.

    ``AsyncSession.close`` internally closes its own wrapped ``sync_session``,
    which would otherwise appear as an extra :meth:`Session.close` on the
    event-loop thread. Filtering on object identity keeps the forensic timeline
    limited to sessions the extension's ``_close_sessions`` actually manages.
    """
    original = Session.close

    def traced_close(self: Session) -> None:
        if self not in tracked:
            original(self)
            return

        timeline.add("sync close enter")
        original(self)
        timeline.add("sync close done")

    monkeypatch.setattr(Session, "close", traced_close)


def test_teardown_registration_order() -> None:
    """The extension registers sync then async teardown; Flask pops in reverse.

    Establishing the registration contract up front is what makes the ordering
    observations in the other tests meaningful.
    """
    app = Flask(__name__)
    app.config |= {
        "SQLALCHEMY_ENGINES": {"default": "sqlite://"},
        "SQLALCHEMY_ASYNC_ENGINES": {"default": "sqlite+aiosqlite://"},
    }
    SQLAlchemy(app)

    assert app.teardown_appcontext_funcs == [
        _close_sessions,
        _close_async_sessions,
    ]
    # Flask iterates in reverse, so the async teardown is awaited first.
    assert list(reversed(app.teardown_appcontext_funcs)) == [
        _close_async_sessions,
        _close_sessions,
    ]


def test_normal_request_real_close_order_and_threads(
    forensic_harness: ForensicHarness, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A normal async request: prove the full close sequence and its threads.

    The view runs on asgiref's event-loop worker thread, which here is also the
    thread that runs the whole blocking WSGI request. The awaited async teardown
    closes the async session on that same worker thread, which is what returns
    the connection (pool ``checkin``). The sync teardown afterwards runs on that
    request thread too, but only after the awaited async close has finished. A
    single teardown log line cannot separate these moments or threads.
    """
    harness = forensic_harness
    app, db, timeline = harness.app, harness.db, harness.timeline
    started, release = _gate_async_close(timeline, monkeypatch)

    captured: dict[str, t.Any] = {}
    tracked_sync_sessions: set[Session] = set()

    @app.route("/first")
    async def first() -> dict[str, int]:
        timeline.add("view enter")
        session = db.async_session
        captured["async_session"] = session
        await session.execute(sa.text("select 1"))
        # Also touch a standalone sync session so its teardown is observable.
        sync_session = db.get_session("forensic-sync")
        tracked_sync_sessions.add(sync_session)
        sync_session.execute(sa.text("select 1"))
        timeline.add("view exit")
        return {"session": id(session)}

    # Trace only the standalone sync session, not the async session's internal
    # sync_session (which AsyncSession.close closes on the event-loop thread).
    _trace_sync_close(timeline, monkeypatch, tracked_sync_sessions)

    # Run the request on a worker thread so its blocking async_to_sync can wait
    # on the gated close while this test thread inspects the paused state.
    response: dict[str, t.Any] = {}

    def call_first() -> None:
        response.update(harness.client.get("/first").get_json())

    worker = threading.Thread(target=call_first)
    worker.start()
    assert started.wait(10), "async teardown never reached AsyncSession.close"

    # Observation point A: the view has returned and teardown has entered the
    # async close, but the connection is still checked out because it is paused.
    request_thread = worker.ident
    async_close_thread = timeline.thread_of("async close enter")
    assert async_close_thread != request_thread
    assert harness.async_engine.pool.checkedout() == 1
    assert "async checkin" not in timeline.labels()

    release.set()
    worker.join(10)
    assert not worker.is_alive()

    # Observation point B: only the awaited close returns the connection.
    assert harness.async_engine.pool.checkedout() == 0
    labels = timeline.labels()
    assert labels.index("async checkout") < labels.index("view exit")
    assert labels.index("view exit") < labels.index("async close enter")
    assert labels.index("async close enter") < labels.index("async checkin")
    assert labels.index("async checkin") < labels.index("async close done")
    # The sync session is released after the async teardown, on the request
    # thread, and its own connection checkin follows its close.
    assert labels.index("async close done") < labels.index("sync close enter")
    assert labels.index("sync close enter") < labels.index("sync checkin")
    assert timeline.thread_of("sync close enter") == request_thread
    assert timeline.thread_of("async checkin") == async_close_thread
    assert response == {"session": id(captured["async_session"])}


def test_second_request_gets_a_fresh_session_while_first_close_pending(
    forensic_harness: ForensicHarness, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Pause the first request's async close until a second request has started.

    While the first async session is still open, the second request starts and
    must (1) observe the first connection still checked out, proving context end
    did not release it, and (2) receive a brand new session object rather than
    the first request's session. Releasing the gate then checks the connection
    back in. No single teardown log line can substitute for these two facts.
    """
    harness = forensic_harness
    app, db, timeline = harness.app, harness.db, harness.timeline
    started, release = _gate_async_close(timeline, monkeypatch)

    captured: dict[str, t.Any] = {}
    second_seen: dict[str, t.Any] = {}

    @app.route("/first")
    async def first() -> dict[str, int]:
        session = db.async_session
        captured["async_session"] = session
        await session.execute(sa.text("select 1"))
        return {"session": id(session)}

    @app.route("/second")
    def second() -> dict[str, t.Any]:
        timeline.add("second view enter")
        # The first request's connection must still be held at this instant.
        second_seen["checkedout"] = harness.async_engine.pool.checkedout()
        # A new request gets its own sync session, never the first async one.
        new_session = db.session
        second_seen["sync_session"] = new_session
        timeline.add("second view exit")
        return {"sync_session": id(new_session)}

    worker = threading.Thread(
        target=lambda: captured.update(
            first_response=harness.client.get("/first").get_json()
        )
    )
    worker.start()
    assert started.wait(10), "first async close never started"

    # The second request runs on this thread while the first close is suspended.
    second_response = harness.client.get("/second").get_json()
    checkedout_at_release = harness.async_engine.pool.checkedout()

    release.set()
    worker.join(10)
    assert not worker.is_alive()

    # Confirmed resource: one connection still checked out while close pending.
    assert second_seen["checkedout"] == 1
    assert checkedout_at_release == 1
    # Confirmed handoff: a distinct session object for the second request.
    new_session = second_seen["sync_session"]
    assert isinstance(new_session, Session)
    assert new_session is not captured["async_session"]
    assert second_response == {"sync_session": id(new_session)}
    # After the gate opens the held connection is finally returned.
    assert harness.async_engine.pool.checkedout() == 0
    assert "async checkin" in timeline.labels()
    assert timeline.labels().index("second view enter") < timeline.labels().index(
        "async checkin"
    )


def test_exception_path_still_closes_and_passes_exc_to_both_teardowns(
    forensic_harness: ForensicHarness, monkeypatch: pytest.MonkeyPatch
) -> None:
    """An exception in the view still releases the connection on teardown.

    Both teardown callbacks receive the same exception object, and the async
    session's awaited close still checks the connection back in. This proves the
    cleanup is driven by context pop, not by a successful response. Under
    ``TESTING`` the test client re-raises the view exception, so the request is
    wrapped in ``pytest.raises``; teardown still runs before it propagates.
    """
    harness = forensic_harness
    app, db, timeline = harness.app, harness.db, harness.timeline
    seen_exc: dict[str, BaseException | None] = {}

    # Wrap the extension's own teardown callables while preserving behavior.
    original_async = _close_async_sessions
    original_sync = _close_sessions

    async def spy_async(exc: BaseException | None) -> None:
        seen_exc["async"] = exc
        timeline.add("async teardown got exc")
        await original_async(exc)

    def spy_sync(exc: BaseException | None) -> None:
        seen_exc["sync"] = exc
        timeline.add("sync teardown got exc")
        original_sync(exc)

    app.teardown_appcontext_funcs[:] = [spy_sync, spy_async]

    class Boom(Exception):
        pass

    @app.route("/boom")
    async def boom() -> str:
        session = db.async_session
        await session.execute(sa.text("select 1"))
        timeline.add("view raising")
        raise Boom("kaboom")

    with pytest.raises(Boom):
        harness.client.get("/boom")

    assert isinstance(seen_exc["async"], Boom)
    assert isinstance(seen_exc["sync"], Boom)
    assert seen_exc["async"] is seen_exc["sync"]
    # The connection checked out by the failed view is returned regardless of
    # the error, via the awaited async close.
    assert harness.async_engine.pool.checkedout() == 0
    labels = timeline.labels()
    assert labels.index("view raising") < labels.index("async checkin")
    assert "async checkin" in labels
