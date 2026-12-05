from __future__ import annotations

import typing as t
from dataclasses import dataclass
from dataclasses import field

import sqlalchemy as sa
import sqlalchemy.orm as orm
from flask.globals import _cv_app
from flask.sansio.app import App

if t.TYPE_CHECKING:
    from flask.ctx import AppContext

    from ._extension import _State


class BorrowedSessionError(RuntimeError):
    """Base class for errors raised when a borrowed session can no longer be
    used. A borrowed session is tied to the application context that created
    it. Once it is used from another context, or after that context or the
    session has ended, it is permanently unusable.
    """


class BorrowedSessionReleasedError(BorrowedSessionError):
    """The borrowed session has already been released or closed."""


class BorrowedSessionExpiredError(BorrowedSessionError):
    """The application context that borrowed the session has ended."""


class BorrowedSessionContextError(BorrowedSessionError):
    """The borrowed session is being used in a different application context."""


@dataclass
class _BorrowGuard:
    """The lifecycle of an explicitly borrowed session.

    The guard records the exact app, context, and session that were active
    when the session was borrowed. Every database operation checks the guard
    before SQLAlchemy is allowed to begin a transaction or obtain a
    connection. This prevents an old reference from continuing with the
    engine of whichever app happens to be active later, and prevents
    ``Session.close`` from silently starting a new transaction when the
    session is used again (SQLAlchemy sessions normally reset and can be
    reused after ``close``).
    """

    app: App
    context: AppContext
    name: str
    session: BorrowedSession | None = None
    released: bool = False
    context_ended: bool = False
    tracked: list[_BorrowGuard] = field(default_factory=list)
    registry: dict[str, BorrowedSession] = field(default_factory=dict)

    def check(self, action: str) -> None:
        if self.released:
            if self.context_ended:
                raise BorrowedSessionExpiredError(
                    "The application context that borrowed the session has"
                    f" ended; the old reference cannot {action} or open a new"
                    " connection."
                )

            raise BorrowedSessionReleasedError(
                f"The borrowed session has already been released and cannot {action}."
            )

        try:
            context = _cv_app.get()
        except LookupError:
            raise BorrowedSessionExpiredError(
                "The borrowed session can only be used in the application"
                f" context that borrowed it; it cannot {action} outside that"
                " context."
            ) from None

        if context is not self.context or context.app is not self.app:
            raise BorrowedSessionContextError(
                "The borrowed session belongs to a different application"
                f" context; it cannot {action} here. Borrow a separate session"
                " from the current context."
            )

    def _close_session(self) -> None:
        session = self.session

        if session is None:
            return

        # Closing expunges objects and releases transactional resources, but
        # must not be blocked by the lifecycle guard itself.
        session._sqlalchemy_borrow_closing = True

        try:
            session._close_unchecked()
        finally:
            session._sqlalchemy_borrow_closing = False

    def release(self) -> None:
        if self.released:
            return

        self.released = True
        self._close_session()
        _untrack(self)

    def expire(self) -> None:
        """End the borrow because its application context is being torn down.

        The session is closed, and the old reference is permanently unusable
        even if the same context object is pushed again.
        """
        if self.released:
            return

        self.context_ended = True
        self.released = True
        self._close_session()


class BorrowedSession(orm.Session):
    """A session explicitly borrowed from an application context.

    Use :meth:`SQLAlchemy.borrow_session` to create one. It is an ordinary
    SQLAlchemy session while the exact application context that borrowed it
    is still active. Calling :meth:`close` releases the borrow permanently.
    """

    _sqlalchemy_borrow_guard: _BorrowGuard | None = None
    _sqlalchemy_borrow_closing: bool = False

    def _borrow_check(self, action: str) -> None:
        if self._sqlalchemy_borrow_closing:
            return

        guard = self._sqlalchemy_borrow_guard

        if guard is None:
            raise BorrowedSessionError(
                "This session was not created by 'SQLAlchemy.borrow_session'."
            )

        guard.check(action)

    def _autobegin_t(self, begin: bool = False) -> orm.SessionTransaction:
        self._borrow_check("begin a transaction")
        return super()._autobegin_t(begin=begin)

    def _connection_for_bind(
        self,
        engine: t.Any,
        execution_options: t.Any = None,
        **kw: t.Any,
    ) -> sa.Connection:
        self._borrow_check("obtain a connection")
        return super()._connection_for_bind(engine, execution_options, **kw)

    def _execute_internal(self, *args: t.Any, **kwargs: t.Any) -> t.Any:
        self._borrow_check("execute a statement")
        return super()._execute_internal(*args, **kwargs)

    def get_bind(self, *args: t.Any, **kwargs: t.Any) -> t.Any:
        self._borrow_check("get a bind")
        return super().get_bind(*args, **kwargs)

    def add(self, instance: object, _warn: bool = True) -> None:
        self._borrow_check("add an object")
        super().add(instance, _warn=_warn)

    def add_all(self, instances: t.Iterable[object]) -> None:
        self._borrow_check("add objects")
        super().add_all(instances)

    def delete(self, instance: object) -> None:
        self._borrow_check("delete an object")
        super().delete(instance)

    def merge(self, *args: t.Any, **kwargs: t.Any) -> t.Any:
        self._borrow_check("merge an object")
        return super().merge(*args, **kwargs)

    def merge_all(self, *args: t.Any, **kwargs: t.Any) -> t.Any:
        self._borrow_check("merge objects")
        return super().merge_all(*args, **kwargs)  # type: ignore[misc]

    def flush(self, objects: t.Any = None) -> None:
        self._borrow_check("flush")
        super().flush(objects)

    def commit(self) -> None:
        self._borrow_check("commit")
        super().commit()

    def rollback(self) -> None:
        self._borrow_check("rollback")
        super().rollback()

    def prepare(self) -> None:
        self._borrow_check("prepare")
        super().prepare()

    def begin(self, nested: bool = False) -> orm.SessionTransaction:
        self._borrow_check("begin a transaction")
        return super().begin(nested=nested)

    def begin_nested(self) -> orm.SessionTransaction:
        self._borrow_check("begin a nested transaction")
        return super().begin_nested()

    def invalidate(self) -> None:
        self._borrow_check("invalidate")
        super().invalidate()

    def execute(self, *args: t.Any, **kwargs: t.Any) -> t.Any:
        self._borrow_check("execute a statement")
        return super().execute(*args, **kwargs)

    def scalar(self, *args: t.Any, **kwargs: t.Any) -> t.Any:
        self._borrow_check("execute a statement")
        return super().scalar(*args, **kwargs)

    def scalars(self, *args: t.Any, **kwargs: t.Any) -> t.Any:
        self._borrow_check("execute a statement")
        return super().scalars(*args, **kwargs)

    def get(self, *args: t.Any, **kwargs: t.Any) -> t.Any:
        self._borrow_check("get an object")
        return super().get(*args, **kwargs)

    def get_one(self, *args: t.Any, **kwargs: t.Any) -> t.Any:
        self._borrow_check("get an object")
        return super().get_one(*args, **kwargs)

    def refresh(self, *args: t.Any, **kwargs: t.Any) -> None:
        self._borrow_check("refresh an object")
        super().refresh(*args, **kwargs)

    def expire(self, *args: t.Any, **kwargs: t.Any) -> None:
        self._borrow_check("expire an object")
        super().expire(*args, **kwargs)

    def expire_all(self) -> None:
        self._borrow_check("expire objects")
        super().expire_all()

    def expunge(self, *args: t.Any, **kwargs: t.Any) -> None:
        self._borrow_check("expunge an object")
        super().expunge(*args, **kwargs)

    def expunge_all(self) -> None:
        self._borrow_check("expunge objects")
        super().expunge_all()

    def connection(self, *args: t.Any, **kwargs: t.Any) -> sa.Connection:
        self._borrow_check("obtain a connection")
        return super().connection(*args, **kwargs)

    def query(self, *args: t.Any, **kwargs: t.Any) -> t.Any:
        self._borrow_check("create a query")
        return super().query(*args, **kwargs)

    def _close_unchecked(self) -> None:
        super().close()

    def close(self) -> None:
        guard = self._sqlalchemy_borrow_guard

        if guard is None:
            self._close_unchecked()
        else:
            guard.release()


_borrowed_session_types: dict[type[orm.Session], type[orm.Session]] = {}


def _unwrap_session_class(base: type[orm.Session]) -> type[orm.Session]:
    """Unwrap the subclass that ``sessionmaker`` adds around the configured
    session class. The configured class may be a custom ``class_``.
    """
    if issubclass(base, BorrowedSession):
        return base

    if len(base.__bases__) == 1 and issubclass(base.__bases__[0], orm.Session):
        return base.__bases__[0]

    return base


def _borrowed_session_class(base: type[orm.Session]) -> type[orm.Session]:
    """Create a guarded subclass of the configured session class.

    The extension allows ``session_options['class_']`` to select a custom
    session class. Preserve it rather than replacing it with the default
    :class:`Session`.
    """
    configured = _unwrap_session_class(base)

    if configured is orm.Session:
        return BorrowedSession

    try:
        return _borrowed_session_types[configured]
    except KeyError:
        cls = type("BorrowedSession", (BorrowedSession, configured), {})
        _borrowed_session_types[configured] = cls
        return cls


def _make_borrowed_sessionmaker(
    base: orm.sessionmaker[orm.Session],
) -> orm.sessionmaker[orm.Session]:
    """Make an independent sessionmaker for a borrowed session.

    Copy the configured options without changing the original sessionmaker,
    so the normal ``sessionmaker`` interface keeps its usual create/close
    semantics. ``close_resets_only=False`` makes SQLAlchemy itself reject
    reuse after close in addition to the explicit lifecycle guard.
    """
    options = dict(base.kw)
    bind = options.pop("bind", None)
    options["close_resets_only"] = False
    return orm.sessionmaker(
        bind=bind,
        class_=_borrowed_session_class(base.class_),
        **options,
    )


def _track(guard: _BorrowGuard) -> None:
    from flask import g

    guards: list[_BorrowGuard] = g.setdefault("_sqlalchemy_borrowed_guards", [])
    guards.append(guard)
    guard.tracked = guards

    sessions: dict[str, BorrowedSession] = g.setdefault(
        "_sqlalchemy_borrowed_sessions", {}
    )
    assert guard.session is not None
    sessions[guard.name] = guard.session
    guard.registry = sessions


def _untrack(guard: _BorrowGuard) -> None:
    # The borrow may be released from a different context. Remove it from the
    # dictionaries of the context that borrowed it, not whichever context is
    # current now.
    if guard in guard.tracked:
        guard.tracked.remove(guard)

    if guard.registry.get(guard.name) is guard.session:
        del guard.registry[guard.name]


def _make_borrowed_session(state: _State, name: str) -> BorrowedSession:
    """Create, guard, and track one explicitly borrowed session."""
    context = _cv_app.get()
    guard = _BorrowGuard(app=context.app, context=context, name=name)
    session = _make_borrowed_sessionmaker(state.sessionmaker)()
    assert isinstance(session, BorrowedSession)
    guard.session = session
    session._sqlalchemy_borrow_guard = guard
    _track(guard)
    return session


def _expire_borrowed_sessions(e: BaseException | None) -> None:
    """Expire and close all borrowed sessions tracked in the current app
    context. Called by the extension's ``teardown_appcontext`` handler.
    """
    from flask import g

    guards: list[_BorrowGuard] | None = g.pop("_sqlalchemy_borrowed_guards", None)
    g.pop("_sqlalchemy_borrowed_sessions", None)

    if guards is None:
        return

    for guard in guards:
        guard.expire()
