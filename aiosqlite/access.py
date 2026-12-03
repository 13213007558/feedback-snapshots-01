# Copyright Amethyst Reese
# Licensed under the MIT license

"""
Optional request-level authorization shared across one connection.

Unlike :meth:`sqlite3.Connection.set_authorizer`, which only runs inside the
worker thread while SQLite prepares a statement, the helpers in this module let
an application attach a policy to an :class:`~aiosqlite.Connection` that is
enforced at three distinct moments:

1. When a statement is queued, before the worker thread has picked it up.
2. When SQLite actually performs a write, including writes performed by a
   trigger rather than the statement itself.
3. When a cursor fetches another row while streaming results.

A request carries a :class:`Scope` describing the tables it is allowed to
touch, so a maintenance caller can be restricted to a handful of tables while
a reporting caller keeps read access to everything.
"""

import re
import sqlite3
from dataclasses import dataclass, field
from enum import Enum
from typing import Callable, FrozenSet, Optional, Tuple

__all__ = [
    "AuthorizationError",
    "Capability",
    "Scope",
    "Request",
    "RequestAuthorizer",
    "TablePolicy",
    "table_scope",
    "WRITE_ACTIONS",
    "read_scope",
]


class AuthorizationError(sqlite3.DatabaseError):
    """Raised when a request is rejected by the connection policy."""


class Capability(Enum):
    """What a request intends to do with the tables in its scope."""

    READ = "read"
    WRITE = "write"

    @property
    def kind(self) -> str:
        """Lower-level name used by :class:`Request` and error messages."""
        return self.value


@dataclass(frozen=True)
class Scope:
    """The capabilities and tables a single request is allowed to use.

    ``tables`` is the set of table names the request may touch. An empty set
    means the request carries no table-level grant (for example a plain
    ``SELECT 1``). A request is only authorized when every table it touches is
    present in the matching capability grant.
    """

    capability: Capability
    tables: FrozenSet[str] = field(default_factory=frozenset)

    @classmethod
    def read(cls, *tables: str) -> "Scope":
        return cls(Capability.READ, frozenset(tables))

    @classmethod
    def write(cls, *tables: str) -> "Scope":
        return cls(Capability.WRITE, frozenset(tables))

    def covers(self, capability: Capability, table: str) -> bool:
        """Return true if this scope grants ``capability`` on ``table``."""
        return self.capability is capability and table in self.tables


@dataclass(frozen=True)
class Request:
    """A single unit of work offered to a :class:`RequestAuthorizer`."""

    capability: Capability
    tables: Tuple[str, ...]
    sql: Optional[str] = None
    origin: str = "execute"

    @classmethod
    def from_scope(cls, scope: Scope, sql: Optional[str], origin: str) -> "Request":
        return cls(scope.capability, tuple(sorted(scope.tables)), sql, origin)


#: DDL actions describe schema objects (or ``sqlite_master``) rather than a
#: table grant, so the SQLite hook leaves them to the queue-time policy. DML
#: write actions are still enforced here to catch trigger-driven writes.
_DDL_ACTIONS: FrozenSet[int] = frozenset(
    {
        sqlite3.SQLITE_CREATE_TABLE,
        sqlite3.SQLITE_CREATE_TEMP_TABLE,
        sqlite3.SQLITE_CREATE_INDEX,
        sqlite3.SQLITE_CREATE_TEMP_INDEX,
        sqlite3.SQLITE_CREATE_TRIGGER,
        sqlite3.SQLITE_CREATE_TEMP_TRIGGER,
        sqlite3.SQLITE_CREATE_VIEW,
        sqlite3.SQLITE_CREATE_TEMP_VIEW,
        sqlite3.SQLITE_DROP_TABLE,
        sqlite3.SQLITE_DROP_TEMP_TABLE,
        sqlite3.SQLITE_DROP_INDEX,
        sqlite3.SQLITE_DROP_TEMP_INDEX,
        sqlite3.SQLITE_DROP_TRIGGER,
        sqlite3.SQLITE_DROP_TEMP_TRIGGER,
        sqlite3.SQLITE_DROP_VIEW,
        sqlite3.SQLITE_DROP_TEMP_VIEW,
        sqlite3.SQLITE_ALTER_TABLE,
    }
)


#: DML write actions. The SQLite hook enforces these against the active scope,
#: which catches writes fired by a trigger that the queued statement cannot name.
_DML_WRITE_ACTIONS: FrozenSet[int] = frozenset(
    {
        sqlite3.SQLITE_INSERT,
        sqlite3.SQLITE_UPDATE,
        sqlite3.SQLITE_DELETE,
    }
)

#: All authorizer action codes that mutate the database. Reads
#: (:data:`sqlite3.SQLITE_READ` and ``SQLITE_SELECT``) are intentionally
#: excluded because streaming reads are authorized when a cursor fetches.
WRITE_ACTIONS: FrozenSet[int] = frozenset(_DML_WRITE_ACTIONS).union(_DDL_ACTIONS)


_REQUEST_AUTHORIZER = Callable[[Request], bool]


@dataclass
class TablePolicy:
    """Mutable per-table grants used to model the maintenance/report split.

    The two frozensets name the tables each role may touch. Replace the sets
    (for example via :meth:`revoke_write`) to withdraw a grant that was handed
    out earlier; statements still waiting in the queue are then evaluated
    against the new state when the worker reaches them.
    """

    readable: FrozenSet[str] = frozenset()
    writable: FrozenSet[str] = frozenset()

    def allow_read(self, *tables: str) -> "TablePolicy":
        self.readable = frozenset(set(self.readable) | set(tables))
        return self

    def allow_write(self, *tables: str) -> "TablePolicy":
        self.writable = frozenset(set(self.writable) | set(tables))
        return self

    def revoke_write(self, *tables: str) -> "TablePolicy":
        self.writable = frozenset(set(self.writable) - set(tables))
        return self

    def as_authorizer(self) -> "RequestAuthorizer":
        """Build a :class:`RequestAuthorizer` backed by this policy."""
        return RequestAuthorizer(self.authorizes)

    def authorizes(self, request: Request) -> bool:
        if request.capability is Capability.WRITE:
            grant = self.writable
        else:
            grant = self.readable
        return all(table in grant for table in request.tables)


class RequestAuthorizer:
    """Authorize queued statements, SQLite writes and cursor fetches.

    Wrap any ``Request -> bool`` callable. A request is allowed when the
    callback returns true; otherwise :class:`AuthorizationError` is raised. The
    same object also exposes :meth:`sqlite_hook`, the bridge installed on the
    underlying :class:`sqlite3.Connection` that covers trigger-driven writes the
    queued statement cannot know about.
    """

    def __init__(self, callback: _REQUEST_AUTHORIZER) -> None:
        self._callback = callback
        # The scope of the statement currently running on the worker thread.
        # Only the worker touches SQLite, so a plain attribute is sufficient.
        self._active_scope: Optional[Scope] = None

    def __call__(self, request: Request) -> None:
        if not self._callback(request):
            raise AuthorizationError(
                f"{request.capability.kind} request rejected for tables "
                f"{list(request.tables)}"
            )

    def begin(self, scope: Optional[Scope], sql: Optional[str], origin: str) -> None:
        """Authorize a request as it reaches the front of the queue."""
        if scope is not None:
            self(Request.from_scope(scope, sql, origin))
        self._active_scope = scope

    def end(self) -> None:
        self._active_scope = None

    def fetch(self, table: str) -> None:
        """Authorize one more streamed row from ``table``.

        This re-evaluates the live policy rather than the scope captured when
        the statement was prepared, so a grant withdrawn while a cursor is open
        takes effect on the next row.
        """
        self(Request(Capability.READ, (table,), origin="fetch"))

    def sqlite_hook(
        self,
        action_code: int,
        arg1: Optional[str],
        arg2: Optional[str],
        db_name: Optional[str],
        trigger_name: Optional[str],
    ) -> int:
        """Bridge to :meth:`sqlite3.Connection.set_authorizer`.

        DDL is authorized against the named tables when the request is queued,
        so the SQLite hook only enforces DML writes. Running that enforcement
        here catches writes fired by a trigger, which the queued statement
        does not name. Reads are left to :meth:`fetch` so streaming cursors
        are authorized per row instead.
        """
        if action_code not in _DML_WRITE_ACTIONS:
            return sqlite3.SQLITE_OK

        scope = self._active_scope
        table = arg1 or ""
        # DML against sqlite_master is the internal effect of DDL, which the
        # queue-time policy already authorized against the named tables.
        if table == "sqlite_master":
            return sqlite3.SQLITE_OK
        if scope is not None and not scope.covers(Capability.WRITE, table):
            return sqlite3.SQLITE_DENY
        return sqlite3.SQLITE_OK


# Best-effort extraction of the table names referenced by a statement. The
# policy is the source of truth, so this only needs to recognize ordinary
# DDL/DML used by maintenance and reporting code.
_TABLE_PATTERN = re.compile(
    r"(?:\b(?:from|into|update|table|on)\s+)"
    r"[\"\[\`]?([A-Za-z_][A-Za-z0-9_]*)[\"\]\`]?",
    re.IGNORECASE,
)


def table_scope(sql: str) -> Tuple[str, ...]:
    """Return the table names referenced inside ``sql`` in a stable order."""
    return tuple(
        dict.fromkeys(match.group(1) for match in _TABLE_PATTERN.finditer(sql))
    )


def read_scope(*tables: str) -> Scope:
    """Convenience for a read-only :class:`Scope` over ``tables``."""
    return Scope.read(*tables)
