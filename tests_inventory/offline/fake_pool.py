"""Connection-pool shim that hands out FakeConn objects.

The fake keeps a single underlying session: every checkout wraps the same
database view, which matches the serial, pool-serialized access pattern the
inventory tests use.  Returning a connection rolls back any open transaction,
just like the real pool's reset path.
"""

from __future__ import annotations

from contextlib import contextmanager

from .fake_pg import FakeConn, FakeDatabase


class FakePool:
    def __init__(self, conninfo: str, *, name: str = "fake", **_kwargs):
        self.conninfo = conninfo
        self.name = name
        self.db = FakeDatabase()
        self._session = FakeConn(self.db)

    def wait(self, timeout: float = 3.0) -> None:
        return None

    @contextmanager
    def connection(self, timeout: float | None = None):
        conn = self.getconn()
        try:
            yield conn
        finally:
            self.putconn(conn)

    def getconn(self, timeout: float | None = None) -> FakeConn:
        return self._session

    def putconn(self, conn: FakeConn) -> None:
        # Mirror the real pool: an active transaction is rolled back on
        # return so provisional rows never leak to the next checkout.
        conn.rollback()

    def check(self) -> None:
        return None

    def reset_state(self) -> None:
        self._session.rollback()
        self.db.reset_state()

    @staticmethod
    def check_connection(conn) -> None:
        return None

    def close(self, timeout: float = 5.0) -> None:
        return None
