from __future__ import annotations

from collections.abc import Callable
from functools import wraps
from typing import TYPE_CHECKING, Any, TypeVar, cast

from tortoise.authorization import TransactionRoleContext, role_single_alias
from tortoise.connection import get_connections
from tortoise.exceptions import ParamsError

if TYPE_CHECKING:  # pragma: nocoverage
    from tortoise.backends.base.client import BaseDBAsyncClient, TransactionContext

T = TypeVar("T")
FuncType = Callable[..., T]
F = TypeVar("F", bound=FuncType)
_RoleUnset: Any = object()


def _get_connection(connection_name: str | None, role: Any = _RoleUnset) -> BaseDBAsyncClient:
    conn_handler = get_connections()
    if connection_name:
        connection = conn_handler.get(connection_name)
    elif (role_alias := role_single_alias(role)) is not None:
        connection = conn_handler.get(role_alias)
    elif len(conn_handler.db_config) == 1:
        connection_name = next(iter(conn_handler.db_config.keys()))
        connection = conn_handler.get(connection_name)
    else:
        raise ParamsError(
            "You are running with multiple databases, so you should specify"
            f" connection_name: {list(conn_handler.db_config)}"
        )
    return connection


def in_transaction(
    connection_name: str | None = None,
    *,
    role: Any = _RoleUnset,
    using_db: BaseDBAsyncClient | None = None,
) -> TransactionContext:
    """
    Transaction context manager.

    You can run your code inside ``async with in_transaction():`` statement to run it
    into one transaction. If error occurs transaction will rollback.

    :param connection_name: name of connection to run with, optional if you have only
                            one db connection
    :param role: optional database role approved for this transaction. When supplied,
                 the transaction's actual connection and alias are recorded so queries
                 executed inside are checked against both the role and the transaction
                 connection at execution time.
    :param using_db: optional already-resolved connection client to start the
                     transaction on. This lets a transaction consistently continue
                     from the connection that a role was approved for.

    .. note::
        Passing ``role`` or ``using_db`` is optional. Calls without either behave
        exactly as before.
    """
    if using_db is not None:
        if connection_name is not None and using_db.connection_name != connection_name:
            raise ParamsError(
                f"Connection for {using_db.connection_name!r} does not match requested "
                f"transaction connection {connection_name!r}"
            )
        connection = using_db
    else:
        connection = _get_connection(connection_name, role)

    effective_role_value = None if role is _RoleUnset else role
    return TransactionRoleContext(connection._in_transaction(), effective_role_value)


def atomic(
    connection_name: str | None = None, *, role: Any = _RoleUnset
) -> Callable[[F], F]:
    """
    Transaction decorator.

    You can wrap your function with this decorator to run it into one transaction.
    If error occurs transaction will rollback.

    :param connection_name: name of connection to run with, optional if you have only
                            one db connection
    :param role: optional database role to bind to this transaction. See
                 :func:`in_transaction`.
    """

    def wrapper(func: F) -> F:
        @wraps(func)
        async def wrapped(*args, **kwargs) -> T:
            async with in_transaction(connection_name, role=role):
                return await func(*args, **kwargs)

        return cast(F, wrapped)

    return wrapper
