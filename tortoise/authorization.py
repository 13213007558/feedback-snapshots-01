from __future__ import annotations

import contextvars
from collections.abc import Collection, Mapping
from contextlib import AbstractContextManager
from typing import TYPE_CHECKING, Any, NamedTuple

from tortoise.exceptions import ConfigurationError, RoleAccessDenied

if TYPE_CHECKING:  # pragma: nocoverage
    from tortoise.backends.base.client import BaseDBAsyncClient, TransactionContext
    from tortoise.models import Model


__all__ = (
    "DatabasePermission",
    "DatabaseRole",
    "Role",
    "RoleAccessDenied",
    "RolePermit",
    "RoleScope",
    "authorized_queryset",
    "role_scope",
)


class DatabaseRole:
    """
    An explicit grant that limits the connection aliases a role may use.

    A role is matched against the *final* connection chosen for a query, not against
    the alias a router returned or an alias passed to ``using_db()``. This means a
    router that redirects to an alias the role does not approve is rejected before
    any SQL reaches a database.

    By default a database is approved for both reading and writing. Use
    ``read_databases``/``write_databases`` (or ``databases`` for both) to grant
    only a subset of actions.

    :param name: Human-readable role name used in error messages.
    :param databases: Aliases approved for both reading and writing.
    :param read_databases: Aliases approved for reads. Overrides ``databases``
        for read actions.
    :param write_databases: Aliases approved for writes. Overrides ``databases``
        for write actions.
    """

    def __init__(
        self,
        name: str,
        databases: Collection[str] | None = None,
        *,
        read_databases: Collection[str] | None = None,
        write_databases: Collection[str] | None = None,
    ) -> None:
        self.name = name
        approved = frozenset(databases or ())
        self.read_databases = frozenset(
            read_databases if read_databases is not None else approved
        )
        self.write_databases = frozenset(
            write_databases if write_databases is not None else approved
        )

    @property
    def databases(self) -> frozenset[str]:
        """Return all aliases approved for at least one action."""
        return self.read_databases | self.write_databases

    @property
    def aliases(self) -> frozenset[str]:
        """Alias for :attr:`databases`."""
        return self.databases

    @property
    def approved_databases(self) -> frozenset[str]:
        """Alias for :attr:`databases`."""
        return self.databases

    @property
    def allowed_databases(self) -> frozenset[str]:
        """Alias for :attr:`databases`."""
        return self.databases

    @property
    def allowed_aliases(self) -> frozenset[str]:
        """Alias for :attr:`databases`."""
        return self.databases

    def approves(
        self,
        alias: str | None,
        action: str = "read",
        model: type[Model] | None = None,
    ) -> bool:
        """
        Return whether this role approves ``alias`` for ``action``.

        :param alias: Connection alias that would actually execute the query.
        :param action: ``"read"`` or ``"write"``.
        :param model: The model being queried, available for subclass policies.
        """
        if not alias:
            return False
        if action == "write":
            return alias in self.write_databases
        return alias in self.read_databases

    def allows(
        self, alias: str | None, action: str = "read", model: type[Model] | None = None
    ) -> bool:
        """Alias for :meth:`approves`."""
        return self.approves(alias, action, model)

    def single_alias(self) -> str | None:
        """Return the only approved alias, or ``None`` when the grant is ambiguous."""
        aliases = self.databases
        return next(iter(aliases)) if len(aliases) == 1 else None

    def __repr__(self) -> str:
        return (
            f"DatabaseRole(name={self.name!r}, read_databases={sorted(self.read_databases)!r}, "
            f"write_databases={sorted(self.write_databases)!r})"
        )


#: Short alias for :class:`DatabaseRole`.
Role = DatabaseRole

#: Treat these names as describing the same grant contract.
DatabasePermission = DatabaseRole
RolePermit = DatabaseRole


_UNSET: Any = object()


def _approved_aliases(role: Any, action: str) -> frozenset[str] | None:
    if isinstance(role, DatabaseRole):
        return role.write_databases if action == "write" else role.read_databases
    if isinstance(role, str):
        return frozenset((role,))
    if isinstance(role, (set, frozenset, list, tuple)):
        return frozenset(str(item) for item in role)
    return None


def _role_approves(
    role: Any,
    alias: str | None,
    action: str,
    model: type[Model] | None = None,
) -> bool:
    if alias is None:
        return False

    if isinstance(role, DatabaseRole):
        return role.approves(alias, action, model)

    approved = _approved_aliases(role, action)
    if approved is not None:
        return alias in approved

    for method_name in ("approves", "allows"):
        method = getattr(role, method_name, None)
        if callable(method):
            try:
                result = method(alias, action=action, model=model)
            except TypeError:
                result = method(alias)
            return bool(result)

    if callable(role):
        try:
            result = role(alias, action=action, model=model)
        except TypeError:
            result = role(alias)
        return bool(result)

    for attr_name in ("approved_databases", "allowed_databases", "databases", "aliases"):
        value = getattr(role, attr_name, None)
        if value is None:
            continue
        if isinstance(value, Mapping):
            value = value.get(action, ())
            if isinstance(value, str):
                return alias == value
            return alias in value
        if isinstance(value, str):
            return alias == value
        return alias in value

    raise ConfigurationError(
        f"Unsupported database role {role!r}. Use DatabaseRole, a connection alias, "
        "a collection of aliases, or an object exposing approves()/approved_databases."
    )


def role_name(role: Any) -> str:
    """Return a printable name for a role, without invoking any policy logic."""
    if isinstance(role, DatabaseRole):
        return role.name
    name = getattr(role, "name", None)
    return str(name) if name else repr(role)


def role_single_alias(role: Any) -> str | None:
    """Return the only alias approved by ``role``, if it is unambiguous."""
    if isinstance(role, DatabaseRole):
        return role.single_alias()
    approved = _approved_aliases(role, "read")
    if approved is None:
        approved = _approved_aliases(role, "write")
    if approved is not None:
        return next(iter(approved)) if len(approved) == 1 else None
    for attr_name in ("approved_databases", "allowed_databases", "databases", "aliases"):
        value = getattr(role, attr_name, None)
        if isinstance(value, str):
            return value
        if value is not None and not isinstance(value, Mapping):
            try:
                aliases = set(value)
            except TypeError:
                continue
            if len(aliases) == 1:
                return str(next(iter(aliases)))
    return None


class TransactionScope(NamedTuple):
    """Record of the connection that is currently executing a transaction."""

    client: BaseDBAsyncClient
    connection_name: str
    role: Any = None


_ambient_roles: contextvars.ContextVar[tuple[Any, ...]] = contextvars.ContextVar(
    "tortoise_ambient_roles", default=()
)
_transaction_scopes: contextvars.ContextVar[tuple[TransactionScope, ...]] = contextvars.ContextVar(
    "tortoise_transaction_scopes", default=()
)


def current_ambient_role() -> Any | None:
    """Return the innermost role installed by :func:`role_scope`, if any."""
    roles = _ambient_roles.get()
    return roles[-1] if roles else None


def current_transaction_scope() -> TransactionScope | None:
    """Return the innermost active transaction scope, if any."""
    scopes = _transaction_scopes.get()
    return scopes[-1] if scopes else None


def effective_role(query_role: Any = _UNSET) -> Any | None:
    """
    Resolve the role that applies to an execution boundary.

    Query-local roles win; otherwise the innermost :func:`role_scope`, and finally
    the role that started the active transaction.
    """
    if query_role is not _UNSET and query_role is not None:
        return query_role
    roles = _ambient_roles.get()
    if roles:
        return roles[-1]
    scope = current_transaction_scope()
    return scope.role if scope is not None else None


def authorize_execution(
    db: BaseDBAsyncClient | None,
    *,
    role: Any = _UNSET,
    action: str = "read",
    model: type[Model] | None = None,
    operation: str = "query",
) -> BaseDBAsyncClient:
    """
    Validate the final execution client against the effective role and transaction.

    This must be called immediately before SQL is handed to the database. It checks
    the alias of the client that will actually execute, and, when a transaction is
    active, requires the query to use the exact transaction client and alias.

    :raises RoleAccessDenied: If the role does not approve the final alias, or the
        active transaction and the query disagree about the execution connection.
    """
    resolved_role = effective_role(role)
    scope = current_transaction_scope()

    if resolved_role is None:
        if role is not None and role is not _UNSET:
            # A role was supplied but no effective role could be resolved.
            # Do not silently fall back to unapproved routing.
            raise RoleAccessDenied(f"Unable to resolve database role {role!r} for {operation}")
        # No role is enabled for this call, so the original routing behaviour
        # (including ordinary transactions) must be preserved.
        return db  # type: ignore[return-value]

    if db is None:
        raise RoleAccessDenied(
            f"Role {role_name(resolved_role)!r} denied {operation}: no execution connection"
        )

    alias = getattr(db, "connection_name", None)
    if not alias:
        raise RoleAccessDenied(
            f"Role {role_name(resolved_role)!r} denied {operation}: the final client has "
            "no connection alias"
        )

    if not _role_approves(resolved_role, alias, action, model):
        raise RoleAccessDenied(
            f"Role {role_name(resolved_role)!r} is not approved to {action} on database "
            f"{alias!r} for {operation}"
        )

    if scope is not None:
        if alias != scope.connection_name:
            raise RoleAccessDenied(
                f"Role {role_name(resolved_role)!r} denied {operation}: transaction is active "
                f"on {scope.connection_name!r}, but the query would execute on {alias!r}"
            )
        if db is not scope.client:
            raise RoleAccessDenied(
                f"Role {role_name(resolved_role)!r} denied {operation}: the query's client "
                "does not match the active transaction client for "
                f"{scope.connection_name!r}"
            )

    return db


class RoleScope(AbstractContextManager["RoleScope"]):
    """Context manager that installs an ambient role for the current task."""

    __slots__ = ("role", "_token")

    def __init__(self, role: Any) -> None:
        self.role = role
        self._token: contextvars.Token[tuple[Any, ...]] | None = None

    def _push(self) -> None:
        self._token = _ambient_roles.set((*_ambient_roles.get(), self.role))

    def _pop(self) -> None:
        if self._token is not None:
            _ambient_roles.reset(self._token)
            self._token = None

    def __enter__(self) -> RoleScope:
        self._push()
        return self

    def __exit__(self, exc_type: Any, exc_val: Any, exc_tb: Any) -> None:
        self._pop()

    async def __aenter__(self) -> RoleScope:
        self._push()
        return self

    async def __aexit__(self, exc_type: Any, exc_val: Any, exc_tb: Any) -> None:
        self._pop()


def role_scope(role: Any) -> RoleScope:
    """
    Install ``role`` as the ambient role for the current task.

    Ordinary calls that do not pass a role keep using the previous routing behavior.

    .. code-block:: python3

        with role_scope(role):
            await Tournament.all()  # authorised against ``role`` at execution time
    """
    return RoleScope(role)


class TransactionRoleContext:
    """
    Wrap a :class:`TransactionContext` so its actual client and alias are visible to
    execution-time authorisation.
    """

    __slots__ = ("_inner", "_role", "_token", "client")

    def __init__(self, inner: TransactionContext, role: Any = None) -> None:
        self._inner = inner
        self._role = role
        self._token: contextvars.Token[tuple[TransactionScope, ...]] | None = None
        self.client: BaseDBAsyncClient | None = None

    async def __aenter__(self) -> BaseDBAsyncClient:
        connection = await self._inner.__aenter__()
        self.client = connection
        # The transaction has really started now. Record its exact client and alias
        # so every statement is checked against them before execution.
        self._token = enter_transaction_scope(connection, self._role)
        return connection

    async def __aexit__(self, exc_type: Any, exc_val: Any, exc_tb: Any) -> None:
        try:
            await self._inner.__aexit__(exc_type, exc_val, exc_tb)
        finally:
            if self._token is not None:
                _transaction_scopes.reset(self._token)
                self._token = None


def authorized_queryset(queryset: Any, role: Any) -> Any:
    """
    Bind ``role`` to a QuerySet (or query-like object) and return it.

    This is a small convenience wrapper around ``QuerySet.with_role()`` so callers
    can keep role selection separate from query construction. A query without a
    role keeps the original routing behaviour.
    """
    return queryset.with_role(role)


def enter_transaction_scope(client: BaseDBAsyncClient, role: Any = None) -> Any:
    """
    Record the actual client and alias of a transaction that was entered.

    This is called by :func:`tortoise.transactions.in_transaction` after the
    backend's transaction context has started, so execution-time checks can
    compare the query's final client with the active transaction. Returns a
    token to pass to :func:`exit_transaction_scope`.
    """
    scope = TransactionScope(
        client=client,
        connection_name=client.connection_name,
        role=role,
    )
    return _transaction_scopes.set((*_transaction_scopes.get(), scope))


def exit_transaction_scope(token: Any) -> None:
    """Remove a transaction scope previously installed by :func:`enter_transaction_scope`."""
    if token is not None:
        _transaction_scopes.reset(token)


