from __future__ import annotations

from collections.abc import AsyncIterator

import pytest_asyncio

from tests.authorization.models_alpha import AuthorizedItem as AlphaItem
from tests.authorization.models_beta import AuthorizedItem as BetaItem
from tortoise.context import TortoiseContext
from tortoise.utils import generate_schema_for_client


class RecordingRouter:
    """Router that records every routing decision and points at both databases."""

    calls: list[tuple[str, str]] = []
    read_route = "alpha"
    write_route = "alpha"
    instance: RecordingRouter | None = None

    def __init__(self) -> None:
        RecordingRouter.calls = []
        self.read_route = "alpha"
        self.write_route = "alpha"
        RecordingRouter.instance = self

    def db_for_read(self, model: type) -> str:
        RecordingRouter.calls.append(("read", model.__name__))
        return self.read_route

    def db_for_write(self, model: type) -> str:
        RecordingRouter.calls.append(("write", model.__name__))
        return self.write_route


@pytest_asyncio.fixture(scope="function")
async def role_databases(tmp_path) -> AsyncIterator[dict]:
    alpha_path = str(tmp_path / "alpha.sqlite")
    beta_path = str(tmp_path / "beta.sqlite")
    ctx = TortoiseContext()
    async with ctx:
        await ctx.init(
            config={
                "connections": {
                    "alpha": f"sqlite://{alpha_path}",
                    "beta": f"sqlite://{beta_path}",
                },
                "apps": {
                    "alpha_app": {
                        "models": ["tests.authorization.models_alpha"],
                        "default_connection": "alpha",
                    },
                    "beta_app": {
                        "models": ["tests.authorization.models_beta"],
                        "default_connection": "beta",
                    },
                },
                "routers": [RecordingRouter],
            }
        )

        # Each app's model points at its own connection. Generate the exact same
        # table shape into both physical files so either alias can be exercised.
        await generate_schema_for_client(
            ctx.connections.get("alpha"), safe=True, models=[AlphaItem]
        )
        await generate_schema_for_client(
            ctx.connections.get("beta"), safe=True, models=[BetaItem]
        )

        yield {
            "ctx": ctx,
            "router": RecordingRouter.instance,
            "alpha": ctx.connections.get("alpha"),
            "beta": ctx.connections.get("beta"),
            "AlphaItem": AlphaItem,
            "BetaItem": BetaItem,
            "alpha_path": alpha_path,
            "beta_path": beta_path,
        }


def received_statements(connection, table: str = "authorizeditem") -> list[str]:
    """Return the SQL statements the connection actually received for ``table``."""
    return [
        statement
        for statement in connection.statements
        if table in statement.lower() and statement.lstrip().upper().startswith(
            ("SELECT", "INSERT", "UPDATE", "DELETE")
        )
    ]
