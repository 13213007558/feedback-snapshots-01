from __future__ import annotations

import sqlite3

import pytest

from tests.authorization.conftest import received_statements
from tortoise.authorization import DatabaseRole, role_scope
from tortoise.exceptions import RoleAccessDenied
from tortoise.transactions import in_transaction


def rows_in_file(path: str) -> list[str]:
    con = sqlite3.connect(path)
    try:
        return [row[0] for row in con.execute('SELECT name FROM "authorizeditem" ORDER BY name')]
    finally:
        con.close()


@pytest.mark.asyncio
async def test_default_route_is_checked_against_role(role_databases):
    f = role_databases
    alpha_role = DatabaseRole("alpha", databases=["alpha"])

    # Router points both reads and writes at alpha; the role approves alpha.
    item = await f["AlphaItem"].create(name="default-alpha", role=alpha_role)
    assert item.pk is not None
    assert await f["AlphaItem"].all().with_role(alpha_role).values_list("name", flat=True) == [
        "default-alpha"
    ]

    # The write and read really reached alpha.
    assert rows_in_file(f["alpha_path"]) == ["default-alpha"]
    assert rows_in_file(f["beta_path"]) == []
    assert received_statements(f["alpha"])
    assert not received_statements(f["beta"])
    assert ("write", "AuthorizedItem") in f["router"].calls
    assert ("read", "AuthorizedItem") in f["router"].calls


@pytest.mark.asyncio
async def test_router_alias_not_approved_is_denied_before_sql(role_databases):
    f = role_databases
    f["router"].read_route = "beta"
    f["router"].write_route = "beta"
    alpha_role = DatabaseRole("alpha", databases=["alpha"])

    with pytest.raises(RoleAccessDenied):
        await f["AlphaItem"].create(name="should-not-land", role=alpha_role)

    with pytest.raises(RoleAccessDenied):
        await f["AlphaItem"].all().with_role(alpha_role).values_list("name", flat=True)

    # Neither connection received a statement about the table.
    assert not received_statements(f["alpha"])
    assert not received_statements(f["beta"])
    assert rows_in_file(f["alpha_path"]) == []
    assert rows_in_file(f["beta_path"]) == []


@pytest.mark.asyncio
async def test_explicit_using_db_and_role_are_both_required(role_databases):
    f = role_databases
    beta_role = DatabaseRole("beta", databases=["beta"])

    # Explicit beta client with beta role succeeds and persists in beta.
    await f["BetaItem"].create(name="explicit-beta", using_db=f["beta"], role=beta_role)
    assert await f["BetaItem"].all().using_db(f["beta"], role=beta_role).values_list(
        "name", flat=True
    ) == ["explicit-beta"]
    assert rows_in_file(f["beta_path"]) == ["explicit-beta"]
    assert rows_in_file(f["alpha_path"]) == []

    # Explicit beta client with alpha role is rejected before SQL execution.
    alpha_role = DatabaseRole("alpha", databases=["alpha"])
    with pytest.raises(RoleAccessDenied):
        await f["BetaItem"].all().using_db(f["beta"], role=alpha_role).values_list(
            "name", flat=True
        )

    assert rows_in_file(f["beta_path"]) == ["explicit-beta"]
    assert not received_statements(f["alpha"])
    # The denied read added no new beta statement: only the earlier insert and
    # the one approved read are visible.
    beta_statements = received_statements(f["beta"])
    assert len(beta_statements) == 2
    assert beta_statements[0].startswith("INSERT")
    assert beta_statements[1].startswith("SELECT")


@pytest.mark.asyncio
async def test_sql_preview_does_not_consume_or_authorize_early(role_databases):
    f = role_databases
    f["router"].read_route = "beta"
    alpha_role = DatabaseRole("alpha", databases=["alpha"])
    # Build the query without resolving a connection at construction time so the
    # preview's temporary routing choice is observable.
    query = f["AlphaItem"].filter().with_role(alpha_role)

    preview = query.sql(params_inline=True)
    assert "authorizeditem" in preview
    # Preview did not touch either database.
    assert not received_statements(f["alpha"])
    assert not received_statements(f["beta"])

    # The grant is still active at execution time, and the router's beta choice
    # is denied then, not during preview.
    with pytest.raises(RoleAccessDenied):
        await query.values_list("name", flat=True)
    assert not received_statements(f["beta"])

    # Switching the router to the approved alias makes the same query object
    # execute successfully, proving the preview did not consume the grant.
    f["router"].read_route = "alpha"
    assert await query.values_list("name", flat=True) == []
    assert received_statements(f["alpha"])


@pytest.mark.asyncio
async def test_ambient_role_scope_applies_without_arguments(role_databases):
    f = role_databases
    alpha_role = DatabaseRole("alpha", databases=["alpha"])
    f["router"].write_route = "alpha"
    f["router"].read_route = "alpha"

    with role_scope(alpha_role):
        await f["AlphaItem"].create(name="scoped")
        assert await f["AlphaItem"].all().values_list("name", flat=True) == ["scoped"]

    assert rows_in_file(f["alpha_path"]) == ["scoped"]
    assert rows_in_file(f["beta_path"]) == []


@pytest.mark.asyncio
async def test_transaction_commits_and_denies_stale_client(role_databases):
    f = role_databases
    beta_role = DatabaseRole("beta", databases=["beta"])

    async with in_transaction("beta", role=beta_role) as txn:
        assert txn.connection_name == "beta"
        await f["BetaItem"].create(name="tx-commit", using_db=txn, role=beta_role)

        # A base client for the transaction alias is not the actual transaction
        # object, so this would execute outside the transaction. It is refused.
        with pytest.raises(RoleAccessDenied):
            await f["BetaItem"].all().using_db(f["beta"], role=beta_role).values_list(
                "name", flat=True
            )

    # The legal write committed under the role and is visible through a fresh
    # connection to the file.
    assert rows_in_file(f["beta_path"]) == ["tx-commit"]
    assert rows_in_file(f["alpha_path"]) == []
    assert not received_statements(f["alpha"])


@pytest.mark.asyncio
async def test_transaction_conflicting_alias_is_denied(role_databases):
    f = role_databases
    beta_role = DatabaseRole("beta", databases=["beta", "alpha"])

    async with in_transaction("beta", role=beta_role) as txn:
        # Both aliases are approved by the role, but alpha is not the active
        # transaction connection, so it cannot receive the statement.
        with pytest.raises(RoleAccessDenied):
            await f["BetaItem"].all().using_db(f["alpha"], role=beta_role).values_list(
                "name", flat=True
            )

        await f["BetaItem"].create(name="tx-beta", using_db=txn, role=beta_role)

    assert rows_in_file(f["beta_path"]) == ["tx-beta"]
    assert rows_in_file(f["alpha_path"]) == []
    assert not received_statements(f["alpha"])


@pytest.mark.asyncio
async def test_transaction_rollback_discards_its_own_results(role_databases):
    f = role_databases
    beta_role = DatabaseRole("beta", databases=["beta"])

    with pytest.raises(RuntimeError):
        async with in_transaction("beta", role=beta_role) as txn:
            await f["BetaItem"].create(name="tx-rollback", using_db=txn, role=beta_role)
            raise RuntimeError("abort")

    # The insert was attempted in beta, but was rolled back, so the file is
    # unchanged and alpha saw no statement at all.
    assert rows_in_file(f["beta_path"]) == []
    assert rows_in_file(f["alpha_path"]) == []
    assert not received_statements(f["alpha"])


@pytest.mark.asyncio
async def test_ordinary_unenabled_calls_keep_original_routing(role_databases):
    f = role_databases
    f["router"].read_route = "beta"
    f["router"].write_route = "beta"

    await f["AlphaItem"].create(name="no-role")
    assert await f["AlphaItem"].all().values_list("name", flat=True) == ["no-role"]

    # No role means no authorization failure and the router's beta target is used.
    assert rows_in_file(f["beta_path"]) == ["no-role"]
    assert rows_in_file(f["alpha_path"]) == []
    assert ("write", "AuthorizedItem") in f["router"].calls
    assert ("read", "AuthorizedItem") in f["router"].calls


@pytest.mark.asyncio
async def test_transaction_role_mismatch_denies_writes(role_databases):
    f = role_databases
    alpha_role = DatabaseRole("alpha", databases=["alpha"])

    async with in_transaction("beta", role=alpha_role) as txn:
        # The transaction really started on beta, but the role approves only alpha.
        with pytest.raises(RoleAccessDenied):
            await f["BetaItem"].create(name="mismatch", using_db=txn, role=alpha_role)

    assert rows_in_file(f["beta_path"]) == []
    assert rows_in_file(f["alpha_path"]) == []
    beta_statements = received_statements(f["beta"])
    assert not any("INSERT" in statement for statement in beta_statements)
