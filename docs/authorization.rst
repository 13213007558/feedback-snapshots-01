.. _authorization:

======================================
Role-bound database execution
======================================

Tortoise can route a query to one database with a router, let a caller override
the connection with ``using_db()``, and replace a connection with a transaction
client inside ``in_transaction()``. These are three different places where the
final connection can come from.

The optional role contract described here makes all three agree. A role is
checked against the **final client that is about to execute SQL**, not against
the alias a router returned or the client a caller passed in.

Enabling roles is optional. Queries, models and transactions that do not pass a
role keep their original routing behaviour.

Defining a role
===============

A role names the connection aliases it has been approved to use::

    from tortoise.authorization import DatabaseRole

    writer_role = DatabaseRole("writer", databases=["writer_db"])
    reader_role = DatabaseRole("reader", databases=["reader_db"])

A role may grant reads and writes separately::

    report_role = DatabaseRole(
        "report",
        read_databases=["replica"],
        write_databases=["primary"],
    )

Plain alias strings and collections of aliases are accepted as a shorthand:

.. code-block:: python3

   await Tournament.all().with_role("reader_db")

Attaching a role to a query
===========================

Use ``with_role()`` on a query, or pass ``role=`` to ``using_db()``::

    queryset = Tournament.all().with_role(reader_role)
    await queryset

    queryset = Tournament.all().using_db(connection, role=writer_role)
    await queryset

Model shortcut methods (``create``, ``save``, ``delete``, ``get``, ``filter``,
``exists``, ``raw``, ``bulk_create``, ``bulk_update``, and the relation helpers)
accept ``role=`` as well.

SQL previews (``.sql()``) never authorize and never consume the grant. They also
do not fix the execution connection; routing is resolved again when the query
actually runs. This means the following is safe:

.. code-block:: python3

   query = Tournament.all().with_role(reader_role)
   print(query.sql())       # no database access, no authorization decision
   await query              # authorized against the router's final choice

Ambient roles
=============

For request-scoped authorization, install a role for the current task:

.. code-block:: python3

   from tortoise.authorization import role_scope

   with role_scope(reader_role):
       await Tournament.all()          # role applies at execution
       await Tournament.create()       # denied if the final alias is not approved

   async with role_scope(reader_role):
       ...

Transactions
============

Passing a role to ``in_transaction()`` records the transaction's actual client
and alias. Queries inside the transaction are then checked against *both* the
role and that transaction client::

    async with in_transaction("writer_db", role=writer_role) as connection:
        await Tournament.create(name="...", using_db=connection, role=writer_role)

A role-approved write in the transaction is committed and visible through the
transaction's own connection. Reads and writes using a different base client or
a different alias are refused before any SQL is sent, even when the role approves
both aliases — the active transaction is a single execution boundary.

``atomic()`` accepts the same optional ``role=`` argument.

Router interaction
==================

When a role is attached, the router is still consulted for the default path,
but its chosen client is only a candidate. If the router picks an alias the role
does not approve, execution raises ``RoleAccessDenied`` before SQL is sent. An
explicit ``using_db(..., role=...)`` is checked directly against the supplied
client, so an alias mismatch cannot slip through by bypassing the router.

Denials
=======

Failed checks raise :class:`tortoise.exceptions.RoleAccessDenied`, a subclass of
:class:`tortoise.exceptions.PermissionDenied` and Python's ``PermissionError``.
The check happens immediately before execution, so a denied statement must not
have reached any database.
