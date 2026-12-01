"""Environment that produces comparable evidence on both Alembic paths.

The exact same ``context.configure(...)`` settings are used whether Alembic is
rendering offline SQL (``--sql``) or executing against a live SQLite database.
An ``on_version_apply`` callback and an auditing impl wrapper are installed in
both cases, so the offline SQL artifact and the online database result carry
the same shape of operation evidence.
"""

from __future__ import annotations

import os

from sqlalchemy import create_engine

from alembic import context

from migration_audit import (
    ensure_audit_table,
    install_operation_audit,
    new_sink,
    on_version_apply,
    record_online_evidence,
    write_offline_evidence,
    write_online_evidence,
)

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
EVIDENCE_DIR = os.path.join(BASE_DIR, "evidence")
SQL_PATH = os.path.join(EVIDENCE_DIR, "offline_upgrade.sql")
OFFLINE_JSON_PATH = os.path.join(EVIDENCE_DIR, "offline_credential.json")
ONLINE_JSON_PATH = os.path.join(EVIDENCE_DIR, "online_credential.json")
DB_ARTIFACT = os.path.join(BASE_DIR, "app.db")

config = context.config

os.makedirs(EVIDENCE_DIR, exist_ok=True)

# A single in-memory sink is shared by the impl wrapper and the revision
# callback for the whole process.
audit_sink = new_sink()
config.attributes["audit_sink"] = audit_sink


def _configure(migration_context, *, as_sql: bool) -> None:
    install_operation_audit(migration_context, audit_sink, as_sql=as_sql)


def run_migrations_offline() -> None:
    url = config.get_main_option("sqlalchemy.url")
    context.configure(
        url=url,
        literal_binds=True,
        dialect_opts={"paramstyle": "named"},
        transactional_ddl=True,
        transaction_per_migration=True,
        output_buffer=open(SQL_PATH, "w", encoding="utf-8"),
        on_version_apply=on_version_apply,
    )
    try:
        with context.begin_transaction():
            _configure(context.get_context(), as_sql=True)
            context.run_migrations()
    finally:
        context.get_context().output_buffer.close()

    write_offline_evidence(audit_sink, OFFLINE_JSON_PATH, SQL_PATH)


def run_migrations_online() -> None:
    connectable = create_engine(config.get_main_option("sqlalchemy.url"))

    with connectable.connect() as connection:
        context.configure(
            connection=connection,
            transaction_per_migration=True,
            on_version_apply=on_version_apply,
        )
        migration_context = context.get_context()
        _configure(migration_context, as_sql=False)

        # The evidence table is structural, created outside the audited
        # migration transaction so it exists for the credential writes.
        ensure_audit_table(connection)
        connection.commit()

        with context.begin_transaction():
            context.run_migrations()

        # run_migrations() has returned: every per-migration transaction has
        # committed.  Persist the durable evidence rows (commit timing
        # included) and emit a JSON credential matching the offline one.
        record_online_evidence(connection, audit_sink)
        connection.commit()

    write_online_evidence(audit_sink, ONLINE_JSON_PATH, DB_ARTIFACT)


if context.is_offline_mode():
    run_migrations_offline()
else:
    run_migrations_online()
