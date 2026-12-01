"""Minimal online Alembic environment for the approval-preflight proof.

The database URL is supplied programmatically by ``alembic.approval``
(``sqlalchemy.url`` main option); no alembic.ini or logging config is
required.  This file is copied into a fresh temporary directory per demo
run together with the minimal revision scripts.
"""

from sqlalchemy import create_engine, pool

from alembic import context

config = context.config


def run_migrations_online() -> None:
    db_url = config.get_main_option("sqlalchemy.url")
    if not db_url:
        raise RuntimeError("the sqlalchemy.url main option must be set")

    connectable = create_engine(db_url, poolclass=pool.NullPool)
    with connectable.connect() as connection:
        context.configure(connection=connection, target_metadata=None)
        with context.begin_transaction():
            context.run_migrations()


run_migrations_online()
