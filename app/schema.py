"""Schema bootstrap: two schemas with a same-named table carrying a marker."""
from __future__ import annotations

from sqlalchemy import text
from sqlalchemy.engine import Engine, make_url

MARKER_TABLE = "widget"


def database_name(url: str) -> str:
    return make_url(url).database or "lab"


def bootstrap(engine: Engine, schemas: dict[int, str]) -> dict[int, str]:
    """Create ``schemas`` (generation -> schema name) with a marker table.

    The table stores the generation so a request can prove which schema its
    session's ``search_path`` resolved to.
    """
    with engine.begin() as conn:
        for generation, schema in schemas.items():
            conn.execute(text(f'DROP SCHEMA IF EXISTS "{schema}" CASCADE'))
            conn.execute(text(f'CREATE SCHEMA "{schema}"'))
            conn.execute(
                text(
                    f'CREATE TABLE "{schema}"."{MARKER_TABLE}" ('
                    " generation integer primary key,"
                    " note text)"
                )
            )
            conn.execute(
                text(
                    f'INSERT INTO "{schema}"."{MARKER_TABLE}" (generation, note)'
                    " VALUES (:g, :n)"
                ),
                {"g": generation, "n": f"schema-{schema}"},
            )
    return dict(schemas)
