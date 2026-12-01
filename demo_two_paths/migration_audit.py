"""Comparable operation evidence for the offline-SQL and online-DB paths.

The same migration revision is exercised two ways:

* offline  : ``alembic upgrade --sql`` emits SQL text, no database is touched;
* online   : ``alembic upgrade`` runs the statements inside a real transaction
             against an ordinary SQLite database.

Both routes are funnelled through the same pieces here so the evidence they
leave behind is directly comparable:

* :func:`install_operation_audit` patches the migration dialect ``impl`` so
  every executed statement is classified by *operation category* (e.g.
  ``create_table``) and transaction boundaries (``BEGIN`` / ``COMMIT``) are
  observed with a timestamp;
* :func:`on_version_apply` is the standard Alembic hook that fires once per
  applied revision on either path and records a revision-level credential.

Only operation categories and structural identifiers are recorded.  No column
business values and no database connection URLs are ever written.
"""

from __future__ import annotations

import hashlib
import json
import os
from datetime import datetime, timezone

from sqlalchemy import text

AUDIT_TABLE = "migration_operation_audit"

# Alembic-managed bookkeeping tables.  Statements touching these are framework
# housekeeping rather than operations authored in the migration revisions, so
# they are excluded from the operation-category evidence on both paths.
_BOOKKEEPING_TABLES = ("alembic_version", AUDIT_TABLE)

# Category names that count as schema-changing DDL, ordered so the more
# specific multi-word verbs are matched before their prefixes.
_DDL_VERB_CATEGORIES = (
    "CREATE UNIQUE INDEX",
    "CREATE TABLE",
    "CREATE INDEX",
    "ALTER TABLE",
    "DROP TABLE",
    "DROP INDEX",
)


def _utc_now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def _is_bookkeeping(sql_text: str) -> bool:
    flattened = " ".join(sql_text.split()).upper()
    return any(table.upper() in flattened for table in _BOOKKEEPING_TABLES)


def _classify(sql_text: str) -> str | None:
    """Return the operation category, or ``None`` for framework bookkeeping."""
    if _is_bookkeeping(sql_text):
        return None
    head = " ".join(sql_text.split()).upper()
    for verb in _DDL_VERB_CATEGORIES:
        if head.startswith(verb):
            return verb.lower().replace(" ", "_")
    if head.startswith(("INSERT INTO", "UPDATE ", "DELETE FROM")):
        return "dml"
    return "other"


def _fingerprint(operations) -> str:
    """Stable hash over the ordered categories, not the concrete values."""
    categories = [
        entry["category"] if isinstance(entry, dict) else entry
        for entry in operations
    ]
    digest = hashlib.sha256("\n".join(categories).encode("utf-8"))
    return digest.hexdigest()[:16]


def _render(construct, dialect) -> str | None:
    """Best-effort render of a SQL construct to text for classification."""
    if isinstance(construct, str):
        return construct
    compileable = getattr(construct, "compile", None)
    if compileable is None:
        return None
    try:
        return str(construct.compile(dialect=dialect))
    except Exception:
        return None


def _record_transaction(sink, event: str) -> None:
    sink["transactions"].append(
        {
            "event": event,
            "revision": sink["current_revision"],
            "at": _utc_now(),
        }
    )


def install_operation_audit(context, sink, *, as_sql: bool) -> None:
    """Patch the dialect impl to observe statements and transaction events.

    The impl instance is patched in place rather than replaced, because the
    :class:`~alembic.operations.Operations` machinery keeps a direct reference
    to the original impl and routes every DDL helper (``create_table``,
    ``add_column`` ...) through its ``_exec`` method.
    """
    impl = context.impl
    original_exec = impl._exec
    original_static_output = impl.static_output
    original_emit_begin = impl.emit_begin
    original_emit_commit = impl.emit_commit

    def audited_exec(construct, execution_options=None, *args, **kwargs):
        rendered = _render(construct, impl.dialect)
        if rendered is not None:
            category = _classify(rendered)
            if category is not None:
                sink["operations"].append(
                    {
                        "category": category,
                        "revision": sink["current_revision"],
                        "at": _utc_now(),
                    }
                )
        if execution_options is None:
            return original_exec(construct, *args, **kwargs)
        return original_exec(construct, execution_options, *args, **kwargs)

    def audited_static_output(text_value):
        token = text_value.strip().rstrip(";").upper()
        if as_sql and token in ("BEGIN", "COMMIT"):
            _record_transaction(sink, token)
        return original_static_output(text_value)

    def audited_emit_begin():
        if not as_sql:
            _record_transaction(sink, "BEGIN")
        return original_emit_begin()

    def audited_emit_commit():
        if not as_sql:
            _record_transaction(sink, "COMMIT")
        return original_emit_commit()

    impl._exec = audited_exec
    impl.static_output = audited_static_output
    impl.emit_begin = audited_emit_begin
    impl.emit_commit = audited_emit_commit

    _install_step_proxy(context, sink)
    if not as_sql:
        _install_transaction_proxy(context, sink)


def _step_revision_id(step) -> str | None:
    """Return the target revision id of a migration step, if available."""
    revision = getattr(step, "revision", None)
    if revision is not None and hasattr(revision, "revision"):
        return revision.revision
    info = getattr(step, "info", None)
    return getattr(info, "revision", None)


def _install_step_proxy(context, sink) -> None:
    """Tag every captured statement with the revision currently executing.

    The ``on_version_apply`` callback only fires *after* a revision's DDL has
    run, so the active revision is established here by wrapping each step's
    migration callable before the step loop invokes it.  The same code path is
    used in offline and online mode.
    """
    original_run_migrations = context.run_migrations

    def run_migrations(*args, **kwargs):
        migrations_fn = context._migrations_fn

        def tagged_migrations_fn(current_heads, migration_context):
            for step in migrations_fn(current_heads, migration_context):
                revision_id = _step_revision_id(step)
                # Tag immediately, before the step's transaction is opened, so
                # the opening BEGIN is attributed to the incoming revision.
                sink["current_revision"] = revision_id
                original_fn = step.migration_fn

                def tagged_fn(_revision_id=revision_id, _fn=original_fn, **kw):
                    sink["current_revision"] = _revision_id
                    return _fn(**kw)

                # Keep the step's own introspection (e.g. short_log) pointing
                # at the original upgrade/downgrade callable name.
                tagged_fn.__name__ = getattr(
                    original_fn, "__name__", "migration_fn"
                )
                step.migration_fn = tagged_fn
                yield step

        context._migrations_fn = tagged_migrations_fn
        try:
            return original_run_migrations(*args, **kwargs)
        finally:
            context._migrations_fn = migrations_fn

    context.run_migrations = run_migrations


def _install_transaction_proxy(context, sink) -> None:
    """Observe the real online per-revision transaction boundaries.

    SQLite reports ``transactional_ddl=False``; with
    ``transaction_per_migration=True`` Alembic opens a SQLAlchemy
    ``Transaction`` for each revision and commits it on context exit.  Wrapping
    ``begin_transaction`` records those moments, making the commit point
    visible in the evidence table.
    """
    original_begin = context.begin_transaction

    def begin_transaction(_per_migration: bool = False):
        manager = original_begin(_per_migration=_per_migration)
        return _CommitObservingManager(manager, sink, _per_migration)

    context.begin_transaction = begin_transaction


class _CommitObservingManager:
    def __init__(self, manager, sink, per_migration: bool) -> None:
        self._manager = manager
        self._sink = sink
        self._per_migration = per_migration

    def __enter__(self):
        if self._per_migration:
            _record_transaction(self._sink, "BEGIN")
        return self._manager.__enter__()

    def __exit__(self, exc_type, exc, traceback):
        result = self._manager.__exit__(exc_type, exc, traceback)
        if self._per_migration and exc_type is None:
            _record_transaction(self._sink, "COMMIT")
        return result


def on_version_apply(ctx, step, heads, run_args):
    """Alembic ``on_version_apply`` callback used on both execution paths."""
    sink = ctx.config.attributes["audit_sink"]
    sink["current_revision"] = step.up_revision_id
    sink["revisions"].append(
        {
            "revision": step.up_revision_id,
            "from_revision": list(step.down_revision_ids) or None,
            "direction": "upgrade" if step.is_upgrade else "downgrade",
            "at": _utc_now(),
        }
    )


def ensure_audit_table(connection) -> None:
    """Create the evidence table (online path only)."""
    connection.execute(
        text(
            f"""
            CREATE TABLE IF NOT EXISTS {AUDIT_TABLE} (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                path TEXT NOT NULL,
                revision TEXT NOT NULL,
                direction TEXT NOT NULL,
                phase TEXT NOT NULL,
                event TEXT NOT NULL,
                detail TEXT,
                fingerprint TEXT,
                recorded_at TEXT NOT NULL
            )
            """
        )
    )


def _insert_event(connection, params) -> None:
    connection.execute(
        text(
            f"""
            INSERT INTO {AUDIT_TABLE}
                (path, revision, direction, phase, event, detail,
                 fingerprint, recorded_at)
            VALUES
                (:path, :revision, :direction, :phase, :event, :detail,
                 :fingerprint, :recorded_at)
            """
        ),
        params,
    )


def record_online_evidence(connection, sink) -> None:
    """Persist the captured online evidence, including commit timing.

    Rows are written in chronological order so the table reads as a timeline:
    each revision's ``BEGIN``, its schema operations, its ``version_apply``
    marker and finally the durable ``COMMIT``.
    """
    ensure_audit_table(connection)
    fingerprint = _fingerprint(sink["operations"])
    direction_by_revision = {
        revision["revision"]: revision["direction"]
        for revision in sink["revisions"]
    }

    timeline: list[tuple[str, dict]] = []

    for revision in sink["revisions"]:
        timeline.append(
            (
                revision["at"],
                {
                    "path": "online",
                    "revision": revision["revision"],
                    "direction": revision["direction"],
                    "phase": "revision",
                    "event": "version_apply",
                    "detail": None,
                    "fingerprint": fingerprint,
                    "recorded_at": revision["at"],
                },
            )
        )

    for index, entry in enumerate(sink["operations"]):
        timeline.append(
            (
                entry["at"],
                {
                    "path": "online",
                    "revision": entry["revision"],
                    "direction": direction_by_revision.get(
                        entry["revision"], "upgrade"
                    ),
                    "phase": "operation",
                    "event": entry["category"],
                    "detail": str(index),
                    "fingerprint": fingerprint,
                    "recorded_at": entry["at"],
                },
            )
        )

    for txn in sink["transactions"]:
        timeline.append(
            (
                txn["at"],
                {
                    "path": "online",
                    "revision": txn["revision"],
                    "direction": direction_by_revision.get(
                        txn["revision"], "upgrade"
                    ),
                    "phase": "transaction",
                    "event": txn["event"],
                    "detail": None,
                    "fingerprint": fingerprint,
                    "recorded_at": txn["at"],
                },
            )
        )

    for _, params in sorted(timeline, key=lambda item: item[0]):
        _insert_event(connection, params)


def write_offline_evidence(sink, output_path: str, sql_path: str) -> str:
    """Write a JSON credential describing the offline-rendered migration."""
    fingerprint = _fingerprint(sink["operations"])
    payload = {
        "path": "offline",
        "dialect": "sqlite",
        "revisions": sink["revisions"],
        "operations": sink["operations"],
        "operation_categories": [
            entry["category"] for entry in sink["operations"]
        ],
        "operation_count": len(sink["operations"]),
        "transaction_events": sink["transactions"],
        "fingerprint": fingerprint,
        "sql_artifact": os.path.basename(sql_path),
        "generated_at": _utc_now(),
    }
    with open(output_path, "w", encoding="utf-8") as handle:
        json.dump(payload, handle, indent=2, ensure_ascii=False)
        handle.write("\n")
    return fingerprint


def write_online_evidence(sink, output_path: str, db_artifact: str) -> str:
    """Write a JSON credential describing the migration applied to the DB."""
    fingerprint = _fingerprint(sink["operations"])
    payload = {
        "path": "online",
        "dialect": "sqlite",
        "revisions": sink["revisions"],
        "operations": sink["operations"],
        "operation_categories": [
            entry["category"] for entry in sink["operations"]
        ],
        "operation_count": len(sink["operations"]),
        "transaction_events": sink["transactions"],
        "fingerprint": fingerprint,
        "db_artifact": os.path.basename(db_artifact),
        "audit_table": AUDIT_TABLE,
        "generated_at": _utc_now(),
    }
    with open(output_path, "w", encoding="utf-8") as handle:
        json.dump(payload, handle, indent=2, ensure_ascii=False)
        handle.write("\n")
    return fingerprint


def new_sink():
    return {
        "operations": [],
        "transactions": [],
        "revisions": [],
        "current_revision": None,
    }
