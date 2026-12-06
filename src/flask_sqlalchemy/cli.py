from __future__ import annotations

import typing as t

from flask import current_app


def add_models_to_shell() -> dict[str, t.Any]:
    """Registered with :meth:`~flask.Flask.shell_context_processor` if
    ``add_models_to_shell`` is enabled. Adds the ``db`` instance and all model classes
    to ``flask shell``.
    """
    db = current_app.extensions["sqlalchemy"]
    out = {m.class_.__name__: m.class_ for m in db.Model._sa_registry.mappers}
    out["db"] = db
    return out


def add_shell_catalog(
    approved: dict[str, dict[str, str]],
    strict: bool,
) -> dict[str, t.Any]:
    """Registered with :meth:`~flask.Flask.shell_context_processor` when the
    restricted shell mode is configured. Adds only the approved catalog and its
    finder to ``flask shell``. The ``db`` instance and unapproved models are not
    added.
    """
    catalog = current_app.extensions["sqlalchemy"]._get_shell_catalog(approved, strict)
    out: dict[str, t.Any] = {name: catalog[name] for name in catalog.model_names}
    out["catalog"] = catalog
    out["find"] = _CatalogFinder(catalog)
    return out


class _CatalogFinder:
    """Look up an approved model entry by its public shell variable name."""

    def __init__(self, catalog: t.Any) -> None:
        self.catalog = catalog

    def __call__(self, name: str) -> t.Any:
        return self.catalog[name]

    def __repr__(self) -> str:
        return f"<find entries={len(self.catalog)}>"
