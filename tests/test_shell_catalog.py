from __future__ import annotations

import typing as t

import pytest
import sqlalchemy as sa
from flask import Flask

from flask_sqlalchemy import SQLAlchemy
from flask_sqlalchemy.cli import add_shell_catalog
from flask_sqlalchemy.shell import ShellCatalog
from flask_sqlalchemy.shell import ShellCatalogError
from flask_sqlalchemy.shell import ShellModel


def _registered_extension(app: Flask) -> SQLAlchemy:
    return t.cast(SQLAlchemy, app.extensions["sqlalchemy"])


def _app(name: str, bind: str) -> Flask:
    app = Flask(name, instance_path=f"/tmp/fsa-shell-{name}")
    app.config["SQLALCHEMY_DATABASE_URI"] = "sqlite://"
    app.config["SQLALCHEMY_BINDS"] = {bind: "sqlite://"}
    return app


def _model(
    base: t.Any,
    module: str,
    name: str,
    bind: str,
    table: str,
    columns: dict[str, sa.Column[t.Any]],
) -> t.Any:
    namespace = {
        "__module__": module,
        "__qualname__": name,
        "__bind_key__": bind,
        "__tablename__": table,
        **columns,
    }
    return type(name, (base,), namespace)


def _columns() -> dict[str, sa.Column[t.Any]]:
    return {
        "id": sa.Column("id", sa.Integer, primary_key=True),
        "name": sa.Column("name", sa.String(50)),
        "secret": sa.Column("secret", sa.String(50)),
    }


@pytest.fixture
def two_apps() -> t.Iterator[tuple[Flask, Flask, SQLAlchemy, t.Any, t.Any, t.Any]]:
    db = SQLAlchemy()
    alpha = _app("alpha", "alpha")
    beta = _app("beta", "beta")
    alpha.config["SQLALCHEMY_SHELL_CATALOG"] = {
        "apps.alpha.models:Visible": {"id": "id", "name": "display_name"},
    }
    db.init_app(alpha)
    db.init_app(beta)

    AlphaVisible = _model(
        db.Model, "apps.alpha.models", "Visible", "alpha", "alpha_visible", _columns()
    )
    AlphaHidden = _model(
        db.Model, "apps.alpha.models", "Hidden", "alpha", "alpha_hidden", _columns()
    )
    BetaNote = _model(
        db.Model, "apps.beta.models", "BetaNote", "beta", "beta_note", _columns()
    )
    BetaUser = _model(
        db.Model, "apps.beta.models", "User", "beta", "beta_user", _columns()
    )

    with alpha.app_context():
        db.create_all(bind_key=["alpha"])
        db.session.add(AlphaVisible(name="alpha-visible", secret="alpha-secret"))
        db.session.add(AlphaHidden(name="alpha-hidden", secret="alpha-secret"))
        db.session.commit()

    with beta.app_context():
        db.create_all(bind_key=["beta"])
        db.session.add(BetaNote(name="beta-note", secret="beta-secret"))
        db.session.add(BetaUser(name="beta-user", secret="beta-secret"))
        db.session.commit()

    yield alpha, beta, db, AlphaVisible, BetaNote, BetaUser


def test_catalog_is_per_application(
    two_apps: tuple[Flask, Flask, SQLAlchemy, t.Any, t.Any, t.Any],
) -> None:
    alpha, beta, db, AlphaVisible, BetaNote, BetaUser = two_apps

    with alpha.app_context():
        alpha_context = alpha.make_shell_context()
        assert "db" not in alpha_context
        assert "catalog" in alpha_context
        assert "find" in alpha_context
        assert alpha_context["Visible"].rows() == [
            {"id": 1, "display_name": "alpha-visible"}
        ]
        assert set(alpha_context["Visible"].columns) == {"id", "display_name"}
        catalog = alpha_context["catalog"]
        assert catalog.catalog() == {"Visible": "apps.alpha.models:Visible"}
        assert catalog["Visible"].qualified == "apps.alpha.models:Visible"
        assert catalog["Visible"].bind_key == "alpha"
        assert isinstance(catalog, ShellCatalog)

    with beta.app_context():
        beta_context = beta.make_shell_context()
        assert beta_context["db"] is _registered_extension(beta)
        assert beta_context["User"] is BetaUser
        # The ordinary shell includes every registered model by class name.
        assert beta_context["BetaNote"] is BetaNote
        assert "catalog" not in beta_context
        assert "find" not in beta_context

    with alpha.app_context():
        catalog = alpha.make_shell_context()["catalog"]
        assert catalog["Visible"].qualified == "apps.alpha.models:Visible"


def test_sample_projection_excludes_internal_columns(
    two_apps: tuple[Flask, Flask, SQLAlchemy, t.Any, t.Any, t.Any],
) -> None:
    alpha, beta, db, AlphaVisible, BetaNote, BetaUser = two_apps

    with alpha.app_context():
        entry = alpha.make_shell_context()["find"]("Visible")
        assert isinstance(entry, ShellModel)
        rows = entry.rows()
        assert rows == [{"id": 1, "display_name": "alpha-visible"}]
        assert "secret" not in rows[0]

        columns = entry.columns
        assert set(columns) == {"id", "display_name"}
        assert "secret" not in columns

    with beta.app_context():
        assert BetaUser.query.count() == 1
        assert BetaNote.query.count() == 1


def test_unapproved_finder_lookup_is_rejected(
    two_apps: tuple[Flask, Flask, SQLAlchemy, t.Any, t.Any, t.Any],
) -> None:
    alpha, beta, db, AlphaVisible, BetaNote, BetaUser = two_apps

    with alpha.app_context():
        context = alpha.make_shell_context()
        with pytest.raises(KeyError, match="not an approved model"):
            context["find"]("Hidden")

        with pytest.raises(KeyError):
            context["catalog"]["User"]

        with pytest.raises(KeyError):
            context["catalog"]["Hidden"]
        assert context["catalog"].approved == {
            "apps.alpha.models:Visible": {"id": "id", "name": "display_name"}
        }
        assert "apps.alpha.models:Hidden" not in context["catalog"].approved


def test_catalog_is_read_only(
    two_apps: tuple[Flask, Flask, SQLAlchemy, t.Any, t.Any, t.Any],
) -> None:
    alpha, beta, db, AlphaVisible, BetaNote, BetaUser = two_apps

    with alpha.app_context():
        catalog = alpha.make_shell_context()["catalog"]
        assert not hasattr(catalog["Visible"], "model")
        assert not hasattr(catalog["Visible"], "mapper")
        assert not hasattr(catalog["Visible"], "query")
        assert not hasattr(catalog["Visible"], "session")
        assert catalog.app is alpha


def test_shell_catalog_requires_configuration(app: Flask) -> None:
    db = SQLAlchemy(app)

    with app.app_context():
        with pytest.raises(RuntimeError, match="not enabled"):
            db.shell_catalog()


def test_duplicate_display_names_use_bind_prefix(app: Flask) -> None:
    app.config["SQLALCHEMY_BINDS"] = {"alpha": "sqlite://", "beta": "sqlite://"}
    app.config["SQLALCHEMY_SHELL_CATALOG"] = {
        "apps.alpha.models:User": ["id", "name"],
        "apps.beta.models:User": ["id", "name"],
    }
    db = SQLAlchemy(app)

    AlphaUser = _model(
        db.Model, "apps.alpha.models", "User", "alpha", "alpha_user", _columns()
    )
    BetaUser = _model(
        db.Model, "apps.beta.models", "User", "beta", "beta_user", _columns()
    )

    with app.app_context():
        db.create_all(bind_key=["alpha", "beta"])
        db.session.add(AlphaUser(name="alpha-user", secret="alpha-secret"))
        db.session.add(BetaUser(name="beta-user", secret="beta-secret"))
        db.session.commit()

        context = app.make_shell_context()
        catalog = context["catalog"]
        assert catalog.catalog() == {
            "alpha_User": "apps.alpha.models:User",
            "beta_User": "apps.beta.models:User",
        }
        assert context["find"]("alpha_User").rows() == [{"id": 1, "name": "alpha-user"}]
        assert context["find"]("beta_User").rows() == [{"id": 1, "name": "beta-user"}]
        # approved records from different binds are never collapsed by display name
        assert catalog.approved == {
            "apps.alpha.models:User": {"id": "id", "name": "name"},
            "apps.beta.models:User": {"id": "id", "name": "name"},
        }

        with pytest.raises(KeyError):
            catalog["User"]


def test_catalog_requires_registered_application() -> None:
    db = SQLAlchemy(shell_catalog_models={})
    app = Flask(__name__)

    with pytest.raises(RuntimeError, match="not registered"):
        with app.app_context():
            db.shell_catalog()


def test_catalog_unknown_approval_raises(app: Flask) -> None:
    app.config["SQLALCHEMY_SHELL_CATALOG"] = {"app:Missing": ["id"]}
    db = SQLAlchemy(app)

    _model(db.Model, "app", "Later", None, "later", _columns())

    with app.app_context():
        with pytest.raises(ShellCatalogError):
            db.shell_catalog()


def test_catalog_unconfigured_bind_raises(app: Flask) -> None:
    app.config["SQLALCHEMY_SHELL_CATALOG"] = {"app:Elsewhere": ["id"]}
    db = SQLAlchemy(app)

    _model(db.Model, "app", "Elsewhere", "other", "elsewhere", _columns())

    with app.app_context():
        with pytest.raises(ShellCatalogError, match="not configured"):
            db.shell_catalog()


def test_catalog_validation_unknown_field(app: Flask) -> None:
    app.config["SQLALCHEMY_SHELL_CATALOG"] = {"app:Model": ["missing"]}
    db = SQLAlchemy(app)

    _model(db.Model, "app", "Model", None, "model", _columns())

    with app.app_context():
        with pytest.raises(ShellCatalogError, match="not a mapped column"):
            db.shell_catalog()


def test_catalog_approved_metadata_is_copy(app: Flask) -> None:
    app.config["SQLALCHEMY_SHELL_CATALOG"] = {
        "app:Model": {"id": "id", "name": "display_name"},
    }
    db = SQLAlchemy(app)

    _model(db.Model, "app", "Model", None, "model", _columns())

    with app.app_context():
        catalog = db.shell_catalog()
        approved = catalog.approved
        assert approved == {"app:Model": {"id": "id", "name": "display_name"}}
        assert "secret" not in approved["app:Model"]

        approved["app:Model"]["id"] = "changed"
        assert catalog.approved["app:Model"]["id"] == "id"


def test_add_shell_catalog_direct(
    two_apps: tuple[Flask, Flask, SQLAlchemy, t.Any, t.Any, t.Any],
) -> None:
    alpha, beta, db, AlphaVisible, BetaNote, BetaUser = two_apps

    with alpha.app_context():
        context = add_shell_catalog(
            {"apps.alpha.models:Visible": {"id": "id", "name": "display_name"}},
            strict=True,
        )
        assert context["catalog"]["Visible"].rows() == [
            {"id": 1, "display_name": "alpha-visible"}
        ]
