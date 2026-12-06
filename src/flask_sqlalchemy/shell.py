from __future__ import annotations

import typing as t

import sqlalchemy as sa
import sqlalchemy.orm as sa_orm

_Fields = t.Union[
    str, t.Sequence[str], t.AbstractSet[str], t.Mapping[str, "str | None"]
]


class ShellCatalogError(ValueError):
    """Raised when an approved shell catalog entry cannot be built.

    This occurs when an approved model is not registered by the current application,
    its bind is not configured, or an approved field is not a mapped column.

    .. versionadded:: 3.2
    """

    def __init__(self, qualified: str, reason: str) -> None:
        self.qualified = qualified
        """The fully qualified model name that could not be built."""

        self.reason = reason
        """Why the entry could not be built."""

        super().__init__(f"Cannot build shell catalog entry {qualified}: {reason}")


class ShellCatalog:
    """A read-only, per-application catalog of approved model projections for
    ``flask shell``.

    A catalog is created when the shell starts from the current application's
    registered models. It only exposes models whose fully qualified name
    (``module:qualname``) was approved, and each entry only returns the approved
    columns. Models with the same display name are qualified by their bind key so
    the approved source can be told apart.

    This mode constrains the variables added to ``flask shell`` and the columns
    returned when reading a sample. It is not a Python sandbox. Use the
    application's existing deployment permissions to limit what shell users can
    import or access directly.

    :param app: The Flask application the catalog belongs to.
    :param db: The extension instance registered with the application.
    :param approved: Map of approved fully qualified model names to their approved
        fields. Fields can be a column name, a sequence or set of column names, or
        a dict mapping column names to output labels. ``None`` as a label keeps the
        column name.

    :raises ShellCatalogError: If an approved model or field cannot be delivered
        for the application.

    .. versionadded:: 3.2
    """

    def __init__(
        self,
        app: t.Any,
        db: t.Any,
        approved: t.Mapping[str, _Fields],
        strict: bool = True,
    ) -> None:
        self.app = app
        """The Flask application this catalog was created for."""

        requested = {
            name: _normalize_fields(fields) for name, fields in approved.items()
        }
        entries = _collect_entries(db, requested, strict=strict)
        self._entries = entries
        self._approved: dict[str, dict[str, str]] = {
            entry.qualified: dict(entry.field_map) for entry in entries.values()
        }

    def __repr__(self) -> str:
        return f"<ShellCatalog {self.app.import_name} entries={len(self)}>"

    @property
    def model_names(self) -> dict[str, str]:
        """Map of public shell variable names to approved fully qualified model
        names.

        The variable is the model's class name when it is unique among the
        approved models, otherwise it is prefixed with the bind key and class
        name, such as ``"auth_User"``. If that is not unique either, the fully
        qualified name is used.
        """
        return {name: entry.qualified for name, entry in self._entries.items()}

    @property
    def approved(self) -> dict[str, dict[str, str]]:
        """A copy of the delivered catalog metadata: fully qualified model names
        mapped to their approved fields and output labels.
        """
        return {name: dict(fields) for name, fields in self._approved.items()}

    def __getitem__(self, name: str) -> ShellModel:
        """Get an approved model entry by its public shell variable name.

        :raises KeyError: If the name was not approved for this application.
        """
        try:
            return self._entries[name]
        except KeyError:
            raise KeyError(
                f"{name!r} is not an approved model name in this shell catalog"
            ) from None

    def __iter__(self) -> t.Iterator[str]:
        return iter(self._entries)

    def __len__(self) -> int:
        return len(self._entries)

    def __contains__(self, name: object) -> bool:
        return name in self._entries

    def catalog(self) -> dict[str, str]:
        """Return a copy of the public catalog, mapping each public shell variable
        to its approved fully qualified model name.
        """
        return self.model_names


class ShellModel:
    """An approved model entry in a :class:`ShellCatalog`.

    Values are read directly from the model's bound engine rather than through the
    session, and only the approved columns are projected. Unapproved columns are
    never selected or exposed by :meth:`rows`.

    :param mapper: The SQLAlchemy mapper for the approved model.
    :param bind_key: The bind key the model's table is registered with.
    :param fields: Map of approved column keys to output labels.
    :param engine: The engine for the model's bind key.
    """

    def __init__(
        self,
        mapper: sa_orm.Mapper[t.Any],
        bind_key: str | None,
        fields: dict[str, str],
        engine: sa.engine.Engine,
    ) -> None:
        self._mapper = mapper
        self._model = mapper.class_
        self._engine = engine
        self.bind_key = bind_key
        """The bind key the model's table is registered with."""

        self._fields = _order_fields(mapper, fields)
        self._qualified = _qualified_name(self._model)

    def __repr__(self) -> str:
        return (
            f"<ShellModel {self.qualified} bind={self.bind_key!r}"
            f" fields={self.fields!r}>"
        )

    @property
    def qualified(self) -> str:
        """The fully qualified name of the approved model, ``module:qualname``."""
        return self._qualified

    @property
    def table_name(self) -> str | None:
        """The approved model's table name."""
        table = self._mapper.local_table
        return None if table is None else table.name

    @property
    def field_map(self) -> dict[str, str]:
        """A copy of the approved columns mapped to their output labels."""
        return dict(self._fields)

    @property
    def fields(self) -> tuple[str, ...]:
        """The approved output field names, in model column order."""
        return tuple(self._fields.values())

    @property
    def columns(self) -> dict[str, dict[str, t.Any]]:
        """Metadata for the approved columns only, keyed by output field name.

        Each value has ``name``, ``type``, ``nullable``, and ``primary_key`` keys.
        Unapproved columns are not described.
        """
        return {
            label: {
                "name": column,
                "type": str(self._get_column(column).type),
                "nullable": self._get_column(column).nullable,
                "primary_key": self._get_column(column).primary_key,
            }
            for column, label in self._fields.items()
        }

    def rows(self, *, limit: int | None = 100) -> list[dict[str, t.Any]]:
        """Query the approved columns from the model's bind engine, returning a
        list of dictionaries keyed by the approved output field names.

        Only the approved columns are selected and returned. Unknown or internal
        columns are never included.

        :param limit: The maximum number of rows to return, or ``None`` for no
            limit.
        """
        if limit is not None and limit < 1:
            raise ValueError("'limit' must be a positive integer or None.")

        statement = sa.select(
            *(
                getattr(self._model, column).label(label)
                for column, label in self._fields.items()
            )
        )
        # Joined inheritance models have columns in both the child and parent
        # tables, so select from the mapper's full selectable.
        statement = statement.select_from(self._mapper.persist_selectable)

        if self._mapper.primary_key:
            statement = statement.order_by(*self._mapper.primary_key)

        if limit is not None:
            statement = statement.limit(limit)

        with self._engine.connect() as conn:
            result = conn.execute(statement)
            keys = list(result.keys())
            return [dict(zip(keys, row)) for row in result]

    def _get_column(self, name: str) -> sa.Column[t.Any]:
        """Get the mapped column for an approved attribute name."""
        return t.cast("sa.Column[t.Any]", self._mapper.get_property(name).columns[0])


def build_shell_catalog(
    app: t.Any,
    db: t.Any,
    approved: t.Mapping[str, _Fields],
    strict: bool = True,
) -> ShellCatalog:
    """Build a :class:`ShellCatalog` for the current application.

    This is used by :meth:`.SQLAlchemy.init_app` when the restricted shell mode is
    configured.

    .. versionadded:: 3.2
    """
    return ShellCatalog(app, db, approved, strict=strict)


def _collect_entries(
    db: t.Any, approved: dict[str, dict[str, str]], *, strict: bool
) -> dict[str, ShellModel]:
    """Collect approved mappers for the current application and its engines."""
    engines = db.engines
    base_model = db.Model
    entries: list[ShellModel] = []
    seen: set[str] = set()

    for mapper in base_model._sa_registry.mappers:
        model = mapper.class_
        qualified = _qualified_name(model)

        if qualified not in approved:
            continue

        if qualified in seen:
            continue

        if not isinstance(model, type) or not issubclass(model, base_model):
            if not strict:
                continue

            raise ShellCatalogError(
                qualified, "the approved name does not refer to a model of this app"
            )

        bind_key = _model_bind_key(mapper)

        if bind_key not in engines:
            if not strict:
                continue

            raise ShellCatalogError(
                qualified, f"bind key {bind_key!r} is not configured for this app"
            )

        seen.add(qualified)

        try:
            entries.append(
                ShellModel(mapper, bind_key, approved[qualified], engines[bind_key])
            )
        except ValueError as e:
            raise ShellCatalogError(qualified, str(e)) from None

    if strict:
        for name in approved:
            if name not in seen:
                raise ShellCatalogError(name, "approved model is not registered")

    entries.sort(key=lambda entry: (entry._model.__name__, entry._qualified))
    names = _assign_names(entries)
    return dict(zip(names, entries))


def _assign_names(entries: list[ShellModel]) -> list[str]:
    """Choose a public variable name for each entry.

    The plain class name is used when it is unique. When several approved models
    share a display name, each is prefixed with its bind key so the approved source
    is explicit. If that is not unique either, the fully qualified name is used.
    """
    counts: dict[str, int] = {}

    for entry in entries:
        counts[entry._model.__name__] = counts.get(entry._model.__name__, 0) + 1

    names: list[str] = []
    # Flask's shell context always provides these names.
    used: set[str] = {"app", "g", "catalog", "find"}

    for entry in entries:
        short = entry._model.__name__

        if counts[short] == 1:
            name = short
        else:
            prefix = entry.bind_key or "default"
            name = f"{prefix}_{short}"

        if name in used:
            name = entry.qualified

        if name in used:
            raise ValueError(
                "Approved shell catalog models could not be given unique names:"
                f" {entry.qualified}"
            )

        used.add(name)
        names.append(name)

    return names


def _normalize_fields(fields: _Fields) -> dict[str, str]:
    """Normalize an approved field annotation to a map of column keys to labels."""
    if isinstance(fields, str):
        return {fields: fields}

    if isinstance(fields, t.Mapping):
        normalized: dict[str, str] = {}

        for key, value in fields.items():
            if not isinstance(key, str):
                raise TypeError("Approved field names must be strings.")

            if value is None:
                value = key

            if not isinstance(value, str):
                raise TypeError("Approved field labels must be strings or None.")

            normalized[key] = value

        return normalized

    if isinstance(fields, (list, tuple, set, frozenset)):
        normalized = {}

        for name in fields:
            if not isinstance(name, str):
                raise TypeError("Approved field names must be strings.")

            if name in normalized:
                raise ValueError(f"Duplicate approved field {name!r}.")

            normalized[name] = name

        return normalized

    raise TypeError(
        "Approved fields must be a string, a sequence or set of strings, or a"
        " dict mapping column names to output labels."
    )


def _order_fields(
    mapper: sa_orm.Mapper[t.Any], fields: dict[str, str]
) -> dict[str, str]:
    """Order approved fields by model column order and validate their names."""
    if not fields:
        raise ValueError(
            f"At least one field must be approved for {_qualified_name(mapper.class_)}."
        )

    columns = {column.key for column in mapper.column_attrs}

    for name in fields:
        if name not in columns:
            raise ValueError(
                f"{name!r} is not a mapped column of"
                f" {_qualified_name(mapper.class_)}."
            )

    ordered = {
        column.key: fields[column.key]
        for column in mapper.column_attrs
        if column.key in fields
    }
    return ordered


def _qualified_name(model: type) -> str:
    return f"{model.__module__}:{model.__qualname__}"


def _model_bind_key(mapper: sa_orm.Mapper[t.Any]) -> str | None:
    """Get the bind key associated with the mapper's table."""
    table = mapper.local_table

    if table is None:
        return None

    return t.cast(t.Optional[str], table.metadata.info.get("bind_key"))
