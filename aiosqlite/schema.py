# Copyright Amethyst Reese
# Licensed under the MIT license

"""
Structure-only descriptions of a SQLite database.

Unlike :meth:`Connection.iterdump`, this module never reads table rows.  It only
inspects catalog metadata (``sqlite_master`` and ``PRAGMA table_info``) so that a
schema can be shared without leaking any record content.

Default values are split into two categories so that values carrying internal
configuration can be withheld while harmless, shareable defaults stay visible.
The same classification rule is applied to every column produced by a single
:meth:`Connection.iter_schema` call, giving one consistent view per invocation.
"""

from dataclasses import dataclass
from typing import Any, Optional, Sequence

__all__ = [
    "ALLOWED",
    "RESTRICTED",
    "NO_DEFAULT",
    "REDACTED",
    "ColumnSchema",
    "classify_default",
    "is_restricted_column",
]

#: Column default is present and safe to include in a shared schema.
ALLOWED = "allowed"

#: Column default is considered internal configuration and is redacted.
RESTRICTED = "restricted"

#: Column has no ``DEFAULT`` clause.
NO_DEFAULT = "none"

#: Placeholder emitted in place of a restricted default value.
REDACTED = "<redacted>"

#: Substrings (matched case-insensitively against a column name) that mark a
#: column as carrying internal configuration when it also has a default value.
SENSITIVE_NAME_MARKERS: tuple[str, ...] = (
    "secret",
    "password",
    "passwd",
    "token",
    "api_key",
    "apikey",
    "private",
    "credential",
    "internal",
)


@dataclass(frozen=True)
class ColumnSchema:
    """Metadata describing a single column, with no row data attached."""

    table: str
    cid: int
    name: str
    type: Optional[str]
    notnull: bool
    default: Optional[Any]
    pk: int
    classification: str

    def as_dict(self) -> dict[str, Any]:
        """Return a plain mapping, ready to be serialized for sharing."""
        return {
            "table": self.table,
            "cid": self.cid,
            "name": self.name,
            "type": self.type,
            "notnull": self.notnull,
            "default": self.default,
            "pk": self.pk,
            "classification": self.classification,
        }


def is_restricted_column(
    column_name: str,
    restricted: Optional[Sequence[str]] = None,
) -> bool:
    """
    Decide whether ``column_name`` holds an internal configuration value.

    A column is restricted when it is named explicitly in ``restricted`` or when
    its name contains one of :data:`SENSITIVE_NAME_MARKERS`.  The decision only
    depends on the column name, so the outcome stays stable for the whole run.
    """
    name = column_name.lower()

    if restricted:
        wanted = {item.lower() for item in restricted}
        if name in wanted:
            return True

    return any(marker in name for marker in SENSITIVE_NAME_MARKERS)


def classify_default(
    column_name: str,
    default_value: Optional[Any],
    restricted: Optional[Sequence[str]] = None,
) -> str:
    """
    Classify a column's default as :data:`ALLOWED`, :data:`RESTRICTED` or
    :data:`NO_DEFAULT`.

    Columns without a default are :data:`NO_DEFAULT`.  Columns flagged by
    :func:`is_restricted_column` are :data:`RESTRICTED`; every other default is
    :data:`ALLOWED` and may be shared as-is.
    """
    if default_value is None:
        return NO_DEFAULT

    if is_restricted_column(column_name, restricted):
        return RESTRICTED

    return ALLOWED


def build_column_schema(
    table: str,
    row: Sequence[Any],
    restricted: Optional[Sequence[str]] = None,
) -> ColumnSchema:
    """
    Build a :class:`ColumnSchema` from one ``PRAGMA table_info`` row.

    Restricted defaults are replaced by :data:`REDACTED` here, which guarantees
    the underlying value never reaches the shared structure, even by accident.
    """
    cid, name, col_type, notnull, default_value, pk = row
    classification = classify_default(name, default_value, restricted)

    if classification == RESTRICTED:
        default_value = REDACTED

    return ColumnSchema(
        table=table,
        cid=cid,
        name=name,
        type=col_type,
        notnull=bool(notnull),
        default=default_value,
        pk=pk,
        classification=classification,
    )
