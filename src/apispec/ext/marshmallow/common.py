"""Utilities to get schema instances/classes"""

from __future__ import annotations

import copy
import warnings

import marshmallow
import marshmallow.class_registry
from marshmallow import fields

from apispec.core import Components

MODIFIERS = ["only", "exclude", "load_only", "dump_only", "partial"]

#: Direction of a schema usage. ``"load"`` is the request/write side
#: (marshmallow deserialization) and ``"dump"`` is the response/public
#: side (marshmallow serialization).
DIRECTION_LOAD = "load"
DIRECTION_DUMP = "dump"

_DIRECTION_ALIASES = {
    "request": DIRECTION_LOAD,
    "requests": DIRECTION_LOAD,
    "write": DIRECTION_LOAD,
    "writes": DIRECTION_LOAD,
    "input": DIRECTION_LOAD,
    "in": DIRECTION_LOAD,
    "response": DIRECTION_DUMP,
    "responses": DIRECTION_DUMP,
    "read": DIRECTION_DUMP,
    "reads": DIRECTION_DUMP,
    "output": DIRECTION_DUMP,
    "out": DIRECTION_DUMP,
}

#: Suffix appended to the resolved base name when generating
#: direction-specific components.
DIRECTION_NAME_SUFFIX = {
    DIRECTION_LOAD: "Load",
    DIRECTION_DUMP: "Dump",
}


def normalize_direction(direction: str | None) -> str | None:
    """Normalize a schema direction to ``"load"`` or ``"dump"``.

    ``None`` means the legacy, direction-neutral behavior in which a single
    component is generated for a schema regardless of where it is used.

    Common aliases such as ``"request"``/``"response"`` are accepted.

    :raises ValueError: if ``direction`` is not a recognized direction.
    """
    if direction is None:
        return None
    if not isinstance(direction, str):
        raise TypeError(
            "Schema direction must be a string ('load' or 'dump') or None, "
            f"got {type(direction).__name__!r}."
        )
    normalized = direction.strip().lower()
    normalized = _DIRECTION_ALIASES.get(normalized, normalized)
    if normalized not in DIRECTION_NAME_SUFFIX:
        raise ValueError(
            f"Unknown schema direction {direction!r}. Expected 'load' (request "
            "side) or 'dump' (response side)."
        )
    return normalized


def resolve_schema_instance(
    schema: type[marshmallow.Schema] | marshmallow.Schema | str,
) -> marshmallow.Schema:
    """Return schema instance for given schema (instance or class).

    :param type|Schema|str schema: instance, class or class name of marshmallow.Schema
    :return: schema instance of given schema (instance or class)
    """
    if isinstance(schema, type) and issubclass(schema, marshmallow.Schema):
        return schema()
    if isinstance(schema, marshmallow.Schema):
        return schema
    return marshmallow.class_registry.get_class(schema)()


def resolve_schema_cls(
    schema: type[marshmallow.Schema] | str | marshmallow.Schema,
) -> type[marshmallow.Schema] | list[type[marshmallow.Schema]]:
    """Return schema class for given schema (instance or class).

    :param type|Schema|str: instance, class or class name of marshmallow.Schema
    :return: schema class of given schema (instance or class)
    """
    if isinstance(schema, type) and issubclass(schema, marshmallow.Schema):
        return schema
    if isinstance(schema, marshmallow.Schema):
        return type(schema)
    return marshmallow.class_registry.get_class(str(schema))


def get_fields(
    schema: type[marshmallow.Schema] | marshmallow.Schema,
    *,
    exclude_dump_only: bool = False,
    exclude_load_only: bool = False,
) -> dict[str, fields.Field]:
    """Return fields from schema.

    :param Schema schema: A marshmallow Schema instance or a class object
    :param bool exclude_dump_only: whether to filter fields in Meta.dump_only
        and fields flagged ``dump_only=True`` (used for the request/load side)
    :param bool exclude_load_only: whether to filter fields in Meta.load_only
        and fields flagged ``load_only=True`` (used for the response/dump side)
    :rtype: dict, of field name field object pairs
    """
    if isinstance(schema, marshmallow.Schema):
        fields = schema.fields
    elif isinstance(schema, type) and issubclass(schema, marshmallow.Schema):
        fields = copy.deepcopy(schema._declared_fields)
    else:
        raise ValueError(f"{schema!r} is neither a Schema class nor a Schema instance.")
    Meta = getattr(schema, "Meta", None)
    warn_if_fields_defined_in_meta(fields, Meta)
    return filter_excluded_fields(
        fields,
        Meta,
        exclude_dump_only=exclude_dump_only,
        exclude_load_only=exclude_load_only,
    )


def warn_if_fields_defined_in_meta(fields: dict[str, fields.Field], Meta):
    """Warns user that fields defined in Meta.fields or Meta.additional will be ignored.

    :param dict fields: A dictionary of fields name field object pairs
    :param Meta: the schema's Meta class
    """
    if getattr(Meta, "fields", None) or getattr(Meta, "additional", None):
        declared_fields = set(fields.keys())
        if (
            set(getattr(Meta, "fields", set())) > declared_fields
            or set(getattr(Meta, "additional", set())) > declared_fields
        ):
            warnings.warn(
                "Only explicitly-declared fields will be included in the Schema Object. "
                "Fields defined in Meta.fields or Meta.additional are ignored.",
                UserWarning,
                stacklevel=2,
            )


def filter_excluded_fields(
    fields: dict[str, fields.Field],
    Meta,
    *,
    exclude_dump_only: bool,
    exclude_load_only: bool = False,
) -> dict[str, fields.Field]:
    """Filter fields that should be ignored in the OpenAPI spec.

    :param dict fields: A dictionary of fields name field object pairs
    :param Meta: the schema's Meta class
    :param bool exclude_dump_only: whether to filter dump_only fields
        (fields only meant for serialization, e.g. read-only identifiers)
    :param bool exclude_load_only: whether to filter load_only fields
        (fields only meant for deserialization, e.g. write-only secrets)
    """
    exclude = set(getattr(Meta, "exclude", []))
    if exclude_dump_only:
        exclude.update(getattr(Meta, "dump_only", []))
    if exclude_load_only:
        exclude.update(getattr(Meta, "load_only", []))

    filtered_fields = {
        key: value
        for key, value in fields.items()
        if key not in exclude
        and not (exclude_dump_only and value.dump_only)
        and not (exclude_load_only and value.load_only)
    }

    return filtered_fields


def make_schema_key(schema: marshmallow.Schema) -> tuple[type[marshmallow.Schema], ...]:
    if not isinstance(schema, marshmallow.Schema):
        raise TypeError("can only make a schema key based on a Schema instance.")
    modifiers = []
    for modifier in MODIFIERS:
        attribute = getattr(schema, modifier)
        try:
            # Hashable (string, tuple)
            hash(attribute)
        except TypeError:
            # Unhashable iterable (list, set)
            attribute = frozenset(attribute)
        modifiers.append(attribute)
    return tuple([schema.__class__, *modifiers])


def get_unique_schema_name(components: Components, name: str, counter: int = 0) -> str:
    """Function to generate a unique name based on the provided name and names
    already in the spec.  Will append a number to the name to make it unique if
    the name is already in the spec.

    :param Components components: instance of the components of the spec
    :param string name: the name to use as a basis for the unique name
    :param int counter: the counter of the number of recursions
    :return: the unique name
    """
    if name not in components.schemas:
        return name
    if not counter:  # first time through recursion
        warnings.warn(
            f"Multiple schemas resolved to the name {name}. The name has been modified. "
            "Either manually add each of the schemas with a different name or "
            "provide a custom schema_name_resolver.",
            UserWarning,
            stacklevel=2,
        )
    else:  # subsequent recursions
        name = name[: -len(str(counter))]
    counter += 1
    return get_unique_schema_name(components, name + str(counter), counter)
