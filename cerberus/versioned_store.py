# -*- coding: utf-8 -*-
"""
In-memory, versioned record store driven by Cerberus validation results.

This module bridges :class:`cerberus.Validator` and a partial-update write
path.  It keeps a clear provenance of a normalized document:

- *writes* -- values the client actually proposed in the request payload,
- *aliases* -- deprecated field names that normalization renamed to their
  canonical counterpart (collisions between an alias and its canonical
  field are rejected and reported against the original request keys),
- *defaults* -- values the schema supplied for newly created items; these
  are never mistaken for explicit writes against an existing record.

Errors are reported against the original request: the keys the client sent
(including aliases) and the index/identifier of the offending array item.
Updates are atomic -- if any proposed write is rejected, the record keeps
its previous version untouched.
"""

from __future__ import absolute_import

from copy import deepcopy

from cerberus.errors import BasicErrorHandler
from cerberus.platform import Mapping
from cerberus.validator import Validator


def _render_path(path):
    """Renders a document path tuple as ``a.b[0].c`` for error messages."""
    rendered = ''
    for part in path:
        if isinstance(part, int):
            rendered += '[%d]' % part
        else:
            rendered += ('.' if rendered else '') + str(part)
    return rendered or '<document>'


class UpdateError(object):
    """A single rejected write, located in the *original* request payload.

    Attributes:
        path: Tuple of keys/indices locating the offending value, using the
            field names as sent by the client (aliases are not rewritten).
        rule: The failed rule or check, e.g. ``'type'``, ``'required'`` or
            ``'alias_conflict'``.
        message: Human readable description.
    """

    def __init__(self, path, rule, message):
        self.path = tuple(path)
        self.rule = rule
        self.message = message

    @property
    def field(self):
        """The original request key (or array index) the error refers to."""
        return self.path[-1] if self.path else None

    def __str__(self):
        return '%s: %s' % (_render_path(self.path), self.message)

    def __repr__(self):
        return 'UpdateError(%r, %r, %r)' % (self.path, self.rule, self.message)

    def __eq__(self, other):
        return isinstance(other, UpdateError) and (
            self.path,
            self.rule,
            self.message,
        ) == (other.path, other.rule, other.message)


class UpdateResult(object):
    """Outcome of :meth:`VersionedRecordStore.update`.

    Attributes:
        ok: Whether every proposed write was accepted and applied.
        record_id: The addressed record.
        version: The record's version after the call (unchanged on failure).
        errors: Tuple of :class:`UpdateError`; empty when ``ok``.
        writes: The normalized client-proposed writes that were applied.
        aliases: Mapping of aliased request paths to their canonical paths.
        defaults: Paths whose values were supplied by schema defaults while
            building *new* items (never applied to pre-existing records).
    """

    def __init__(
        self,
        ok,
        record_id,
        version,
        errors=(),
        writes=None,
        aliases=None,
        defaults=(),
    ):
        self.ok = ok
        self.record_id = record_id
        self.version = version
        self.errors = tuple(errors)
        self.writes = writes or {}
        self.aliases = aliases or {}
        self.defaults = tuple(defaults)

    def __bool__(self):
        return self.ok

    __nonzero__ = __bool__  # Python 2 compatibility idiom, harmless on 3

    def __repr__(self):
        return 'UpdateResult(ok=%r, record_id=%r, version=%r, errors=%r)' % (
            self.ok,
            self.record_id,
            self.version,
            self.errors,
        )


def _deep_merge(base, overlay):
    """Merges ``overlay`` into a copy of ``base``.

    Mappings are merged recursively so undeclared sibling fields survive;
    any other value (including lists) replaces the previous one.
    """
    merged = deepcopy(base)
    for key, value in overlay.items():
        if (
            key in merged
            and isinstance(merged[key], Mapping)
            and isinstance(value, Mapping)
        ):
            merged[key] = _deep_merge(merged[key], value)
        else:
            merged[key] = deepcopy(value)
    return merged


def _item_list_schema(rules, id_field):
    """Returns the item ruleset if ``rules`` describes a list of identified
    mappings, else ``None``."""
    if not isinstance(rules, Mapping) or rules.get('type') != 'list':
        return None
    item_rules = rules.get('schema')
    if not isinstance(item_rules, Mapping) or item_rules.get('type') != 'dict':
        return None
    item_schema = item_rules.get('schema')
    if isinstance(item_schema, Mapping) and id_field in item_schema:
        return item_schema
    return None


def _nested_dict_schema(rules):
    if (
        isinstance(rules, Mapping)
        and rules.get('type') == 'dict'
        and isinstance(rules.get('schema'), Mapping)
    ):
        return rules['schema']
    return None


class _Provenance(object):
    """Accumulates the classification of a normalized update document."""

    def __init__(self):
        self.errors = []
        self.aliases = {}
        self.defaults = []


class VersionedRecordStore(object):
    """Stores records with a monotonically increasing version and applies
    Cerberus-validated partial updates atomically.

    :param schema: A Cerberus validation schema. Deprecated field names are
        expressed with the ``rename`` normalization rule; arrays of
        updatable items are ``list`` fields of ``dict`` items whose item
        schema contains ``id_field``.
    :param id_field: The key that identifies items of nested arrays.
    :param validator_kwargs: Extra keyword arguments forwarded to the
        :class:`~cerberus.Validator` instances used per mapping level
        (e.g. ``allow_unknown``).
    """

    def __init__(self, schema, id_field='id', **validator_kwargs):
        self.schema = schema
        self.id_field = id_field
        validator_kwargs.setdefault('allow_unknown', False)
        validator_kwargs.setdefault('require_all', False)
        self.validator_kwargs = validator_kwargs
        self._records = {}

    def add(self, record_id, document):
        """Seeds a record at version 1. Returns the stored version."""
        self._records[record_id] = {'version': 1, 'document': deepcopy(document)}
        return 1

    def get(self, record_id):
        """Returns a ``(version, document)`` tuple or ``None``."""
        record = self._records.get(record_id)
        if record is None:
            return None
        return record['version'], deepcopy(record['document'])

    def update(self, record_id, payload):
        """Validates and applies a partial update to a record.

        The update is atomic: when any proposed write is rejected the record
        keeps its previous version and content. On success only the declared
        writes are merged into the record; schema defaults are never applied
        to pre-existing (sub-)documents.
        """
        record = self._records.get(record_id)
        if record is None:
            return UpdateResult(
                ok=False,
                record_id=record_id,
                version=None,
                errors=[
                    UpdateError((), 'unknown_record', "unknown record %r" % record_id)
                ],
            )
        if not isinstance(payload, Mapping):
            return UpdateResult(
                ok=False,
                record_id=record_id,
                version=record['version'],
                errors=[
                    UpdateError(
                        (),
                        'document_format',
                        'document must be a mapping, got %r' % type(payload).__name__,
                    )
                ],
            )

        provenance = _Provenance()
        writes = self._process_mapping(
            payload, self.schema, record['document'], (), True, provenance
        )
        if provenance.errors:
            return UpdateResult(
                ok=False,
                record_id=record_id,
                version=record['version'],
                errors=provenance.errors,
            )

        if writes:
            record['document'] = _deep_merge(record['document'], writes)
            record['version'] += 1
        return UpdateResult(
            ok=True,
            record_id=record_id,
            version=record['version'],
            writes=writes,
            aliases=provenance.aliases,
            defaults=provenance.defaults,
        )

    # -- normalization / validation driver --------------------------------

    def _process_mapping(self, payload, schema, existing, path, partial, provenance):
        """Validates one mapping level of the request.

        Returns the write document for this level: the normalized values the
        client declared (plus schema defaults when the level belongs to a
        newly created item). Errors are appended to ``provenance``.
        """
        aliases = {
            field: rules['rename']
            for field, rules in schema.items()
            if isinstance(rules, Mapping) and 'rename' in rules
        }

        renamed, alias_of = {}, {}
        for key, value in payload.items():
            canonical = aliases.get(key)
            if canonical is None:
                renamed[key] = value
            elif canonical in payload:
                provenance.errors.append(
                    UpdateError(
                        path + (key,),
                        'alias_conflict',
                        "alias %r conflicts with %r; both name the field %r"
                        % (key, canonical, canonical),
                    )
                )
            else:
                renamed[canonical] = value
                alias_of[canonical] = key
                provenance.aliases[_render_path(path + (key,))] = _render_path(
                    path + (canonical,)
                )

        item_lists, nested_dicts, plain = {}, {}, {}
        for key, value in renamed.items():
            rules = schema.get(key, {})
            item_schema = _item_list_schema(rules, self.id_field)
            nested_schema = _nested_dict_schema(rules) if item_schema is None else None
            if item_schema is not None:
                item_lists[key] = (value, item_schema)
            elif nested_schema is not None:
                nested_dicts[key] = (value, nested_schema)
            else:
                plain[key] = value

        writes = {}
        writes.update(
            self._validate_plain(plain, schema, path, partial, alias_of, provenance)
        )
        for key, (value, nested_schema) in nested_dicts.items():
            sub = self._process_nested(
                key, value, nested_schema, existing, path, partial, alias_of, provenance
            )
            if sub is not None:
                writes[key] = sub
        for key, (value, item_schema) in item_lists.items():
            sub = self._process_item_list(
                key, value, item_schema, existing, path, partial, alias_of, provenance
            )
            if sub is not None:
                writes[key] = sub
        return writes

    def _validate_plain(self, document, schema, path, partial, alias_of, provenance):
        """Validates the scalar/opaque fields of one level with Cerberus."""
        level_schema = {
            field: rules
            for field, rules in schema.items()
            if _item_list_schema(rules, self.id_field) is None
            and _nested_dict_schema(rules) is None
        }
        validator = Validator(schema=level_schema, **self.validator_kwargs)
        validator.validate(document, update=partial)
        for error in validator._errors:
            self._append_cerberus_error(error, path, alias_of, provenance)

        normalized = validator.document or {}
        writes = {}
        for key, value in normalized.items():
            if key not in document:
                # The value was filled in by the schema (default/default_setter).
                provenance.defaults.append(_render_path(path + (key,)))
                if partial:
                    # Never mistake a schema-supplied value for an explicit
                    # write against an existing record.
                    continue
            writes[key] = value
        return writes

    def _process_nested(
        self, key, value, nested_schema, existing, path, partial, alias_of, provenance
    ):
        original_key = alias_of.get(key, key)
        if not isinstance(value, Mapping):
            provenance.errors.append(
                UpdateError(path + (original_key,), 'type', 'must be of dict type')
            )
            return None
        existing_sub = existing.get(key) if isinstance(existing, Mapping) else None
        sub_partial = partial and isinstance(existing_sub, Mapping)
        return self._process_mapping(
            value,
            nested_schema,
            existing_sub,
            path + (original_key,),
            sub_partial,
            provenance,
        )

    def _process_item_list(
        self, key, value, item_schema, existing, path, partial, alias_of, provenance
    ):
        original_key = alias_of.get(key, key)
        if not isinstance(value, (list, tuple)):
            provenance.errors.append(
                UpdateError(path + (original_key,), 'type', 'must be of list type')
            )
            return None

        existing_items = []
        if isinstance(existing, Mapping) and isinstance(existing.get(key), list):
            existing_items = existing[key]
        positions = {}
        for position, item in enumerate(existing_items):
            if isinstance(item, Mapping) and self.id_field in item:
                positions[item[self.id_field]] = position

        result = list(existing_items)
        for index, element in enumerate(value):
            element_path = path + (original_key, index)
            if not isinstance(element, Mapping):
                provenance.errors.append(
                    UpdateError(element_path, 'type', 'must be of dict type')
                )
                continue
            item_id = element.get(self.id_field)
            if item_id in positions:
                position = positions[item_id]
                item_write = self._process_mapping(
                    element,
                    item_schema,
                    existing_items[position],
                    element_path,
                    True,
                    provenance,
                )
                result[position] = _deep_merge(existing_items[position], item_write)
            else:
                # A new item: the schema completes it (required fields,
                # defaults); those values belong to the item, not to any
                # pre-existing record.
                new_item = self._process_mapping(
                    element, item_schema, None, element_path, False, provenance
                )
                result.append(new_item)
        return result

    @staticmethod
    def _append_cerberus_error(error, path, alias_of, provenance):
        if error.is_group_error:
            for child in error.child_errors:
                VersionedRecordStore._append_cerberus_error(
                    child, path, alias_of, provenance
                )
            return
        field = error.document_path[0] if error.document_path else None
        original_key = alias_of.get(field, field)
        rendered = BasicErrorHandler()([error])
        messages = []
        for value in rendered.values():
            if isinstance(value, list):
                messages.extend(str(message) for message in value)
            else:
                messages.append(str(value))
        message = '; '.join(messages) or error.rule
        error_path = path + ((original_key,) if original_key is not None else ())
        provenance.errors.append(UpdateError(error_path, error.rule, message))
