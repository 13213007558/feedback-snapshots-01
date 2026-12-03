# -*- coding: utf-8 -*-
"""Source-aware document processing.

This module adds a processing mode to Cerberus where the handling of a document
is chosen by its source. A :class:`SourcingValidator` holds one
:class:`SourcePolicy` per source. A policy decides how unknown fields are dealt
with and which legacy field names are normalized to the fields that are actually
defined in the schema.

The results of a processing run are exposed as:

* :attr:`SourcingValidator.archive`, a normalized document that keeps fields
  which are not part of the schema whenever the effective policy allows it,
* :attr:`SourcingValidator.public_view`, the same document reduced to the
  fields that are approved by the effective nested schemas,
* :attr:`SourcingValidator.provenance`, a trace of every legacy field name to
  the canonical field and the source rule that were effectively applied.
"""

from __future__ import absolute_import

from collections import namedtuple
from copy import copy, deepcopy

import cerberus.errors as errors
from cerberus.platform import Mapping, Sequence, _str_type
from cerberus.validator import Validator

ALIAS_CONFLICT = errors.ErrorDefinition(0x65, 'aliases')


class SourcingErrorHandler(errors.BasicErrorHandler):
    """Error handler that also renders alias normalization conflicts."""

    messages = errors.BasicErrorHandler.messages.copy()
    messages[ALIAS_CONFLICT.code] = (
        "legacy field '{0}' conflicts on canonical field '{1}' "
        "for source '{2}'; colliding fields: {3}"
    )


SourcePolicy = namedtuple(
    'SourcePolicy', ('name', 'allow_unknown', 'purge_unknown', 'aliases')
)
"""
The handling that applies to documents of one source.

:param name: The source marker value.
:param allow_unknown: Mirrors Cerberus' ``allow_unknown`` rule.
:param purge_unknown: Mirrors Cerberus' ``purge_unknown`` rule.
:param aliases: A mapping of legacy field names to the canonical field names of
                the schema. It is applied at every mapping level alongside the
                effectively active schema.
"""
SourcePolicy.__new__.__defaults__ = (False, False, {})


class SourcingValidator(Validator):
    """Validates documents with a source-specific handling policy.

    All constructor arguments of the plain :class:`~cerberus.Validator` keep
    working. When no ``source_policies`` are configured, the validator behaves
    exactly like a plain Cerberus validator, so existing callers don't need any
    configuration.

    :param source_field: Name of the document field that carries the source
                         marker. Defaults to ``'source'``.
    :param source_policies: A mapping of source marker values to
                            :class:`SourcePolicy` instances.
    """

    def __init__(self, *args, **kwargs):
        kwargs.setdefault('error_handler', SourcingErrorHandler)
        self._archive = None
        self._public_view = None
        self._provenance = []
        self._conflicts = []
        super(SourcingValidator, self).__init__(*args, **kwargs)
        # The base class' setters mutate ``_config`` directly, so the handling
        # that was requested at instantiation is captured here to reset it when
        # a document's source doesn't match any configured policy.
        self._baseline_allow_unknown = self.allow_unknown
        self._baseline_purge_unknown = self.purge_unknown

    # -- configuration properties -----------------------------------------

    @property
    def source_field(self):
        """The document field that holds the source marker."""
        return self._config.get('source_field', 'source')

    @property
    def source_policies(self):
        """The configured policies, keyed by source marker."""
        return self._config.get('source_policies', None)

    @property
    def current_source(self):
        """The source marker of the last processed document, if resolved."""
        return self._config.get('current_source', None)

    @property
    def archive(self):
        """The normalized document retained for internal archival."""
        return self._archive

    @property
    def public_view(self):
        """The normalized document reduced to schema-approved fields."""
        return self._public_view

    @property
    def provenance(self):
        """Trace records of the legacy names that were normalized or rejected."""
        return self._provenance

    def provenance_for(self, canonical_path):
        """Returns the provenance records that led to a canonical document path."""
        canonical_path = tuple(canonical_path)
        return [
            record
            for record in self._provenance
            if record.get('canonical_path') == canonical_path
        ]

    # -- entry points ------------------------------------------------------

    def validate(
        self, document, schema=None, update=False, normalize=True, source=None
    ):
        self._archive = None
        self._public_view = None
        self._provenance = []
        self._conflicts = []
        self._config.pop('current_source', None)

        policy = self._resolve_policy(document, source)
        if policy is None or self.is_child:
            if not self.is_child:
                self.allow_unknown = self._baseline_allow_unknown
                self.purge_unknown = self._baseline_purge_unknown
            return super(SourcingValidator, self).validate(
                document, schema=schema, update=update, normalize=normalize
            )

        self._config['current_source'] = policy.name
        self.allow_unknown = policy.allow_unknown
        self.purge_unknown = policy.purge_unknown

        working_document = copy(document)
        global_aliases = self._collect_global_aliases()
        self._apply_aliases(
            working_document,
            self._resolve_schema(schema or self.schema),
            (),
            policy,
            global_aliases,
        )

        super(SourcingValidator, self).validate(
            working_document, schema=schema, update=update, normalize=normalize
        )

        for conflict in self._conflicts:
            self._error(
                [
                    errors.ValidationError(
                        conflict['document_path'],
                        conflict['schema_path'],
                        ALIAS_CONFLICT.code,
                        'aliases',
                        conflict['eligible'],
                        conflict['value'],
                        (
                            conflict['legacy'],
                            conflict['canonical'],
                            conflict['source'],
                            conflict['all_legs'],
                            conflict['eligible_sources'],
                        ),
                    )
                ]
            )

        if not self._errors:
            self._archive = deepcopy(self.document)
            self._public_view = self._prune_to_schema(
                deepcopy(self.document), self.schema
            )
            return True

        return False

    def _resolve_policy(self, document, explicit_source):
        policies = self.source_policies
        if not policies:
            return None
        source = explicit_source
        if source is None and isinstance(document, Mapping):
            source = document.get(self.source_field)
        return policies.get(source)

    def _collect_global_aliases(self):
        """Maps legacy names to ``{canonical: set(sources)}`` over all policies."""
        result = {}
        for source, policy in self.source_policies.items():
            for legacy, canonical in policy.aliases.items():
                result.setdefault(legacy, {}).setdefault(canonical, set()).add(
                    source
                )
        return result

    # -- legacy field normalization ---------------------------------------

    def _apply_aliases(
        self, mapping, schema, path, policy, global_aliases
    ):
        if not isinstance(mapping, Mapping) or not isinstance(schema, Mapping):
            return

        groups = {}
        for legacy in tuple(mapping):
            if legacy in schema:
                continue
            canonical = policy.aliases.get(legacy)
            if canonical is not None and canonical in schema:
                sources = global_aliases[legacy][canonical]
                legs = groups.setdefault(canonical, [])
                legs.append((legacy, True, tuple(sorted(sources))))
                continue
            foreign = global_aliases.get(legacy)
            if foreign is None:
                continue
            for foreign_canonical, sources in foreign.items():
                if foreign_canonical not in schema:
                    continue
                legs = groups.setdefault(foreign_canonical, [])
                legs.append((legacy, False, tuple(sorted(sources))))

        for canonical, legs in groups.items():
            all_legs = tuple(legacy for legacy, _, _ in legs)
            is_conflict = len(legs) > 1 or any(
                not eligible for _, eligible, _ in legs
            )
            for legacy, eligible, sources in legs:
                record = {
                    'document_path': path + (legacy,),
                    'canonical_path': path + (canonical,),
                    'schema_path': path + (canonical, 'aliases'),
                    'legacy': legacy,
                    'canonical': canonical,
                    'source': policy.name,
                    'eligible_sources': sources,
                    'eligible': eligible,
                    'all_legs': all_legs,
                    'value': mapping[legacy],
                }
                if is_conflict:
                    record['status'] = (
                        'conflict' if len(legs) > 1 else 'foreign'
                    )
                    self._provenance.append(record)
                    self._conflicts.append(record)
                else:
                    record['status'] = 'normalized'
                    self._provenance.append(record)
            if not is_conflict:
                legacy = legs[0][0]
                mapping[canonical] = mapping.pop(legacy)

        for field, rules in schema.items():
            rules = self._resolve_rules_set(rules)
            if not isinstance(rules, Mapping) or 'schema' not in rules:
                continue
            if field not in mapping:
                continue
            sub_schema = self._resolve_schema(rules['schema'])
            value = mapping[field]
            if isinstance(value, Mapping):
                self._apply_aliases(
                    value, sub_schema, path + (field,), policy, global_aliases
                )
            elif isinstance(value, Sequence) and not isinstance(
                value, _str_type
            ):
                for index, item in enumerate(value):
                    self._apply_aliases(
                        item,
                        sub_schema,
                        path + (field, index),
                        policy,
                        global_aliases,
                    )

    # -- public view -------------------------------------------------------

    def _prune_to_schema(self, value, schema):
        schema = self._resolve_schema(schema)
        if not isinstance(value, Mapping) or not isinstance(schema, Mapping):
            return value
        result = {}
        for field, item in value.items():
            if field not in schema:
                continue
            rules = self._resolve_rules_set(schema[field]) or {}
            sub_schema = rules.get('schema')
            if (
                sub_schema is not None
                and isinstance(item, Sequence)
                and not isinstance(item, _str_type)
            ):
                result[field] = type(item)(
                    self._prune_to_schema(entry, sub_schema) for entry in item
                )
            elif sub_schema is not None and isinstance(item, Mapping):
                result[field] = self._prune_to_schema(item, sub_schema)
            else:
                result[field] = item
        return result
