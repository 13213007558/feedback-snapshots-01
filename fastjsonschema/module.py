"""
Offline module delivery for build systems.

The regular :func:`fastjsonschema.compile_to_code` generates one validator
root per call.  A build system that ships several rule documents in a single
importable Python module needs a single naming contract across all entries and
all referenced definitions:

* every canonical schema URI (document base URI plus JSON Pointer fragment)
  gets one stable function name via
  :class:`fastjsonschema.naming.FunctionNameContract`;
* a definition reachable from several entries (for example a shared recursive
  tree) is emitted exactly once and every call site references that same
  function;
* same local names (such as ``#/definitions/Kind``) living under different
  document base URIs get distinct functions;
* function emission and the serialized regex table are ordered deterministically,
  so swapping entry/document mapping order does not change the delivered source.

The returned source is a standalone module (apart from the usual
``fastjsonschema`` exception imports) exposing ``VALIDATORS``, a mapping of the
caller's entry names to the generated entry functions.  The in-memory
:func:`fastjsonschema.compile` interface is unaffected.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from typing import Any

from .exceptions import JsonSchemaDefinitionException
from .naming import FunctionNameContract, entry_identifier
from .ref_resolver import RefResolver, get_id, normalize
from .version import VERSION

Definition = dict[str, Any] | bool


def _normalize_entries(
    entries: Mapping[str, Definition] | Sequence[tuple[str, Definition]],
) -> list[tuple[str, Definition]]:
    if isinstance(entries, Mapping):
        pairs = list(entries.items())
    elif isinstance(entries, Sequence) and not isinstance(entries, (str, bytes)):
        pairs = [(name, schema) for name, schema in entries]
    else:
        raise JsonSchemaDefinitionException(
            'entries must be a mapping of entry name to schema or a sequence of (name, schema) pairs'
        )

    normalized: list[tuple[str, Definition]] = []
    seen: set[str] = set()
    for name, schema in pairs:
        if not isinstance(name, str) or not name:
            raise JsonSchemaDefinitionException('Entry names must be non-empty strings')
        if name in seen:
            raise JsonSchemaDefinitionException('Duplicate entry name: {!r}'.format(name))
        seen.add(name)
        if not isinstance(schema, (dict, bool)):
            raise JsonSchemaDefinitionException(
                'Entry {!r} must be a JSON schema object or boolean'.format(name)
            )
        normalized.append((name, schema))

    if not normalized:
        raise JsonSchemaDefinitionException('At least one validation entry is required')
    return normalized


# pylint: disable=dangerous-default-value
def compile_to_module(
    entries: Mapping[str, Definition] | Sequence[tuple[str, Definition]],
    documents: Mapping[str, Definition] | None = None,
    handlers: Mapping[str, Any] = {},
    formats: Mapping[str, Any] = {},
    use_default: bool = True,
    use_formats: bool = True,
    detailed_exceptions: bool = True,
    fast_fail: bool = True,
) -> str:
    """
    Generate source of one importable Python module containing all ``entries``.

    ``entries`` maps stable public entry names (used as keys of the emitted
    ``VALIDATORS`` registry) to root schemas.  ``documents`` optionally maps
    canonical document URIs to preloaded local rule documents; these are
    registered in the shared resolver before code generation so cross-document
    ``$ref`` references resolve in memory and their loading order cannot affect
    the output.  Any other remote URIs are resolved through ``handlers`` exactly
    as in :func:`fastjsonschema.compile`.

    The generated module defines one stable-named function per reachable
    subschema and::

        VALIDATORS = {
            '<entry name>': validate_<entry name>,
            ...
        }

    Example:

    .. code-block:: python

        source = fastjsonschema.compile_to_module({
            'rules_a': json.load(open('rules_a.json')),
            'rules_b': json.load(open('rules_b.json')),
        }, documents={
            'file:///build/rules_a.json': rules_a,
            'file:///build/rules_b.json': rules_b,
            'file:///build/shared_tree.json': shared_tree,
        })
        with open('validators.py', 'w') as f:
            f.write(source)

    The module can then be imported by the application and each entry called
    as ``validators.VALIDATORS['rules_a'](data)``.
    """
    entry_pairs = _normalize_entries(entries)
    document_items = sorted((dict(documents or {})).items(), key=lambda item: normalize(item[0]))
    handler_map = dict(handlers or {})
    format_map = dict(formats or {})

    # Stable order for everything derived from request collections; the
    # generator itself drains pending functions by canonical URI.
    ordered_entries = sorted(entry_pairs, key=lambda item: item[0])

    resolver = RefResolver(base_uri='', schema={}, store={}, handlers=handler_map)

    # Preload local documents under their canonical URIs.  Walking inside the
    # document key scope rewrites relative refs against the document base
    # (an absolute $id inside the document still takes precedence).
    for uri, document in document_items:
        canonical_uri = normalize(uri)
        if not isinstance(document, (dict, bool)):
            raise JsonSchemaDefinitionException(
                'Document {!r} must be a JSON schema object or boolean'.format(uri)
            )
        resolver.store[canonical_uri] = document
        if isinstance(document, dict):
            with resolver.in_scope(canonical_uri):
                resolver.walk(document)

    # Select the draft generator family from the first entry in stable order.
    # All entries of a delivered module are expected to use the same draft
    # family, as is the case for a build system shipping one rule set.
    from . import _get_code_generator_class

    generator_class = _get_code_generator_class(ordered_entries[0][1])
    generator = generator_class(
        ordered_entries[0][1],
        resolver=resolver,
        formats=format_map,
        use_default=use_default,
        use_formats=use_formats,
        detailed_exceptions=detailed_exceptions,
        fast_fail=fast_fail,
    )

    # The constructor seeded a single root for the resolver's empty base scope;
    # a bundle declares its own entry roots through the contract below.
    generator.naming = FunctionNameContract()
    generator._needed_validation_functions.clear()
    generator._validation_functions_done.clear()

    exports: list[tuple[str, str]] = []
    for entry_name, schema in ordered_entries:
        if isinstance(schema, dict) and get_id(schema):
            entry_uri = normalize(get_id(schema))
        else:
            # Inline (no $id) or boolean entry: give it a stable synthetic
            # identity that the shared resolver serves from its store.
            entry_uri = normalize('fjs-entry:{}'.format(entry_name))
        resolver.store.setdefault(entry_uri, schema)
        if isinstance(schema, dict):
            with resolver.in_scope(entry_uri):
                resolver.walk(schema)
        function_name = generator.add_root(entry_uri, entry_identifier(entry_name))
        exports.append((entry_name, function_name))

    # Generation happens here (func_code drains all roots deterministically).
    function_code = generator.func_code
    header = 'VERSION = "' + VERSION + '"\n' + generator.global_state_code + '\n'

    registry_lines = ['', '', '# Stable entry registry: entry name -> generated validator.', 'VALIDATORS = {']
    for entry_name, function_name in exports:
        registry_lines.append('    {}: {},'.format(repr(entry_name), function_name))
    registry_lines.append('}')
    exported_names = ['VALIDATORS'] + [function_name for _, function_name in exports]
    registry_lines.append('__all__ = {}'.format(repr(exported_names)))
    registry_lines.append('')

    return header + function_code + '\n'.join(registry_lines)
