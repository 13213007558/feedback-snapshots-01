"""
Stable naming contract for generated validation functions.

Every validation function emitted by the code generator implements one JSON
Schema subschema, and that subschema's stable identity is its canonical
resolution URI (the document base URI plus the JSON Pointer fragment).  The
generator turns that URI into a Python function name with
:func:`scope_identifier`.

Sanitization is lossy (``a-b`` and ``a_b``, or percent-encoded characters,
can map to the same identifier).  :class:`FunctionNameContract` therefore
allocates names deterministically: the readable legacy name is kept whenever
it is unique, and a short content digest of the canonical URI is appended
only when two distinct identities would otherwise share a name.  Because the
disambiguator is derived from the URI itself, the produced names - and hence
the generated source - do not depend on dictionary insertion order or on the
order in which documents are loaded.
"""

from __future__ import annotations

import hashlib
import re
from collections.abc import Mapping
from urllib.parse import unquote

_NON_IDENTIFIER = re.compile(r'[^a-zA-Z0-9]')


def scope_identifier(scope: str) -> str:
    """
    Return the legacy function-name spelling of a resolution scope.

    This mirrors ``RefResolver.get_scope_name`` exactly so that single-schema
    compilation keeps emitting ``validate`` for schemas without a base URI and
    keeps the historical long names for referenced subschemas.
    """
    name = 'validate_' + unquote(scope or '').replace('~1', '_').replace('~0', '_').replace('"', '')
    name = re.sub(r'($[^a-zA-Z]|[^a-zA-Z0-9])', '_', name)
    return name.lower().rstrip('_')


def entry_identifier(entry_name: str) -> str:
    """
    Return the public top-level function name for a build-system entry key.
    """
    slug = _NON_IDENTIFIER.sub('_', str(entry_name)).lower().rstrip('_')
    if not slug:
        slug = 'entry'
    return 'validate_' + slug


def content_digest(text: str, length: int = 8) -> str:
    """
    Stable hexadecimal digest used as an order-independent disambiguator.
    """
    return hashlib.sha256(text.encode('utf-8')).hexdigest()[:length]


class FunctionNameContract:
    """
    Map canonical schema URIs to unique, stable Python function names.

    The mapping is the single source of truth used while emitting function
    definitions and call sites, so references always point at the function
    that implements the same canonical identity.
    """

    def __init__(self) -> None:
        self._name_by_uri: dict[str, str] = {}
        self._uri_by_name: dict[str, str] = {}

    def name_for_uri(self, uri: str) -> str:
        """
        Return the stable function name allocated for ``uri``.
        """
        name = self._name_by_uri.get(uri)
        if name is not None:
            return name
        name = self._allocate(scope_identifier(uri), uri)
        self._name_by_uri[uri] = name
        self._uri_by_name[name] = uri
        return name

    def bind_entry(self, uri: str, preferred_name: str) -> str:
        """
        Bind an entry root URI to a caller-visible preferred function name.

        The preferred name is used as-is when it is free; otherwise a stable
        digest suffix keeps the two distinct definitions addressable.
        """
        existing = self._name_by_uri.get(uri)
        if existing is not None:
            return existing
        name = self._allocate(preferred_name, uri)
        self._name_by_uri[uri] = name
        self._uri_by_name[name] = uri
        return name

    def names(self) -> Mapping[str, str]:
        """
        Return the ``uri -> function name`` mapping allocated so far.
        """
        return dict(self._name_by_uri)

    def _allocate(self, base_name: str, uri: str) -> str:
        owner = self._uri_by_name.get(base_name)
        if owner is None or owner == uri:
            return base_name
        length = 8
        candidate = '{}__{}'.format(base_name, content_digest(uri, length))
        while candidate in self._uri_by_name and self._uri_by_name[candidate] != uri:
            length += 4
            candidate = '{}__{}'.format(base_name, content_digest(uri, length))
        return candidate
