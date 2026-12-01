# pylint: disable=import-outside-toplevel

"""
JSON Schema URI resolution scopes and dereferencing

https://tools.ietf.org/id/draft-zyp-json-schema-04.html#rfc.section.7

Code adapted from https://github.com/Julian/jsonschema
"""

import contextlib
import hashlib
import json
import os
import re
import sys
from collections.abc import Callable, Iterable, Iterator, Mapping
from pathlib import Path
from typing import Any
from urllib import parse as urlparse
from urllib.parse import unquote

from .exceptions import JsonSchemaDefinitionException, JsonSchemaReferenceSourceError

MAX_SCHEMA_WALK_DEPTH = min(500, sys.getrecursionlimit() // 2)
SUBSCHEMA_ARRAY_KEYWORDS = ('allOf', 'anyOf', 'oneOf', 'items')
SUBSCHEMA_MAP_KEYWORDS = ('properties', 'patternProperties', 'definitions', '$defs', 'dependencies', 'dependentSchemas')
DATA_KEYWORDS = ('const', 'default', 'enum', 'examples')

REFERENCE_SOURCE_DIRECTORY = 'directory'
REFERENCE_SOURCE_MEMORY = 'memory'


def canonical_json(value: Any) -> str:
    """
    Stable JSON representation used for authorization fingerprints and
    content hashes of in-memory reference definitions.
    """
    return json.dumps(value, sort_keys=True, ensure_ascii=False, separators=(',', ':'), default=str)


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


class ReferenceSourceGrant:
    """
    The authorized set of reference sources for a compilation.

    A grant bundles the two kinds of approved sources accepted by the
    ``reference_sources`` parameter of :func:`fastjsonschema.compile`:

    * approved local directories (path strings or :class:`pathlib.Path`),
      inside of which referenced documents are looked up and which a resolved
      path must never escape;
    * an in-memory mapping from reference names/URIs to schema definitions.

    The grant has a stable :attr:`fingerprint` identifying the exact approved
    set, caches documents it has already resolved (so repeated compilations
    sharing the grant reuse the same reference cache), and keeps a
    :attr:`resolution_log` / :meth:`provenance_report` ledger proving which
    origin served every reference. Compiled validators expose the per-compile
    snapshot via ``reference_source_provenance`` (see
    :func:`fastjsonschema.get_reference_provenance`).
    """

    # pylint: disable=too-many-arguments
    def __init__(
        self,
        directories: Iterable[str | Path] = (),
        memory: Mapping[str, Any] | None = None,
        name: str | None = None,
    ) -> None:
        self.name = name
        if isinstance(directories, (str, os.PathLike)):
            directories = [directories]
        self.directories: tuple[Path, ...] = tuple(
            Path(directory).expanduser().resolve() for directory in directories
        )
        self.memory: dict[str, Any] = dict(memory or {})
        self.fingerprint: str = self._compute_fingerprint()
        self._document_cache: dict[str, tuple[Any, dict[str, Any]]] = {}
        self.resolution_log: list[dict[str, Any]] = []

    @property
    def short_fingerprint(self) -> str:
        return self.fingerprint[:12]

    @property
    def directory_strings(self) -> list[str]:
        return [str(directory) for directory in self.directories]

    def _compute_fingerprint(self) -> str:
        payload = canonical_json({
            'directories': self.directory_strings,
            'memory': self.memory,
        })
        return sha256_hex(payload.encode('utf-8'))

    def provenance_report(self) -> dict[str, Any]:
        """
        Return a JSON-serializable report of the approved set identity and
        every reference resolution performed through this grant (including
        cache hits).
        """
        return {
            'grant': self.name,
            'fingerprint': self.fingerprint,
            'directories': self.directory_strings,
            'memory_keys': sorted(self.memory),
            'resolutions': [dict(entry) for entry in self.resolution_log],
        }

    def resolve(self, uri: str) -> tuple[Any, dict[str, Any]]:
        """
        Resolve a defragmented document ``uri`` against the approved set.

        Returns the schema and a provenance record describing the origin.
        Raises :class:`JsonSchemaReferenceSourceError` when the URI is not
        covered by the grant.
        """
        for resolver in (self._resolve_memory, self._resolve_directory):
            found = resolver(uri)
            if found is not None:
                cache_key, schema, origin = found
                cached = cache_key in self._document_cache
                if cached:
                    schema, origin = self._document_cache[cache_key]
                else:
                    self._document_cache[cache_key] = (schema, origin)
                record = dict(origin)
                record['ref'] = uri
                record['cached'] = cached
                self.resolution_log.append(record)
                return schema, record
        raise JsonSchemaReferenceSourceError(
            'Ref {!r} is not authorized by the approved reference sources '
            '(approved directories: {}; approved memory names: {}).'.format(
                uri,
                ', '.join(self.directory_strings) or '<none>',
                ', '.join(sorted(self.memory)) or '<none>',
            )
        )

    def _memory_keys_for(self, uri: str) -> Iterator[str]:
        candidates = [uri]
        normalized = normalize(uri)
        if normalized != uri:
            candidates.append(normalized)
        parsed = urlparse.urlsplit(uri)
        if parsed.path:
            candidates.append(unquote(parsed.path))
            candidates.append(unquote(parsed.path).lstrip('/'))
        seen: set[str] = set()
        for candidate in candidates:
            if candidate and candidate not in seen:
                seen.add(candidate)
                yield candidate

    def _resolve_memory(self, uri: str) -> tuple[str, Any, dict[str, Any]] | None:
        for key in self._memory_keys_for(uri):
            if key in self.memory:
                schema = self.memory[key]
                digest = sha256_hex(canonical_json(schema).encode('utf-8'))
                origin = {
                    'kind': REFERENCE_SOURCE_MEMORY,
                    'source': 'memory:' + key,
                    'key': key,
                    'sha256': digest,
                }
                return 'memory:' + key, schema, origin
        return None

    def _resolve_directory(self, uri: str) -> tuple[str, Any, dict[str, Any]] | None:
        parsed = urlparse.urlsplit(uri)
        if parsed.scheme not in ('', 'file'):
            # Only local directories are authorized by this grant; remote
            # schemes must go through handlers/default resolution when no
            # grant is used.
            return None

        path_text = unquote(parsed.path or uri)
        if parsed.scheme == 'file':
            candidate_paths = [Path(path_text)]
        else:
            relative = path_text
            if relative.startswith('/'):
                # A leading slash names the reference inside the workspace
                # root, not the filesystem root.
                relative = relative.lstrip('/')
            if relative.startswith('./'):
                relative = relative[2:]
            candidate_paths = [directory / relative for directory in self.directories]

        for candidate in candidate_paths:
            for file_path in self._candidate_files(candidate):
                resolved = file_path.expanduser().resolve()
                root = self._approved_root(resolved)
                if root is None:
                    continue
                raw = resolved.read_bytes()
                try:
                    schema = json.loads(raw.decode('utf-8'))
                except (ValueError, UnicodeDecodeError) as exc:
                    raise JsonSchemaDefinitionException(
                        'Reference document {} is not valid JSON: {}'.format(resolved, exc)
                    ) from exc
                origin = {
                    'kind': REFERENCE_SOURCE_DIRECTORY,
                    'source': str(resolved),
                    'root': str(root),
                    'name': str(resolved.relative_to(root)),
                    'sha256': sha256_hex(raw),
                }
                return 'file:' + str(resolved), schema, origin
        return None

    @staticmethod
    def _candidate_files(candidate: Path) -> Iterator[Path]:
        if candidate.is_file():
            yield candidate
            return
        if candidate.suffix == '':
            suffixed = Path(str(candidate) + '.json')
            if suffixed.is_file():
                yield suffixed

    def _approved_root(self, resolved_path: Path) -> Path | None:
        for root in self.directories:
            if resolved_path == root or root in resolved_path.parents:
                return root
        return None


def coerce_reference_sources(spec: Any) -> ReferenceSourceGrant | None:
    """
    Normalize the ``reference_sources`` argument of a compile entry point into
    a :class:`ReferenceSourceGrant`.

    Accepted forms:

    * ``None`` - no authorization (legacy resolution via store/handlers/urllib);
    * a :class:`ReferenceSourceGrant` - used as-is;
    * a string or :class:`pathlib.Path` - one approved local directory;
    * a :class:`Mapping` - an in-memory ``reference name -> schema`` map, or
      an explicit grant specification with ``directories``/``memory`` keys;
    * an iterable of the above - several approved directories and memory maps
      combined into one grant.
    """
    if spec is None:
        return None
    if isinstance(spec, ReferenceSourceGrant):
        return spec
    if isinstance(spec, (str, os.PathLike)):
        return ReferenceSourceGrant(directories=[spec])
    if isinstance(spec, Mapping):
        if any(key in spec for key in ('directories', 'directory', 'dirs', 'memory', 'mapping')):
            directories = spec.get('directories', spec.get('directory', spec.get('dirs', ())))
            memory = spec.get('memory', spec.get('mapping', {}))
            return ReferenceSourceGrant(
                directories=directories or (),
                memory=memory or {},
                name=spec.get('name'),
            )
        return ReferenceSourceGrant(memory=dict(spec))
    if isinstance(spec, Iterable):
        directories: list[str | Path] = []
        memory: dict[str, Any] = {}
        for entry in spec:
            grant = coerce_reference_sources(entry)
            if grant is None:
                continue
            directories.extend(grant.directories)
            memory.update(grant.memory)
        return ReferenceSourceGrant(directories=directories, memory=memory)
    raise TypeError(
        'reference_sources must be a ReferenceSourceGrant, a local directory '
        'path, a mapping of reference names to schemas, or an iterable of '
        'those; got {}'.format(type(spec).__name__)
    )


def get_id(schema: dict[str, Any]) -> str:
    """
    Originally ID was `id` and since v7 it's `$id`.
    """
    return schema.get('$id', schema.get('id', ''))


def _subschemas(node: dict[str, Any]) -> Iterator[dict[str, Any]]:
    for key, item in node.items():
        if key in DATA_KEYWORDS:
            continue
        if key in SUBSCHEMA_MAP_KEYWORDS and isinstance(item, dict):
            yield from (sub for sub in item.values() if isinstance(sub, dict))
        elif isinstance(item, dict):
            yield item
        elif isinstance(item, list) and key in SUBSCHEMA_ARRAY_KEYWORDS:
            yield from (sub for sub in item if isinstance(sub, dict))


def resolve_path(schema: Any, fragment: str) -> Any:
    """
    Return definition from path.

    Path is unescaped according https://tools.ietf.org/html/rfc6901
    """
    fragment = fragment.lstrip('/')
    parts = unquote(fragment).split('/') if fragment else []
    for part in parts:
        part = part.replace('~1', '/').replace('~0', '~')
        if isinstance(schema, list):
            schema = schema[int(part)]
        elif part in schema:
            schema = schema[part]
        else:
            raise JsonSchemaDefinitionException('Unresolvable ref: {}'.format(part))
    return schema


def normalize(uri: str) -> str:
    return urlparse.urlsplit(uri).geturl()


def resolve_remote(uri: str, handlers: Mapping[str, Callable[[str], Any]]) -> Any:
    """
    Resolve a remote ``uri``.

    .. note::

        urllib library is used to fetch requests from the remote ``uri``
        if handlers does notdefine otherwise.
    """
    scheme = urlparse.urlsplit(uri).scheme
    if scheme in handlers:
        result = handlers[scheme](uri)
    else:
        from urllib.request import urlopen

        with urlopen(uri) as response:
            encoding = response.info().get_content_charset() or 'utf-8'
            try:
                result = json.loads(response.read().decode(encoding),)
            except ValueError as exc:
                raise JsonSchemaDefinitionException('{} failed to decode'.format(uri)) from exc
    return result


class RefResolver:
    """
    Resolve JSON References.
    """

    # The grant hook adds the authorized source set and its per-compilation
    # provenance ledger to the resolver's resolution state.
    # pylint: disable=too-many-instance-attributes

    # pylint: disable=dangerous-default-value,too-many-arguments
    def __init__(
        self,
        base_uri: str,
        schema: dict[str, Any] | bool,
        store: dict[str, Any] = {},
        cache: bool = True,
        handlers: Mapping[str, Callable[[str], Any]] = {},
        source_grant: ReferenceSourceGrant | None = None,
    ) -> None:
        """
        `base_uri` is URI of the referring document from the `schema`.
        `store` is an dictionary that will be used to cache the fetched schemas
        (if `cache=True`).

        Please notice that you can have caching problems when compiling schemas
        with colliding `$ref`. To force overwriting use `cache=False` or
        explicitly pass the `store` argument (with a brand new dictionary)

        `source_grant` is the optional authorized reference-source set. When
        set, external ``$ref`` documents are resolved exclusively from the
        approved directories and in-memory mapping of the grant; the grant
        fingerprint and the origins it used are available via
        :meth:`reference_provenance`.
        """
        self.base_uri = base_uri
        self.resolution_scope = base_uri
        self.schema = schema
        self.store = store
        self.cache = cache
        self.handlers = handlers
        self.source_grant = source_grant
        self.used_sources: list[dict[str, Any]] = []
        self._walked_uris: set[str] = set()
        self.walk(schema)
        self._walked_uris.add(normalize(base_uri) if base_uri else '')

    @classmethod
    def from_schema(
        cls,
        schema: dict[str, Any] | bool,
        handlers: Mapping[str, Callable[[str], Any]] = {},
        **kwargs: Any,
    ) -> 'RefResolver':
        """
        Construct a resolver from a JSON schema object.
        """
        return cls(
            get_id(schema) if isinstance(schema, dict) else '',
            schema,
            handlers=handlers,
            **kwargs
        )

    @contextlib.contextmanager
    def in_scope(self, scope: str) -> Iterator[None]:
        """
        Context manager to handle current scope.
        """
        old_scope = self.resolution_scope
        self.resolution_scope = urlparse.urljoin(old_scope, scope)
        try:
            yield
        finally:
            self.resolution_scope = old_scope

    @contextlib.contextmanager
    def resolving(self, ref: str) -> Iterator[Any]:
        """
        Context manager which resolves a JSON ``ref`` and enters the
        resolution scope of this ref.
        """
        new_uri = urlparse.urljoin(self.resolution_scope, ref)
        uri, fragment = urlparse.urldefrag(new_uri)

        document_uri = uri or self.base_uri

        if uri and normalize(uri) in self.store:
            schema = self.store[normalize(uri)]
        elif not uri or uri == self.base_uri:
            schema = self.schema
        elif self.source_grant is not None:
            schema, source_record = self.source_grant.resolve(uri)
            self.store[normalize(uri)] = schema
            self.used_sources.append(source_record)
        else:
            schema = resolve_remote(uri, self.handlers)
            if self.cache:
                self.store[normalize(uri)] = schema

        old_base_uri, old_schema = self.base_uri, self.schema
        self.base_uri, self.schema = document_uri, schema
        try:
            with self.in_scope(document_uri):
                self._ensure_walked(document_uri, schema)
                if fragment and not fragment.startswith('/'):
                    plain_name = normalize(urlparse.urljoin(document_uri, '#' + fragment))
                    if plain_name in self.store:
                        yield self.store[plain_name]
                        return
                    raise JsonSchemaDefinitionException('Unresolvable ref: {}'.format(fragment))
                yield resolve_path(schema, fragment)
        finally:
            self.base_uri, self.schema = old_base_uri, old_schema

    def _ensure_walked(self, uri: str, schema: Any) -> None:
        normalized = normalize(uri) if uri else ''
        if normalized in self._walked_uris:
            return
        self.walk(schema, rewrite_refs=False)
        self._walked_uris.add(normalized)

    def get_uri(self) -> str:
        return normalize(self.resolution_scope)

    def get_scope_name(self) -> str:
        """
        Get current scope and return it as a valid function name.
        """
        name = 'validate_' + unquote(self.resolution_scope).replace('~1', '_').replace('~0', '_').replace('"', '')
        name = re.sub(r'($[^a-zA-Z]|[^a-zA-Z0-9])', '_', name)
        name = name.lower().rstrip('_')
        return name

    def reference_provenance(self) -> dict[str, Any] | None:
        """
        Build the per-compilation provenance snapshot for the authorized
        reference set. Returns ``None`` when no ``source_grant`` was used.

        The snapshot carries the grant fingerprint (identity of the exact
        approved set) and the distinct origins that served references during
        this compilation, including whether the grant's document cache was
        reused.
        """
        if self.source_grant is None:
            return None
        seen: set[str] = set()
        sources: list[dict[str, Any]] = []
        cache_reused = False
        for record in self.used_sources:
            if record.get('cached'):
                cache_reused = True
            origin = record.get('source')
            if origin in seen:
                continue
            seen.add(origin)
            sources.append(dict(record))
        return {
            'grant': self.source_grant.name,
            'fingerprint': self.source_grant.fingerprint,
            'directories': self.source_grant.directory_strings,
            'memory_keys': sorted(self.source_grant.memory),
            'cache_reused': cache_reused,
            'sources': sources,
        }

    def walk(self, node: dict[str, Any] | bool, depth: int = 0, rewrite_refs: bool = True) -> None:
        """
        Walk thru schema and dereferencing ``id`` and ``$ref`` instances
        """
        if depth >= MAX_SCHEMA_WALK_DEPTH:
            raise JsonSchemaDefinitionException(
                'Schema is too deeply nested (maximum depth is {})'.format(MAX_SCHEMA_WALK_DEPTH)
            )

        if isinstance(node, bool):
            pass
        elif '$ref' in node and isinstance(node['$ref'], str):
            if rewrite_refs:
                ref = node['$ref']
                node['$ref'] = urlparse.urljoin(self.resolution_scope, ref)
        elif ('$id' in node or 'id' in node) and isinstance(get_id(node), str):
            with self.in_scope(get_id(node)):
                self.store[normalize(self.resolution_scope)] = node
                for item in _subschemas(node):
                    self.walk(item, depth + 1, rewrite_refs)
        else:
            for item in _subschemas(node):
                self.walk(item, depth + 1, rewrite_refs)
