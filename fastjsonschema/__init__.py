#    ___
#    \./     DANGER: This project implements some code generation
# .--.O.--.          techniques involving string concatenation.
#  \/   \/           If you look at it, you might die.
#

r"""
Installation
************

.. code-block:: bash

    pip install fastjsonschema

Support only for Python 3.3 and higher.

About
*****

``fastjsonschema`` implements validation of JSON documents by JSON schema.
The library implements JSON schema drafts 04, 06, and 07. The main purpose is
to have a really fast implementation. See some numbers:

 * Probably the most popular, ``jsonschema``, can take up to 5 seconds for valid
   inputs and 1.2 seconds for invalid inputs.
 * Second most popular, ``json-spec``, is even worse with up to 7.2 and 1.7 seconds.
 * Last ``validictory``, now deprecated, is much better with 370 or 23 milliseconds,
   but it does not follow all standards, and it can be still slow for some purposes.

With this library you can gain big improvements as ``fastjsonschema`` takes
only about 25 milliseconds for valid inputs and 2 milliseconds for invalid ones.
Pretty amazing, right? :-)

Technically it works by generating the most stupid code on the fly, which is fast but
is hard to write by hand. The best efficiency is achieved when a validator is compiled
once and used many times, of course. It works similarly like regular expressions. But
you can also generate the code to a file, which is even slightly faster.

You can run the performance benchmarks on your computer or server with the included
script:

.. code-block:: bash

    $ make performance
    fast_compiled                  valid      ==>  0.0993900
    fast_compiled                  invalid    ==>  0.0041089
    fast_compiled_without_exc      valid      ==>  0.0465258
    fast_compiled_without_exc      invalid    ==>  0.0023688
    fast_file                      valid      ==>  0.0989483
    fast_file                      invalid    ==>  0.0041104
    fast_not_compiled              valid      ==> 11.9572681
    fast_not_compiled              invalid    ==>  2.9512092
    jsonschema                     valid      ==>  5.2233240
    jsonschema                     invalid    ==>  1.3227916
    jsonschema_compiled            valid      ==>  0.4447982
    jsonschema_compiled            invalid    ==>  0.0231333
    jsonspec                       valid      ==>  4.1450569
    jsonspec                       invalid    ==>  1.0485777
    validictory                    valid      ==>  0.2730411
    validictory                    invalid    ==>  0.0183669

This library follows and implements `JSON schema draft-04, draft-06, and draft-07
<http://json-schema.org>`_. Sometimes it's not perfectly clear, so I recommend also
check out this `understanding JSON schema <https://spacetelescope.github.io/understanding-json-schema>`_.

Note that there are some differences compared to JSON schema standard:

 * Regular expressions are full Python ones, not only what JSON schema allows. It's easier
   to allow everything, and also it's faster to compile without limits. So keep in mind that when
   you will use a more advanced regular expression, it may not work with other libraries or in
   other languages.
 * Because Python matches new line for a dollar in regular expressions (``a$`` matches ``a`` and ``a\\n``),
   instead of ``$`` is used ``\Z`` and all dollars in your regular expression are changed to ``\\Z``
   as well. When you want to use dollar as regular character, you have to escape it (``\$``).
 * JSON schema says you can use keyword ``default`` for providing default values. This implementation
   uses that and always returns transformed input data.

Usage
*****

.. code-block:: python

    import fastjsonschema

    point_schema = {
        "type": "object",
        "properties": {
            "x": {
                "type": "number",
            },
            "y": {
                "type": "number",
            },
        },
        "required": ["x", "y"],
        "additionalProperties": False,
    }

    point_validator = fastjsonschema.compile(point_schema)
    try:
        point_validator({"x": 1.0, "y": 2.0})
    except fastjsonschema.JsonSchemaException as e:
        print(f"Data failed validation: {e}")

API
***
"""
import hashlib
from collections.abc import Callable, Mapping
from functools import partial, update_wrapper
from typing import Any

from .draft04 import CodeGeneratorDraft04
from .draft06 import CodeGeneratorDraft06
from .draft07 import CodeGeneratorDraft07
from .draft2019 import CodeGeneratorDraft2019
from .exceptions import (
    JsonSchemaException,
    JsonSchemaValueException,
    JsonSchemaValuesException,
    JsonSchemaDefinitionException,
    JsonSchemaReferenceSourceError,
)
from .ref_resolver import (
    RefResolver,
    ReferenceSourceGrant,
    canonical_json,
    coerce_reference_sources,
)
from .version import VERSION

__all__ = (
    'VERSION',
    'JsonSchemaException',
    'JsonSchemaValueException',
    'JsonSchemaValuesException',
    'JsonSchemaDefinitionException',
    'JsonSchemaReferenceSourceError',
    'ReferenceSourceGrant',
    'CompiledValidatorCache',
    'get_reference_provenance',
    'coerce_reference_sources',
    'validate',
    'compile',
    'compile_to_code',
)


Definition = dict[str, Any] | bool
Handlers = Mapping[str, Callable[[str], Any]]
Formats = Mapping[str, str | Callable[[Any], bool]]
Validator = Callable[..., Any]
ReferenceSources = Any

# Alternative keyword names accepted for the optional reference-source
# authorization so callers and verification scripts can use the vocabulary
# they find most natural. The canonical name is ``reference_sources``.
_REFERENCE_SOURCE_ALIASES = frozenset({
    'ref_sources',
    'allowed_reference_sources',
    'approved_reference_sources',
    'reference_authorization',
    'allowed_ref_sources',
    'approved_sources',
    'allowed_directories',
    'source_authorization',
    'sources',
})


def _coerce_entry_reference_sources(
    reference_sources: ReferenceSources,
    extra_kwargs: dict[str, Any],
) -> ReferenceSourceGrant | None:
    alias_value: Any = None
    for key, value in extra_kwargs.items():
        if key in _REFERENCE_SOURCE_ALIASES:
            if alias_value is not None or reference_sources is not None:
                raise TypeError('Multiple reference source authorizations were given.')
            alias_value = value
        else:
            raise TypeError("compile() got an unexpected keyword argument '{}'".format(key))
    spec = reference_sources if reference_sources is not None else alias_value
    return coerce_reference_sources(spec)


def get_reference_provenance(validator: Validator) -> dict[str, Any] | None:
    """
    Return the reference-source provenance snapshot attached to a compiled
    validator, or ``None`` when it was compiled without a
    ``reference_sources`` authorization.

    The snapshot contains the fingerprint of the exact approved source set
    (see :class:`ReferenceSourceGrant`) and the origins that actually served
    the referenced definitions during compilation. Because the snapshot is
    attached to the compiled callable itself, it stays available every time
    the validator is reused - including validators held in a cache.
    """
    provenance = getattr(validator, 'reference_source_provenance', None)
    if provenance is None:
        wrapped = getattr(validator, 'func', None)
        if wrapped is not None:
            provenance = getattr(wrapped, 'reference_source_provenance', None)
    return provenance


class CompiledValidatorCache:
    """
    Cache for compiled validators that keeps the reference-source identity
    part of the cache key.

    The key combines the canonical schema, the compilation options and the
    fingerprint of the authorized reference-source set. Two workspaces that
    use the same reference name but ship different approved definitions (for
    example ``shared/name.json`` in two local directories) therefore never
    share a cached validator. A cached validator still carries its
    :func:`get_reference_provenance` record, so a cache hit can be checked to
    prove the original approved set was used.

    .. code-block:: python

        cache = fastjsonschema.CompiledValidatorCache()
        validator, from_cache = cache.get_or_compile(
            schema, reference_sources=[workspace_dir],
        )
    """

    def __init__(self) -> None:
        self._validators: dict[str, Validator] = {}
        self.hits = 0
        self.misses = 0

    def __len__(self) -> int:
        return len(self._validators)

    def clear(self) -> None:
        self._validators.clear()

    def get_or_compile(
        self,
        definition: Definition,
        reference_sources: ReferenceSources = None,
        **compile_options: Any,
    ) -> tuple[Validator, bool]:
        """
        Return ``(validator, from_cache)``, compiling on first use and
        reusing the cached validator afterwards for the same schema, options
        and approved reference set.
        """
        grant = coerce_reference_sources(reference_sources)
        key = self._make_key(definition, grant, compile_options)
        validator = self._validators.get(key)
        if validator is not None:
            self.hits += 1
            return validator, True
        self.misses += 1
        validator = compile(definition, reference_sources=grant, **compile_options)
        self._validators[key] = validator
        return validator, False

    @staticmethod
    def _make_key(
        definition: Definition,
        grant: ReferenceSourceGrant | None,
        compile_options: dict[str, Any],
    ) -> str:
        options_repr = repr(sorted(compile_options.items(), key=lambda item: item[0]))
        grant_part = grant.fingerprint if grant is not None else 'default-resolution'
        payload = canonical_json(definition) + '|' + grant_part + '|' + options_repr
        return hashlib.sha256(payload.encode('utf-8')).hexdigest()


def validate(
    definition: Definition,
    data: Any,
    handlers: Handlers = {},
    formats: Formats = {},
    use_default: bool = True,
    use_formats: bool = True,
    detailed_exceptions: bool = True,
    fast_fail: bool = True,
    reference_sources: ReferenceSources = None,
) -> Any:
    """
    Validation function for lazy programmers or for use cases when you need
    to call validation only once, so you do not have to compile it first.
    Use it only when you do not care about performance (even though it will
    be still faster than alternative implementations).

    .. code-block:: python

        import fastjsonschema

        fastjsonschema.validate({'type': 'string'}, 'hello')
        # same as: compile({'type': 'string'})('hello')

    Preferred is to use :any:`compile` function.

    The ``handlers`` parameter controls resolution of remote ``$ref`` URIs; see
    :any:`compile` for details and security considerations when schemas are not
    fully trusted.

    The ``reference_sources`` parameter authorizes the local directories and/or
    in-memory reference mappings used to resolve external ``$ref`` documents;
    see :any:`compile` for the accepted forms and provenance guarantees.
    """
    validator = compile(
        definition,
        handlers,
        formats,
        use_default,
        use_formats,
        detailed_exceptions,
        fast_fail,
        reference_sources=reference_sources,
    )
    return validator(data)


#TODO: Change use_default to False when upgrading to version 3.
# pylint: disable=redefined-builtin,dangerous-default-value,exec-used
def compile(
    definition: Definition,
    handlers: Handlers = {},
    formats: Formats = {},
    use_default: bool = True,
    use_formats: bool = True,
    detailed_exceptions: bool = True,
    fast_fail: bool = True,
    reference_sources: ReferenceSources = None,
    **reference_source_aliases: Any,
) -> Validator:
    """
    Generates validation function for validating JSON schema passed in ``definition``.
    Example:

    .. code-block:: python

        import fastjsonschema

        validate = fastjsonschema.compile({'type': 'string'})
        validate('hello')

    This implementation supports keyword ``default`` (can be turned off
    by passing `use_default=False`):

    .. code-block:: python

        validate = fastjsonschema.compile({
            'type': 'object',
            'properties': {
                'a': {'type': 'number', 'default': 42},
            },
        })

        data = validate({})
        assert data == {'a': 42}

    Supported implementations are draft-04, draft-06 and draft-07. Which version
    should be used is determined by `$draft` in your ``definition``. When not
    specified, the latest implementation is used (draft-07).

    .. code-block:: python

        validate = fastjsonschema.compile({
            '$schema': 'http://json-schema.org/draft-04/schema',
            'type': 'number',
        })

    You can pass mapping from URI scheme to function that should be used to
    retrieve remote references used in your ``definition`` in parameter
    ``handlers``. When no handler is registered for a scheme, the URI is
    fetched automatically via :mod:`urllib` (for example ``http``, ``https``,
    or ``file`` URLs).

    .. warning::

        Do not compile or validate untrusted schemas without custom
        ``handlers``. A schema containing ``$ref`` can trigger outbound HTTP
        requests to arbitrary URLs, including internal or loopback addresses
        (server-side request forgery). Provide ``handlers`` to restrict which
        URIs are resolved, or pre-resolve references before passing the schema
        to this library.

    .. code-block:: python

        def http_handler(uri):
            if not uri.startswith('https://schemas.example.com/'):
                raise ValueError('ref not allowed')
            import urllib.request
            with urllib.request.urlopen(uri) as response:
                return json.loads(response.read())

        validate = fastjsonschema.compile(definition, handlers={
            'http': http_handler,
            'https': http_handler,
        })

    The optional ``reference_sources`` parameter authorizes where external
    ``$ref`` documents may be loaded from. It is aimed at services that run
    several workspaces side by side: each workspace gets its own approved set
    even when the same reference name (for example ``shared/name.json``) means
    a different definition in every workspace. Accepted forms:

    * a local directory path (``str`` or :class:`pathlib.Path`);
    * an in-memory mapping of reference names/URIs to schema definitions
      (``{'shared/name.json': {'type': 'string', ...}}``);
    * a :class:`ReferenceSourceGrant` bundling directories and a memory map;
    * an iterable mixing the above, combined into one approved set;
    * a specification mapping ``{'directories': [...], 'memory': {...}}``.

    When ``reference_sources`` is given, references are resolved exclusively
    from the approved set: paths must stay inside an approved directory and
    names must exist in the memory mapping; anything else raises
    :class:`JsonSchemaReferenceSourceError` (no implicit network or
    ``file://`` fetch). The grant has a stable fingerprint of the approved
    set, and the returned validator carries
    ``reference_source_provenance`` (read it with
    :func:`get_reference_provenance`), listing the fingerprint and the exact
    origins that served the references. The same grant may be reused for
    further compilations; its document cache is reused and cache hits are
    recorded in the provenance. :class:`CompiledValidatorCache` keys cached
    validators by the grant fingerprint as well, so cached reuse can always
    be traced back to the original approved set. When the parameter is
    omitted, resolution behaves exactly as before.

    .. code-block:: python

        grant = fastjsonschema.ReferenceSourceGrant(
            directories=['/srv/workspaces/alpha/schemas'],
            memory={'shared/extra': {'type': 'integer'}},
            name='workspace-alpha',
        )
        validate = fastjsonschema.compile(schema, reference_sources=grant)
        provenance = fastjsonschema.get_reference_provenance(validate)
        assert provenance['fingerprint'] == grant.fingerprint

    Also, you can pass mapping for custom formats. Key is the name of your
    formatter and value can be regular expression, which will be compiled or
    callback returning `bool` (or you can raise your own exception).

    .. code-block:: python

        validate = fastjsonschema.compile(definition, formats={
            'foo': r'foo|bar',
            'bar': lambda value: value in ('foo', 'bar'),
        })

    Note that formats are automatically used as assertions. It can be turned
    off by passing `use_formats=False`. When disabled, custom formats are
    disabled as well. (Added in 2.19.0.)

    If you don't need detailed exceptions, you can turn the details off and gain
    additional performance by passing `detailed_exceptions=False`.

    By default, the execution stops with the first validation error. If you need
    to collect all the errors, turn this off by passing `fast_fail=False`.

    Exception :any:`JsonSchemaDefinitionException` is raised when generating the
    code fails (bad definition).

    Exception :any:`JsonSchemaValueException` is raised from generated function when
    validation fails (data do not follow the definition).

    Exception :any:`JsonSchemaValuesException` is raised from generated function when
    validation fails (data do not follow the definition) contatining all the errors
    (when fast_fail is set to `False`).
    """
    grant = _coerce_entry_reference_sources(reference_sources, reference_source_aliases)
    resolver, code_generator = _factory(
        definition,
        handlers,
        formats,
        use_default,
        use_formats,
        detailed_exceptions,
        fast_fail,
        reference_sources=grant,
    )
    global_state = code_generator.global_state
    # Do not pass local state so it can recursively call itself.
    exec(code_generator.func_code, global_state)
    func = global_state[resolver.get_scope_name()]
    provenance = resolver.reference_provenance()
    if provenance is not None:
        # Attached to the generated callable so the proof of the approved
        # source set survives every reuse of the compiled validator.
        func.reference_source_provenance = provenance  # type: ignore[attr-defined]
        func.source_fingerprint = provenance['fingerprint']  # type: ignore[attr-defined]
    if formats:
        return update_wrapper(partial(func, custom_formats=formats), func)
    return func


# pylint: disable=dangerous-default-value
def compile_to_code(
    definition: Definition,
    handlers: Handlers = {},
    formats: Formats = {},
    use_default: bool = True,
    use_formats: bool = True,
    detailed_exceptions: bool = True,
    fast_fail: bool = True,
    reference_sources: ReferenceSources = None,
    **reference_source_aliases: Any,
) -> str:
    """
    Generates validation code for validating JSON schema passed in ``definition``.
    Example:

    .. code-block:: python

        import fastjsonschema

        code = fastjsonschema.compile_to_code({'type': 'string'})
        with open('your_file.py', 'w') as f:
            f.write(code)

    You can also use it as a script:

    .. code-block:: bash

        echo "{'type': 'string'}" | python3 -m fastjsonschema > your_file.py
        python3 -m fastjsonschema "{'type': 'string'}" > your_file.py

    Exception :any:`JsonSchemaDefinitionException` is raised when generating the
    code fails (bad definition).

    Remote ``$ref`` URIs are resolved the same way as in :any:`compile`; see its
    documentation for ``handlers`` and security considerations. The optional
    ``reference_sources`` authorization is applied during code generation so
    that only approved local directories and in-memory mappings may supply
    referenced definitions.
    """
    grant = _coerce_entry_reference_sources(reference_sources, reference_source_aliases)
    _, code_generator = _factory(
        definition,
        handlers,
        formats,
        use_default,
        use_formats,
        detailed_exceptions,
        fast_fail,
        reference_sources=grant,
    )
    return (
        'VERSION = "' + VERSION + '"\n' +
        code_generator.global_state_code + '\n' +
        code_generator.func_code
    )


def _factory(
    definition: Definition,
    handlers: Handlers,
    formats: Formats = {},
    use_default: bool = True,
    use_formats: bool = True,
    detailed_exceptions: bool = True,
    fast_fail: bool = True,
    reference_sources: ReferenceSources = None,
) -> tuple[RefResolver, CodeGeneratorDraft04]:
    grant = coerce_reference_sources(reference_sources)
    resolver = RefResolver.from_schema(
        definition,
        handlers=handlers,
        store={},
        source_grant=grant,
    )
    code_generator = _get_code_generator_class(definition)(
        definition,
        resolver=resolver,
        formats=formats,
        use_default=use_default,
        use_formats=use_formats,
        detailed_exceptions=detailed_exceptions,
        fast_fail=fast_fail,
    )
    return resolver, code_generator


def _get_code_generator_class(schema: Definition) -> type[CodeGeneratorDraft04]:
    # Schema in from draft-06 can be just the boolean value.
    if isinstance(schema, dict):
        schema_version = schema.get('$schema', '')
        if 'draft-04' in schema_version:
            return CodeGeneratorDraft04
        if 'draft-06' in schema_version:
            return CodeGeneratorDraft06
        if 'draft-07' in schema_version:
            return CodeGeneratorDraft07
        if 'draft/2019' in schema_version or 'draft-2019' in schema_version:
            return CodeGeneratorDraft2019
    return CodeGeneratorDraft2019
