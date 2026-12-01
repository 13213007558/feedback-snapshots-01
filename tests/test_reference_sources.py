"""
Acceptance tests for authorized reference sources (task FB-20261202-WORK-57050).

Several workspaces validate records with compiled JSON Schemas at the same
time. The compilation entry point accepts an optional reference-source
authorization made of approved local directories and/or in-memory mappings.
The same reference name (``shared/name.json``, ``shared/level.json``) exists
in two fictional workspaces but points at a *different* definition in each.
Each workspace is compiled separately and its validator is run many times;
the tests directly check, from both validation behavior and the attached
provenance, which source every run used. Reusing a grant document cache or
the compiled-validator cache must keep the identity of the original approved
set.
"""

import json
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import pytest

import fastjsonschema
from fastjsonschema import (
    CompiledValidatorCache,
    JsonSchemaDefinitionException,
    JsonSchemaReferenceSourceError,
    JsonSchemaValueException,
    ReferenceSourceGrant,
    get_reference_provenance,
)


REF_NAME = 'shared/name.json'
REF_TAGS = 'shared/tags.json'
REF_LEVEL = 'shared/level.json'


def record_schema():
    # Fresh dict per compilation: the resolver rewrites $ref nodes in place.
    return {
        '$schema': 'http://json-schema.org/draft-07/schema',
        'type': 'object',
        'properties': {
            'name': {'$ref': REF_NAME},
            'tags': {'$ref': REF_TAGS},
            'level': {'$ref': REF_LEVEL},
        },
        'required': ['name', 'tags', 'level'],
        'additionalProperties': False,
    }


def workspace_definitions(workspace_id):
    """A few normal definitions; same ref names, workspace-specific rules."""
    marker = workspace_id
    return {
        REF_NAME: {
            'type': 'object',
            'properties': {
                'value': {'type': 'string', 'minLength': 3, 'pattern': '^' + marker + '-'},
                'owner': {'type': 'string', 'const': marker},
            },
            'required': ['value', 'owner'],
        },
        REF_TAGS: {
            'type': 'array',
            'items': {'type': 'string', 'minLength': 1},
            'minItems': 1,
        },
        REF_LEVEL: {
            'type': 'string',
            'enum': [marker + '-standard', marker + '-premium'],
        },
    }


def make_workspace(root, workspace_id):
    workspace = Path(root) / ('workspace-' + workspace_id)
    for ref_name, definition in workspace_definitions(workspace_id).items():
        target = workspace / ref_name
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(json.dumps(definition, ensure_ascii=False), encoding='utf-8')
    return workspace


def make_record(workspace_id, tier='standard'):
    return {
        'name': {'value': workspace_id + '-record-1', 'owner': workspace_id},
        'tags': ['tag-' + workspace_id],
        'level': workspace_id + '-' + tier,
    }


def path_is_within(path, root):
    resolved = Path(path).resolve()
    root = Path(root).resolve()
    return resolved == root or root in resolved.parents


@pytest.fixture
def workspaces(tmp_path):
    alpha = make_workspace(tmp_path, 'alpha')
    beta = make_workspace(tmp_path, 'beta')
    return {'alpha': alpha, 'beta': beta, 'root': Path(tmp_path)}


def compile_workspace(workspace, workspace_id, **kwargs):
    grant = ReferenceSourceGrant(
        directories=[workspace],
        name='workspace-' + workspace_id,
    )
    validator = fastjsonschema.compile(record_schema(), reference_sources=grant, **kwargs)
    return grant, validator


def assert_provenance_matches(validator, grant, workspace, workspace_id):
    provenance = get_reference_provenance(validator)
    assert provenance is not None
    assert provenance['fingerprint'] == grant.fingerprint
    assert provenance['grant'] == 'workspace-' + workspace_id
    assert provenance['directories'] == [str(Path(workspace).resolve())]

    by_name = {source['name']: source for source in provenance['sources']}
    assert set(by_name) == {REF_NAME, REF_TAGS, REF_LEVEL}
    for ref_name, source in by_name.items():
        assert source['kind'] == 'directory'
        assert source['root'] == str(Path(workspace).resolve())
        assert source['source'] == str((Path(workspace) / ref_name).resolve())
        assert source['sha256']
        assert path_is_within(source['source'], workspace)
    return provenance


def test_same_reference_name_resolves_to_workspace_definition(workspaces):
    grant_a, validator_a = compile_workspace(workspaces['alpha'], 'alpha')
    grant_b, validator_b = compile_workspace(workspaces['beta'], 'beta')

    # The approved sets are different identities even though ref names match.
    assert grant_a.fingerprint != grant_b.fingerprint
    prov_a = assert_provenance_matches(validator_a, grant_a, workspaces['alpha'], 'alpha')
    prov_b = assert_provenance_matches(validator_b, grant_b, workspaces['beta'], 'beta')
    assert prov_a['fingerprint'] != prov_b['fingerprint']
    assert all(source['source'].startswith(str(workspaces['alpha'])) for source in prov_a['sources'])
    assert all(source['source'].startswith(str(workspaces['beta'])) for source in prov_b['sources'])


def test_each_compiled_validator_uses_its_own_source_on_every_run(workspaces):
    grant_a, validator_a = compile_workspace(workspaces['alpha'], 'alpha')
    grant_b, validator_b = compile_workspace(workspaces['beta'], 'beta')

    record_a = make_record('alpha')
    record_b = make_record('beta')

    for _ in range(5):
        # Each workspace accepts its own records ...
        assert validator_a(record_a) == record_a
        assert validator_b(record_b) == record_b

        # ... and rejects the records defined by the other workspace, with
        # the workspace-specific rule visible in the error.
        with pytest.raises(JsonSchemaValueException) as exc_a:
            validator_a(record_b)
        assert '^alpha-' in exc_a.value.message or 'alpha-standard' in exc_a.value.message

        with pytest.raises(JsonSchemaValueException) as exc_b:
            validator_b(record_a)
        assert '^beta-' in exc_b.value.message or 'beta-standard' in exc_b.value.message

        # The proof attached to the reused compiled callable never changes.
        assert get_reference_provenance(validator_a)['fingerprint'] == grant_a.fingerprint
        assert get_reference_provenance(validator_b)['fingerprint'] == grant_b.fingerprint

    # A premium-tier record is decided by the workspace-specific enum.
    assert validator_a(make_record('alpha', 'premium'))['level'] == 'alpha-premium'
    with pytest.raises(JsonSchemaValueException) as exc:
        validator_a(make_record('beta'))
    assert exc.value.rule in ('pattern', 'enum')


def test_grant_document_cache_reuse_still_proves_original_set(workspaces):
    grant_a = ReferenceSourceGrant(directories=[workspaces['alpha']], name='alpha-grant')

    first = fastjsonschema.compile(record_schema(), reference_sources=grant_a)
    provenance_first = get_reference_provenance(first)
    assert provenance_first['cache_reused'] is False
    assert all(entry['cached'] is False for entry in grant_a.resolution_log)

    # Recompiling with the SAME approved grant reuses its reference cache.
    second = fastjsonschema.compile(record_schema(), reference_sources=grant_a)
    provenance_second = get_reference_provenance(second)
    assert provenance_second['fingerprint'] == grant_a.fingerprint
    assert provenance_second['fingerprint'] == provenance_first['fingerprint']
    assert provenance_second['cache_reused'] is True
    assert any(entry['cached'] for entry in grant_a.resolution_log)

    report = grant_a.provenance_report()
    assert report['fingerprint'] == grant_a.fingerprint
    assert report['directories'] == [str(workspaces['alpha'].resolve())]
    used_origins = {entry['source'] for entry in report['resolutions']}
    assert any(name.endswith('workspace-alpha/shared/name.json') for name in used_origins)
    assert not any('workspace-beta' in name for name in used_origins)

    # The cached/reused validator still behaves exactly like the first one.
    record = make_record('alpha')
    assert second(record) == record
    assert first(record) == record


def test_compiled_validator_cache_is_keyed_by_approved_set_identity(workspaces):
    cache = CompiledValidatorCache()
    shared_schema = record_schema()

    validator_a, hit_a1 = cache.get_or_compile(shared_schema, reference_sources=[workspaces['alpha']])
    validator_a_again, hit_a2 = cache.get_or_compile(
        record_schema(),
        reference_sources=ReferenceSourceGrant([workspaces['alpha']], name='alpha'),
    )
    validator_b, hit_b1 = cache.get_or_compile(shared_schema, reference_sources=[workspaces['beta']])
    validator_b_again, hit_b2 = cache.get_or_compile(
        record_schema(), reference_sources=[workspaces['beta']]
    )

    assert (hit_a1, hit_a2, hit_b1, hit_b2) == (False, True, False, True)
    assert validator_a is validator_a_again
    assert validator_b is validator_b_again
    assert validator_a is not validator_b
    assert cache.hits == 2 and cache.misses == 2 and len(cache) == 2

    # Cached entries carry the proof of the set they were compiled with.
    provenance_a = get_reference_provenance(validator_a)
    provenance_b = get_reference_provenance(validator_b)
    assert provenance_a['fingerprint'] != provenance_b['fingerprint']
    assert all(source['source'].startswith(str(workspaces['alpha'])) for source in provenance_a['sources'])
    assert all(source['source'].startswith(str(workspaces['beta'])) for source in provenance_b['sources'])

    for _ in range(3):
        assert validator_a(make_record('alpha')) == make_record('alpha')
        assert validator_b(make_record('beta')) == make_record('beta')
        with pytest.raises(JsonSchemaValueException):
            validator_a(make_record('beta'))
        with pytest.raises(JsonSchemaValueException):
            validator_b(make_record('alpha'))


def test_in_memory_mappings_same_reference_name_different_definitions():
    memory_alpha = {
        REF_NAME: {'type': 'string', 'const': 'memory-alpha-name'},
        REF_LEVEL: {'type': 'string', 'enum': ['alpha-only']},
    }
    memory_beta = {
        REF_NAME: {'type': 'string', 'const': 'memory-beta-name'},
        REF_LEVEL: {'type': 'string', 'enum': ['beta-only']},
    }
    schema = {
        'type': 'object',
        'properties': {
            'name': {'$ref': REF_NAME},
            'level': {'$ref': REF_LEVEL},
        },
        'required': ['name', 'level'],
    }

    validator_a = fastjsonschema.compile(schema, reference_sources=memory_alpha)
    validator_b = fastjsonschema.compile(schema, reference_sources=memory_beta)

    prov_a = get_reference_provenance(validator_a)
    prov_b = get_reference_provenance(validator_b)
    assert prov_a['fingerprint'] != prov_b['fingerprint']
    assert {source['kind'] for source in prov_a['sources']} == {'memory'}
    assert {source['source'] for source in prov_a['sources']} == {
        'memory:' + REF_NAME,
        'memory:' + REF_LEVEL,
    }

    record_a = {'name': 'memory-alpha-name', 'level': 'alpha-only'}
    record_b = {'name': 'memory-beta-name', 'level': 'beta-only'}
    for _ in range(4):
        assert validator_a(record_a) == record_a
        assert validator_b(record_b) == record_b
        with pytest.raises(JsonSchemaValueException):
            validator_a(record_b)
        with pytest.raises(JsonSchemaValueException):
            validator_b(record_a)

    # An explicit grant object with a memory mapping works the same way.
    grant = ReferenceSourceGrant(memory={REF_NAME: {'type': 'integer'}}, name='mem-only')
    validator = fastjsonschema.compile({'$ref': REF_NAME}, reference_sources=grant)
    assert validator(42) == 42
    assert get_reference_provenance(validator)['fingerprint'] == grant.fingerprint


def test_unauthorized_and_escaping_references_are_rejected(workspaces):
    grant_alpha = ReferenceSourceGrant(directories=[workspaces['alpha']], name='alpha-only')

    # Reference name that does not exist in the approved directory set.
    missing_schema = {'type': 'object', 'properties': {'x': {'$ref': 'shared/missing.json'}}}
    with pytest.raises(JsonSchemaReferenceSourceError, match='not authorized'):
        fastjsonschema.compile(missing_schema, reference_sources=grant_alpha)

    # A real file outside the approved directory must not be reachable via
    # a relative ".." escape.
    outside = workspaces['root'] / 'outside-secret.json'
    outside.write_text(json.dumps({'type': 'string', 'const': 'secret'}), encoding='utf-8')
    escape_schema = {'type': 'object', 'properties': {'x': {'$ref': '../outside-secret.json'}}}
    with pytest.raises(JsonSchemaReferenceSourceError):
        fastjsonschema.compile(escape_schema, reference_sources=grant_alpha)

    # A memory grant without the requested name is denied as well.
    memory_grant = ReferenceSourceGrant(memory={'other.json': {'type': 'string'}})
    with pytest.raises(JsonSchemaReferenceSourceError):
        fastjsonschema.compile({'$ref': 'shared/name.json'}, reference_sources=memory_grant)

    # The new exception stays within the library's definition-exception family.
    assert issubclass(JsonSchemaReferenceSourceError, JsonSchemaDefinitionException)
    assert issubclass(JsonSchemaReferenceSourceError, fastjsonschema.JsonSchemaException)


def test_string_path_and_spec_mapping_forms_are_accepted(workspaces):
    schema = {'$ref': REF_NAME}

    validator_path = fastjsonschema.compile(schema, reference_sources=str(workspaces['alpha']))
    assert get_reference_provenance(validator_path)['sources'][0]['source'].endswith(
        'workspace-alpha/shared/name.json'
    )

    spec = {
        'directories': [workspaces['beta']],
        'memory': {},
        'name': 'beta-spec',
    }
    validator_spec = fastjsonschema.compile(record_schema(), reference_sources=spec)
    provenance = get_reference_provenance(validator_spec)
    assert provenance['grant'] == 'beta-spec'
    assert all(source['source'].startswith(str(workspaces['beta'])) for source in provenance['sources'])
    assert validator_spec(make_record('beta')) == make_record('beta')


def test_alias_keywords_and_unknown_kwargs():
    schema = {'type': 'string'}
    validator = fastjsonschema.compile(schema, ref_sources=None)
    assert get_reference_provenance(validator) is None

    with pytest.raises(TypeError, match='unexpected keyword argument'):
        fastjsonschema.compile(schema, totally_unknown=True)

    with pytest.raises(TypeError, match='Multiple reference source'):
        fastjsonschema.compile(schema, reference_sources=[], sources=[])

    with pytest.raises(TypeError, match='Multiple reference source'):
        fastjsonschema.compile(schema, ref_sources={}, allowed_directories=[])


def test_legacy_compilation_and_internal_refs_are_unchanged():
    schema = {
        'type': 'object',
        'definitions': {'inner': {'type': 'string', 'minLength': 2}},
        'properties': {'value': {'$ref': '#/definitions/inner'}},
    }
    validator = fastjsonschema.compile(schema)
    assert get_reference_provenance(validator) is None
    assert validator({'value': 'ok'}) == {'value': 'ok'}
    with pytest.raises(JsonSchemaValueException):
        validator({'value': 'x'})


def test_validate_entry_point_honors_reference_sources(workspaces):
    result = fastjsonschema.validate(
        record_schema(),
        make_record('alpha'),
        reference_sources=[workspaces['alpha']],
    )
    assert result == make_record('alpha')
    with pytest.raises(JsonSchemaValueException):
        fastjsonschema.validate(
            record_schema(),
            make_record('beta'),
            reference_sources=[workspaces['alpha']],
        )


def test_compile_to_code_applies_authorization(workspaces):
    code = fastjsonschema.compile_to_code(record_schema(), reference_sources=[workspaces['alpha']])
    namespace = {}
    exec(compile(code, '<generated-reference-sources>', 'exec'), namespace)
    generated_validator = namespace['validate']
    assert generated_validator(make_record('alpha')) == make_record('alpha')
    with pytest.raises(JsonSchemaValueException):
        generated_validator(make_record('beta'))

    with pytest.raises(JsonSchemaReferenceSourceError):
        fastjsonschema.compile_to_code(
            {'$ref': 'shared/missing.json'},
            reference_sources=[workspaces['alpha']],
        )


def test_nested_refs_file_uris_and_mixed_grants(tmp_path):
    workspace = Path(tmp_path) / 'edge-workspace'
    shared = workspace / 'shared'
    shared.mkdir(parents=True)
    (shared / 'meta.json').write_text(json.dumps({
        'type': 'object',
        'properties': {'region': {'type': 'string', 'enum': ['edge-region']}},
        'required': ['region'],
    }), encoding='utf-8')
    (shared / 'name.json').write_text(json.dumps({
        'type': 'object',
        'properties': {
            'label': {'type': 'string', 'minLength': 2},
            'meta': {'$ref': 'meta.json'},
        },
        'required': ['label', 'meta'],
    }), encoding='utf-8')
    (shared / 'level.json').write_text(json.dumps({'type': 'integer', 'minimum': 1}), encoding='utf-8')

    # A nested relative ref inside an approved document keeps resolving.
    validator = fastjsonschema.compile(
        {'type': 'object', 'properties': {'person': {'$ref': 'shared/name.json'}}},
        reference_sources=ReferenceSourceGrant(directories=str(workspace), name='edge'),
    )
    record = {'person': {'label': 'ok', 'meta': {'region': 'edge-region'}}}
    assert validator(record) == record
    with pytest.raises(JsonSchemaValueException, match='one of'):
        validator({'person': {'label': 'ok', 'meta': {'region': 'other'}}})
    source_names = {source['name'] for source in get_reference_provenance(validator)['sources']}
    assert source_names == {'shared/name.json', 'shared/meta.json'}

    # An absolute file:// URI inside the approved directory is authorized.
    file_uri = (shared / 'level.json').as_uri()
    file_validator = fastjsonschema.compile({'$ref': file_uri}, reference_sources=[workspace])
    assert file_validator(3) == 3
    assert get_reference_provenance(file_validator)['sources'][0]['kind'] == 'directory'

    # The same file:// form pointing outside the approved root is denied.
    outside = Path(tmp_path) / 'outside-level.json'
    outside.write_text(json.dumps({'type': 'string'}), encoding='utf-8')
    with pytest.raises(JsonSchemaReferenceSourceError):
        fastjsonschema.compile({'$ref': outside.as_uri()}, reference_sources=[workspace])

    # An iterable may mix approved directories and in-memory mappings.
    mixed = [workspace, {'shared/memory-only.json': {'type': 'boolean'}}]
    mixed_validator = fastjsonschema.compile({
        'type': 'object',
        'properties': {
            'person': {'$ref': 'shared/name.json'},
            'flag': {'$ref': 'shared/memory-only.json'},
        },
    }, reference_sources=mixed)
    mixed_record = {'person': record['person'], 'flag': True}
    assert mixed_validator(mixed_record) == mixed_record
    kinds = {source['kind'] for source in get_reference_provenance(mixed_validator)['sources']}
    assert kinds == {'directory', 'memory'}


def test_concurrent_runs_of_both_workspace_validators(workspaces):
    _, validator_a = compile_workspace(workspaces['alpha'], 'alpha')
    _, validator_b = compile_workspace(workspaces['beta'], 'beta')
    record_a = make_record('alpha')
    record_b = make_record('beta')

    tasks = []
    for index in range(40):
        if index % 2 == 0:
            tasks.append((validator_a, record_a, 'alpha'))
        else:
            tasks.append((validator_b, record_b, 'beta'))

    def run_one(task):
        validator, record, workspace_id = task
        result = validator(dict(record))
        assert result['level'] == workspace_id + '-standard'
        provenance = get_reference_provenance(validator)
        assert provenance['grant'] == 'workspace-' + workspace_id
        return workspace_id

    with ThreadPoolExecutor(max_workers=8) as executor:
        outcomes = list(executor.map(run_one, tasks))
    assert outcomes.count('alpha') == 20 and outcomes.count('beta') == 20
