# -*- coding: utf-8 -*-

import pytest

from cerberus import DocumentError, schema_registry, rules_set_registry, Validator
from cerberus.tests import (
    assert_fail,
    assert_normalized,
    assert_schema_error,
    assert_success,
)


def test_schema_registry_simple():
    schema_registry.add('foo', {'bar': {'type': 'string'}})
    schema = {'a': {'schema': 'foo'}, 'b': {'schema': 'foo'}}
    document = {'a': {'bar': 'a'}, 'b': {'bar': 'b'}}
    assert_success(document, schema)


def test_top_level_reference():
    schema_registry.add('peng', {'foo': {'type': 'integer'}})
    document = {'foo': 42}
    assert_success(document, 'peng')


def test_rules_set_simple():
    rules_set_registry.add('foo', {'type': 'integer'})
    assert_success({'bar': 1}, {'bar': 'foo'})
    assert_fail({'bar': 'one'}, {'bar': 'foo'})


def test_allow_unknown_as_reference():
    rules_set_registry.add('foo', {'type': 'number'})
    v = Validator(allow_unknown='foo')
    assert_success({0: 1}, {}, v)
    assert_fail({0: 'one'}, {}, v)


def test_recursion():
    rules_set_registry.add('self', {'type': 'dict', 'allow_unknown': 'self'})
    v = Validator(allow_unknown='self')
    assert_success({0: {1: {2: {}}}}, {}, v)


def test_references_remain_unresolved(validator):
    rules_set_registry.extend(
        (('boolean', {'type': 'boolean'}), ('booleans', {'valuesrules': 'boolean'}))
    )
    validator.schema = {'foo': 'booleans'}
    assert 'booleans' == validator.schema['foo']
    assert 'boolean' == rules_set_registry._storage['booleans']['valuesrules']


def test_rules_registry_with_anyof_type():
    rules_set_registry.add('string_or_integer', {'anyof_type': ['string', 'integer']})
    schema = {'soi': 'string_or_integer'}
    assert_success({'soi': 'hello'}, schema)


def test_schema_registry_with_anyof_type():
    schema_registry.add('soi_id', {'id': {'anyof_type': ['string', 'integer']}})
    schema = {'soi': {'schema': 'soi_id'}}
    assert_success({'soi': {'id': 'hello'}}, schema)


def test_normalization_with_rules_set():
    # https://github.com/pyeve/cerberus/issues/283
    rules_set_registry.add('foo', {'default': 42})
    assert_normalized({}, {'bar': 42}, {'bar': 'foo'})
    rules_set_registry.add('foo', {'default_setter': lambda _: 42})
    assert_normalized({}, {'bar': 42}, {'bar': 'foo'})
    rules_set_registry.add('foo', {'type': 'integer', 'nullable': True})
    assert_success({'bar': None}, {'bar': 'foo'})


def test_rules_set_with_dict_field():
    document = {'a_dict': {'foo': 1}}
    schema = {'a_dict': {'type': 'dict', 'schema': {'foo': 'rule'}}}

    # the schema's not yet added to the valid ones, so test the faulty first
    rules_set_registry.add('rule', {'tüpe': 'integer'})
    assert_schema_error(document, schema)

    rules_set_registry.add('rule', {'type': 'integer'})
    assert_success(document, schema)


def _tenant_registries(leaf_definition):
    """Two tenants that use the same names for their nested rules and schemas."""
    from cerberus.schema import SchemaRegistry, RulesSetRegistry

    rules, schemas = RulesSetRegistry(), SchemaRegistry()
    rules.add('leaf', leaf_definition)
    rules.add('second', {'type': 'dict', 'schema': {'value': 'leaf'}})
    rules.add('form', {'type': 'dict', 'schema': {'sub': 'second'}})
    schemas.add('form', {'sub': {'second': {'value': {'leaf'}}}})
    return rules, schemas


_TENANT_A_UPDATE = {}


def _tenant_document(value='1'):
    return {'forms': {'trigger': 'run', 'form': {'sub': {'value': value}}}}


def _tenant_a_schema():
    """A two-field form; the first field updates a reference during normalization."""

    def update(value):
        _TENANT_A_UPDATE['rules'].add('leaf', {'type': 'integer', 'coerce': int})
        return value

    return {
        'forms': {
            'type': 'dict',
            'schema': {
                'trigger': {'type': 'string', 'coerce': update},
                'form': 'form',
            },
        }
    }


def _tenant_b_schema():
    return {'forms': {'type': 'dict', 'schema': {'form': 'form'}}}


def test_registry_snapshot_is_not_affected_by_later_changes():
    rules = _tenant_registries({'type': 'integer'})[0]
    snapshot = rules.snapshot()

    rules.add('leaf', {'type': 'string'})
    assert snapshot.get('leaf') == {'type': 'integer'}
    assert rules.get('leaf') == {'type': 'string'}

    # In-place changes of nested definitions don't reach into a snapshot either.
    rules.get('leaf')['type'] = 'boolean'
    rules.get('second')['schema']['value'] = {'type': 'boolean'}
    assert snapshot.get('leaf') == {'type': 'integer'}
    assert snapshot.get('second')['schema']['value'] == 'leaf'


def test_validation_uses_the_registry_state_from_its_start():
    rules, schemas = _tenant_registries({'type': 'integer'})
    _TENANT_A_UPDATE['rules'] = rules

    validator = Validator(
        _tenant_a_schema(), rules_set_registry=rules, schema_registry=schemas
    )

    normalized = validator.normalized(_tenant_document())
    assert normalized['forms']['form']['sub']['value'] == '1'

    # The queued update applies to the next validation of the page.
    normalized = validator.normalized(_tenant_document())
    assert normalized['forms']['form']['sub']['value'] == 1


def test_tenants_are_isolated_while_a_failing_validation_is_interleaved():
    rules_a, schemas_a = _tenant_registries({'type': 'integer'})
    rules_b, schemas_b = _tenant_registries({'type': 'string'})
    _TENANT_A_UPDATE['rules'] = rules_a

    # The failing validation of tenant B runs while batch A is still being normalized.
    tenant_b_result = {}

    def interleave(value):
        rules = _TENANT_A_UPDATE['rules']
        validator_b = Validator(
            _tenant_b_schema(), rules_set_registry=rules_b, schema_registry=schemas_b
        )
        tenant_b_result['valid'] = validator_b.validate(
            {'forms': {'form': {'sub': {'value': 1}}}}
        )
        tenant_b_result['errors'] = validator_b._errors
        tenant_b_result['validator'] = validator_b
        # This second-level reference update is queued for the next validation.
        rules.add('leaf', {'type': 'integer', 'coerce': int})
        return value

    schema_a = _tenant_a_schema()
    schema_a['forms']['schema']['trigger']['coerce'] = interleave

    validator_a = Validator(
        schema_a, rules_set_registry=rules_a, schema_registry=schemas_a
    )
    normalized = validator_a.normalized(_tenant_document())

    assert not tenant_b_result['valid']
    assert tenant_b_result['validator'].errors == {
        'forms': [{'form': [{'sub': [{'value': ['must be of string type']}]}]}]
    }
    assert normalized['forms']['form']['sub']['value'] == '1'

    # A's update queued in this run is applied to the next run only.
    normalized_next = validator_a.normalized(_tenant_document())
    assert normalized_next['forms']['form']['sub']['value'] == 1
    assert rules_a.get('leaf') == {'type': 'integer', 'coerce': int}
    assert rules_b.get('leaf') == {'type': 'string'}

    error = tenant_b_result['errors'][0]
    assert error.document_path == ('forms',)
    assert error.schema_path == ('forms', 'schema')
    nested_error = error.child_errors[0]
    assert nested_error.document_path == ('forms', 'form')
    value_error = nested_error.child_errors[0]
    assert value_error.document_path == ('forms', 'form', 'sub')
    leaf_error = value_error.child_errors[0]
    assert leaf_error.document_path == ('forms', 'form', 'sub', 'value')
    assert leaf_error.schema_path == (
        'forms',
        'schema',
        'form',
        'schema',
        'sub',
        'schema',
        'value',
        'type',
    )
    assert leaf_error.code == 0x24


def test_valid_schema_cache_is_scoped_to_a_registry():
    from cerberus.schema import RulesSetRegistry, SchemaError

    rules_a = RulesSetRegistry()
    rules_a.add('leaf', {'type': 'integer'})
    rules_b = RulesSetRegistry()
    rules_b.add('leaf', {'tüpe': 'integer'})

    schema = {'form': {'type': 'dict', 'schema': {'value': 'leaf'}}}
    Validator(schema, rules_set_registry=rules_a)
    with pytest.raises(SchemaError):
        Validator(schema, rules_set_registry=rules_b)


def test_failed_and_reused_validators_do_not_touch_the_default_registries():
    from cerberus.schema import schema_registry as default_schema_registry

    default_rules = rules_set_registry.all().copy()
    default_schemas = default_schema_registry.all().copy()
    rules = _tenant_registries({'type': 'integer'})[0]

    validator = Validator(
        {'forms': {'type': 'dict', 'schema': {'form': 'form'}}},
        rules_set_registry=rules,
    )
    assert not validator.validate({'forms': {'form': {'sub': 42}}})
    assert not validator.validate({'forms': {'form': None}})
    with pytest.raises(DocumentError):
        validator.validate(None)

    # No snapshot outlives a run; a reused validator picks up registry changes.
    assert 'rules_set_registry_view' not in validator._config
    assert 'schema_registry_view' not in validator._config

    rules.add('leaf', {'type': 'integer', 'coerce': int})
    assert validator.normalized(_tenant_document())['forms']['form']['sub'][
        'value'
    ] == 1

    assert rules_set_registry.all() == default_rules
    assert default_schema_registry.all() == default_schemas
