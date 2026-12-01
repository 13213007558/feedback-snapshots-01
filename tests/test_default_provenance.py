"""Defaults are committed only with a successful validation, and traceable.

The scenario is an archive importer which reuses one compiled validator for
records belonging to several historical schema versions.  Values filled in by
a conditional branch that is only tried out must not leak into the result, an
outer default must not override the branch that actually passed, and every
committed value has to say which schema rule supplied it.
"""

import copy

import pytest

import fastjsonschema
from fastjsonschema import JsonSchemaValueException, provenance


def _archive_schema(schema_id='https://archive.example/schema/orders-v3'):
    return {
        '$schema': 'http://json-schema.org/draft-07/schema#',
        '$id': schema_id,
        'type': 'object',
        'properties': {
            'order': {'$ref': '#/definitions/Order'},
            'audit': {'type': 'array', 'items': {'$ref': '#/definitions/Audit'}},
        },
        'definitions': {
            'Order': {
                'type': 'object',
                'properties': {
                    'customer': {'$ref': '#/definitions/Customer'},
                    'channel': {'type': 'string'},
                    'meta': {
                        'type': 'object',
                        'properties': {'source': {'default': 'outer-source'}},
                    },
                },
                'if': {
                    'properties': {'channel': {'const': 'express'}},
                    'required': ['channel'],
                },
                'then': {
                    'anyOf': [
                        {
                            # Writes ``courier`` first, then fails on the last rule.
                            'properties': {
                                'courier': {'default': 'trial-courier'},
                                'slot': {'type': 'integer'},
                            },
                        },
                        {
                            'properties': {
                                'fallback': {'default': True},
                            },
                        },
                    ],
                    'properties': {
                        'meta': {'properties': {'source': {'default': 'express-source'}}},
                    },
                },
                'else': {
                    'properties': {
                        'meta': {'properties': {'source': {'default': 'standard-source'}}},
                    },
                },
            },
            'Customer': {
                'type': 'object',
                'properties': {
                    'id': {'type': 'integer'},
                    'tier': {'default': 'basic'},
                },
                'required': ['id'],
            },
            'Audit': {
                'type': 'object',
                'properties': {
                    'actor': {'$ref': '#/definitions/Customer'},
                    'note': {'default': 'n/a'},
                },
            },
        },
    }


def _rules(report):
    return {(entry['path'], entry['rule']) for entry in report}


def test_failed_trial_branch_leaves_no_defaults():
    """Branch 0 fills ``courier`` then fails at its last rule; branch 1 passes."""
    validator = fastjsonschema.compile(_archive_schema())
    data = {'order': {'channel': 'express', 'slot': 'not-a-number', 'meta': {}}}

    report = validator.provenance(data)

    assert data == {
        'order': {
            'channel': 'express',
            'slot': 'not-a-number',
            'meta': {'source': 'express-source'},
            'fallback': True,
        },
    }
    assert 'courier' not in data['order']
    assert _rules(report) == {
        ('data.order.fallback', '/definitions/Order/then/anyOf/1/properties/fallback/default'),
        ('data.order.meta.source', '/definitions/Order/then/properties/meta/properties/source/default'),
    }
    assert {entry['branch'] for entry in report} == {'if.then.anyOf[1]', 'if.then'}


def test_outer_default_does_not_override_the_taken_branch():
    validator = fastjsonschema.compile(_archive_schema())

    express = {'order': {'channel': 'express', 'slot': 'not-a-number', 'meta': {}}}
    standard = {'order': {'channel': 'standard', 'meta': {}}}

    express_report = validator.provenance(express)
    standard_report = validator.provenance(standard)

    assert express['order']['meta']['source'] == 'express-source'
    assert standard['order']['meta']['source'] == 'standard-source'
    assert _rules(express_report) == {
        ('data.order.fallback', '/definitions/Order/then/anyOf/1/properties/fallback/default'),
        ('data.order.meta.source', '/definitions/Order/then/properties/meta/properties/source/default'),
    }
    assert _rules(standard_report) == {
        ('data.order.meta.source', '/definitions/Order/else/properties/meta/properties/source/default'),
    }


def test_nested_refs_and_objects_in_arrays_are_located_by_path():
    validator = fastjsonschema.compile(_archive_schema())
    data = {
        'order': {'channel': 'express', 'slot': 1, 'customer': {'id': 1}},
        'audit': [{'actor': {'id': 2}}, {}],
    }

    report = validator.provenance(data)

    entries = {entry['path']: entry for entry in report}
    assert entries['data.order.customer.tier']['rule'] == '/definitions/Customer/properties/tier/default'
    assert entries['data.audit[0].actor.tier']['rule'] == '/definitions/Customer/properties/tier/default'
    assert entries['data.audit[1].note']['rule'] == '/definitions/Audit/properties/note/default'
    assert entries['data.audit[1].note']['input_path'] == 'data.audit[1]'
    assert data['audit'] == [{'actor': {'id': 2, 'tier': 'basic'}, 'note': 'n/a'}, {'note': 'n/a'}]


def test_one_compiled_validator_reads_several_historical_versions():
    validator = fastjsonschema.compile(_archive_schema())

    v1 = {'order': {'channel': 'express', 'slot': 1, 'customer': {'id': 1}, 'meta': {}}}
    v2 = {'order': {'channel': 'standard', 'customer': {'id': 2, 'tier': 'gold'}, 'meta': {}}}
    v3 = {'order': {'channel': 'standard', 'customer': {'id': 3}, 'meta': {}}, 'audit': [{}]}

    r1 = validator.provenance(v1, schema_version='orders-v1')
    r2 = validator.provenance(v2, schema_version='orders-v2')
    r3 = validator.provenance(v3, schema_version='orders-v3')

    assert {entry['schema_version'] for entry in r1} == {'orders-v1'}
    assert {entry['schema_version'] for entry in r2} == {'orders-v2'}
    assert {entry['schema_version'] for entry in r3} == {'orders-v3'}
    # All three runs name the one schema document that actually supplied values.
    assert {entry['schema'] for entry in r1 + r2 + r3} == {
        'https://archive.example/schema/orders-v3',
    }
    # v2 already had a tier, so it is never described as a migrated value.
    assert all(not entry['path'].endswith('.tier') for entry in r2)
    assert v2['order']['customer']['tier'] == 'gold'


def test_structurally_equal_values_can_be_explained_by_their_schema():
    left = fastjsonschema.compile(_archive_schema('https://archive.example/schema/orders-v3'))
    right = fastjsonschema.compile(_archive_schema('https://archive.example/schema/orders-v4'))

    left_data = {'order': {'channel': 'standard', 'customer': {'id': 1}}}
    right_data = copy.deepcopy(left_data)

    left_report = left.provenance(left_data)
    right_report = right.provenance(right_data)

    assert left_data == right_data
    assert {entry['schema'] for entry in left_report} == {'https://archive.example/schema/orders-v3'}
    assert {entry['schema'] for entry in right_report} == {'https://archive.example/schema/orders-v4'}


def test_failure_keeps_input_and_reports_original_path():
    validator = fastjsonschema.compile(_archive_schema())
    data = {'order': {'channel': 'express', 'slot': 1, 'customer': {}}}

    with pytest.raises(JsonSchemaValueException) as exc_info:
        validator.provenance(data)

    assert exc_info.value.name == 'data.order.customer'
    assert exc_info.value.message == "data.order.customer must contain ['id'] properties"
    # Defaults written before the failure are rolled back.
    assert data == {'order': {'channel': 'express', 'slot': 1, 'customer': {}}}


def test_plain_validation_is_unchanged_and_atomic():
    validator = fastjsonschema.compile(_archive_schema())

    valid = validator({'order': {'channel': 'express', 'slot': 1, 'customer': {'id': 1}, 'meta': {}}})
    assert valid == {
        'order': {
            'channel': 'express',
            'slot': 1,
            'customer': {'id': 1, 'tier': 'basic'},
            'courier': 'trial-courier',
            'meta': {'source': 'express-source'},
        },
    }

    invalid = {'order': {'channel': 'express', 'slot': 1, 'customer': {}}}
    with pytest.raises(JsonSchemaValueException) as exc_info:
        validator(invalid)
    assert exc_info.value.name == 'data.order.customer'
    assert invalid == {'order': {'channel': 'express', 'slot': 1, 'customer': {}}}


def test_use_default_false_is_unchanged():
    schema = _archive_schema()
    validator = fastjsonschema.compile(schema, use_default=False)

    data = {'order': {'channel': 'express', 'slot': 1, 'customer': {'id': 1}, 'meta': {}}}
    assert validator(data) == data
    assert validator.provenance(data) == []


def test_compiled_code_exposes_the_same_report():
    code = fastjsonschema.compile_to_code(_archive_schema())
    namespace = {}
    exec(code, namespace)

    data = {'order': {'channel': 'standard', 'customer': {'id': 1}, 'meta': {}}}
    validate = namespace['validate_https___archive_example_schema_orders_v3']
    report = namespace['provenance_report'](validate, data, 'orders-v3')

    assert data['order']['meta']['source'] == 'standard-source'
    assert _rules(report) == {
        ('data.order.customer.tier', '/definitions/Customer/properties/tier/default'),
        ('data.order.meta.source', '/definitions/Order/else/properties/meta/properties/source/default'),
    }


def test_module_level_provenance_helper():
    validator = fastjsonschema.compile(_archive_schema())
    data = {'order': {'channel': 'standard', 'customer': {'id': 1}}}

    report = provenance(validator, data, schema_version='orders-v0')

    assert {entry['schema_version'] for entry in report} == {'orders-v0'}
    assert data['order']['customer']['tier'] == 'basic'
