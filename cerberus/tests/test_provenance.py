# -*- coding: utf-8 -*-

from cerberus import ProvenanceRecord, Validator, errors


def address_schema():
    return {
        'addresses': {
            'type': 'list',
            'schema': {
                'type': 'dict',
                'schema': {
                    'street_old': {'rename': 'street'},
                    'street': {'type': 'string', 'coerce': str.upper},
                    'zip': {'type': 'string', 'default': '00000'},
                    'city': {'type': 'string'},
                    'code_old': {'rename': 'code'},
                    'code': {'type': 'integer', 'coerce': int},
                },
            },
        }
    }


def address_document():
    return {
        'addresses': [
            {'street_old': 'main st', 'zip': None, 'city': 'Berlin'},
            {'street_old': 'oak ave', 'city': 'Paris', 'code_old': 'not_an_int'},
        ]
    }


def test_provenance_is_opt_in():
    validator = Validator(address_schema())
    document = validator.normalized(address_document(), always_return_document=True)
    assert document is not None
    assert validator.provenance == []


def test_constructor_opt_in_and_reset():
    validator = Validator(address_schema(), provenance=True)
    validator.normalized(address_document(), always_return_document=True)
    assert validator.provenance

    validator = Validator(address_schema())
    validator.normalized(address_document(), always_return_document=True)
    assert validator.provenance == []


def test_validate_entry_records_provenance():
    validator = Validator({'amount': {'coerce': int}})
    assert validator.validate({'amount': '5'}, provenance=True)
    records = validator.provenance_for('amount')
    assert records[-1] == ProvenanceRecord(
        ('amount',), ('amount',), 'coerce', 'provided', 'applied'
    )


def test_per_call_flag_overrides_instance_flag():
    validator = Validator({'amount': {'coerce': int}}, provenance=True)
    validator.validate({'amount': '5'}, provenance=False)
    assert validator.provenance == []


def test_address_form_provenance_end_to_end():
    validator = Validator(address_schema())
    document = validator.normalized(
        address_document(), always_return_document=True, provenance=True
    )

    # the normalized document still exposes the actual values
    assert document == {
        'addresses': [
            {'street': 'MAIN ST', 'zip': '00000', 'city': 'Berlin'},
            {
                'street': 'OAK AVE',
                'zip': '00000',
                'city': 'Paris',
                'code': 'not_an_int',
            },
        ]
    }

    # old field renamed, then coerced in the first address element
    assert validator.provenance_for(('addresses', 0, 'street')) == [
        ProvenanceRecord(
            ('addresses', 0, 'street'),
            ('addresses', 0, 'street_old'),
            'rename',
            'renamed',
            'applied',
        ),
        ProvenanceRecord(
            ('addresses', 0, 'street'),
            ('addresses', 0, 'street_old'),
            'coerce',
            'renamed',
            'applied',
        ),
    ]

    # an explicit empty value is first provided, then replaced by a default
    assert validator.provenance_for(('addresses', 0, 'zip')) == [
        ProvenanceRecord(
            ('addresses', 0, 'zip'),
            ('addresses', 0, 'zip'),
            'none',
            'provided',
            'applied',
        ),
        ProvenanceRecord(
            ('addresses', 0, 'zip'),
            ('addresses', 0, 'zip'),
            'default',
            'default',
            'applied',
        ),
    ]

    # a missing field only gets a default, there was no input path
    assert validator.provenance_for(('addresses', 1, 'zip')) == [
        ProvenanceRecord(
            ('addresses', 1, 'zip'),
            None,
            'default',
            'default',
            'applied',
        )
    ]

    # a failed coercion keeps the provided value and is only an attempt
    code_records = validator.provenance_for(('addresses', 1, 'code'))
    assert code_records == [
        ProvenanceRecord(
            ('addresses', 1, 'code'),
            ('addresses', 1, 'code_old'),
            'rename',
            'renamed',
            'applied',
        ),
        ProvenanceRecord(
            ('addresses', 1, 'code'),
            ('addresses', 1, 'code_old'),
            'coerce',
            'renamed',
            'attempted',
        ),
    ]
    assert document['addresses'][1]['code'] == 'not_an_int'
    assert errors.COERCION_FAILED in validator._errors


def test_records_are_chronological_and_path_complete():
    validator = Validator(address_schema())
    validator.normalized(
        address_document(), always_return_document=True, provenance=True
    )

    paths = [record.path for record in validator.provenance]
    # renaming of a field is recorded before the subsequent coercion
    street_records = validator.provenance_for(('addresses', 0, 'street'))
    assert validator.provenance.index(street_records[0]) < validator.provenance.index(
        street_records[1]
    )
    assert street_records[0].action == 'rename'
    assert street_records[1].action == 'coerce'

    # every final field can be traced to an input path or a system default
    final_paths = {
        ('addresses',),
        ('addresses', 0),
        ('addresses', 1),
        ('addresses', 0, 'street'),
        ('addresses', 0, 'zip'),
        ('addresses', 0, 'city'),
        ('addresses', 1, 'street'),
        ('addresses', 1, 'zip'),
        ('addresses', 1, 'city'),
        ('addresses', 1, 'code'),
    }
    assert final_paths.issubset(set(paths))


def test_audit_records_contain_no_values():
    schema = {'secret': {'default': 'p@ssw0rd'}, 'token': {'coerce': str.upper}}
    validator = Validator(schema)
    validator.normalized({'token': 'abc'}, provenance=True)
    for record in validator.provenance:
        assert isinstance(record, ProvenanceRecord)
        assert record.action in Validator.provenance_actions
        assert record.origin in Validator.provenance_origins
        assert record.status in Validator.provenance_statuses
    assert 'p@ssw0rd' not in repr(validator.provenance)
    assert 'abc' not in repr(validator.provenance)


def test_default_setter_provenance():
    schema = {
        'a': {'type': 'integer'},
        'b': {'type': 'integer', 'default_setter': lambda doc: doc['a'] + 1},
    }
    validator = Validator(schema)
    validator.normalized({'a': 1}, provenance=True)
    assert validator.provenance_for('b') == [
        ProvenanceRecord(('b',), None, 'default_setter', 'default', 'applied')
    ]


def test_coercion_of_defaulted_field_keeps_default_origin():
    schema = {'n': {'type': 'integer', 'default': '5', 'coerce': int}}
    validator = Validator(schema)
    validator.normalized({}, provenance=True)
    assert validator.provenance_for('n') == [
        ProvenanceRecord(('n',), None, 'default', 'default', 'applied'),
        ProvenanceRecord(('n',), None, 'coerce', 'default', 'applied'),
    ]


def test_explicit_none_default_then_coercion_traces_input_path():
    schema = {'n': {'type': 'integer', 'default': '5', 'coerce': int}}
    validator = Validator(schema)
    document = validator.normalized({'n': None}, provenance=True)
    assert document == {'n': 5}
    assert validator.provenance_for('n') == [
        ProvenanceRecord(('n',), ('n',), 'none', 'provided', 'applied'),
        ProvenanceRecord(('n',), ('n',), 'default', 'default', 'applied'),
        ProvenanceRecord(('n',), ('n',), 'coerce', 'default', 'applied'),
    ]


def test_failed_default_setter_is_an_attempt():
    validator = Validator({'b': {'default_setter': lambda doc: doc['missing']}})
    document = validator.normalized({}, always_return_document=True, provenance=True)
    assert document == {}
    assert validator.provenance_for('b') == [
        ProvenanceRecord(('b',), None, 'default_setter', 'default', 'attempted')
    ]
    assert errors.SETTING_DEFAULT_FAILED in validator._errors


def test_renamed_origin_is_preserved_through_coercion():
    schema = {
        'old_name': {'rename': 'new_name'},
        'new_name': {'coerce': str.upper},
    }
    validator = Validator(schema)
    document = validator.normalized({'old_name': 'value'}, provenance=True)
    assert document == {'new_name': 'VALUE'}
    records = validator.provenance_for('new_name')
    assert [record.origin for record in records] == ['renamed', 'renamed']
    assert all(record.source_path == ('old_name',) for record in records)


def test_rename_handler_failure_is_recorded_as_attempt():
    def explode(field):
        raise RuntimeError('boom')

    validator = Validator({'field': {'rename_handler': explode}})
    document = validator.normalized(
        {'field': 'x'}, always_return_document=True, provenance=True
    )
    assert document == {'field': 'x'}
    assert validator.provenance_for('field')[-1] == ProvenanceRecord(
        ('field',), ('field',), 'rename', 'renamed', 'attempted'
    )
    assert errors.RENAMING_FAILED in validator._errors
