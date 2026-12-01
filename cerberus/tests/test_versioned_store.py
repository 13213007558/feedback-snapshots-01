# -*- coding: utf-8 -*-

from cerberus.versioned_store import UpdateResult, VersionedRecordStore

import pytest

SCHEMA = {
    'name': {'type': 'string'},
    # deprecated alias for 'name'
    'title': {'rename': 'name', 'type': 'string'},
    'email': {'type': 'string'},
    'address': {
        'type': 'dict',
        'schema': {
            'city': {'type': 'string'},
            # deprecated alias for 'city'
            'town': {'rename': 'city', 'type': 'string'},
        },
    },
    'items': {
        'type': 'list',
        'schema': {
            'type': 'dict',
            'schema': {
                'sku': {'type': 'string', 'required': True},
                'qty': {'type': 'integer', 'default': 1},
                'note': {'type': 'string'},
            },
        },
    },
}


@pytest.fixture
def store():
    store = VersionedRecordStore(SCHEMA, id_field='sku')
    store.add(
        'order-1',
        {
            'name': 'alice',
            'email': 'alice@example.com',
            'address': {'city': 'Berlin'},
            'items': [
                {'sku': 'a', 'qty': 2, 'note': 'keep'},
                {'sku': 'b', 'qty': 5},
            ],
        },
    )
    return store


def document_of(store, record_id='order-1'):
    version, document = store.get(record_id)
    return version, document


def test_alias_only_update_is_applied_to_canonical_field(store):
    result = store.update('order-1', {'title': 'bob'})
    assert result.ok
    assert result.version == 2
    assert result.writes == {'name': 'bob'}
    assert result.aliases == {'title': 'name'}
    _, document = document_of(store)
    assert document['name'] == 'bob'
    assert 'title' not in document
    # undeclared fields are preserved
    assert document['email'] == 'alice@example.com'


def test_mixed_old_and_new_alias_is_rejected_and_record_untouched(store):
    result = store.update('order-1', {'title': 'bob', 'name': 'carol'})
    assert not result.ok
    assert len(result.errors) == 1
    error = result.errors[0]
    assert error.rule == 'alias_conflict'
    # the error points at the original request key
    assert error.path == ('title',)
    assert 'title' in str(error) and 'name' in str(error)
    # the record keeps its previous version and content
    version, document = document_of(store)
    assert version == 1
    assert document['name'] == 'alice'


def test_nested_alias_collision_is_located_in_request(store):
    result = store.update('order-1', {'address': {'town': 'Bonn', 'city': 'Köln'}})
    assert not result.ok
    assert result.errors[0].path == ('address', 'town')
    assert document_of(store)[0] == 1


def test_update_single_existing_array_item(store):
    result = store.update('order-1', {'items': [{'sku': 'a', 'qty': 10}]})
    assert result.ok
    _, document = document_of(store)
    assert document['items'] == [
        {'sku': 'a', 'qty': 10, 'note': 'keep'},  # only the declared item changed
        {'sku': 'b', 'qty': 5},  # the other item is untouched
    ]
    # a schema default is not reported as a client write for existing items
    assert result.defaults == ()
    assert result.writes['items'][0] == {'sku': 'a', 'qty': 10, 'note': 'keep'}


def test_defaults_of_existing_record_are_not_applied(store):
    # 'qty' has a schema default; updating an existing item without 'qty'
    # must not turn the default into an explicit write
    store.update('order-1', {'items': [{'sku': 'b', 'note': 'hi'}]})
    _, document = document_of(store)
    assert document['items'][1] == {'sku': 'b', 'qty': 5, 'note': 'hi'}


def test_new_item_gets_schema_defaults_and_is_marked_as_such(store):
    result = store.update('order-1', {'items': [{'sku': 'c', 'note': 'new'}]})
    assert result.ok
    _, document = document_of(store)
    assert document['items'][2] == {'sku': 'c', 'qty': 1, 'note': 'new'}
    # the default-filled value is classified as schema-supplied and located
    # by its path in the request payload
    assert 'items[0].qty' in result.defaults


def test_new_item_missing_required_field_is_rejected(store):
    result = store.update('order-1', {'items': [{'note': 'no id'}]})
    assert not result.ok
    error = result.errors[0]
    assert error.rule == 'required'
    # the error is located at the array item in the request
    assert error.path == ('items', 0, 'sku')
    assert document_of(store)[0] == 1


def test_atomicity_mixed_valid_and_invalid_writes(store):
    result = store.update(
        'order-1',
        {
            'name': 'carol',  # valid
            'items': [{'sku': 'a', 'qty': 'not-an-int'}],  # invalid
        },
    )
    assert not result.ok
    assert result.errors[0].path == ('items', 0, 'qty')
    version, document = document_of(store)
    assert version == 1
    assert document['name'] == 'alice'
    assert document['items'][0]['qty'] == 2


def test_invalid_value_in_new_item_aborts_whole_update(store):
    result = store.update(
        'order-1', {'items': [{'sku': 'c'}, {'sku': 'd', 'qty': 'x'}]}
    )
    assert not result.ok
    assert result.errors[0].path == ('items', 1, 'qty')
    version, document = document_of(store)
    assert version == 1
    assert len(document['items']) == 2


def test_unknown_field_is_rejected_with_original_key(store):
    result = store.update('order-1', {'nickname': 'al'})
    assert not result.ok
    assert result.errors[0].path == ('nickname',)
    assert document_of(store)[0] == 1


def test_unknown_record(store):
    result = store.update('nope', {'name': 'x'})
    assert not result.ok
    assert result.errors[0].rule == 'unknown_record'
    assert result.version is None


def test_nested_mapping_update_preserves_sibling_fields(store):
    result = store.update('order-1', {'address': {'town': 'Bonn'}})
    assert result.ok
    assert result.aliases == {'address.town': 'address.city'}
    _, document = document_of(store)
    assert document['address'] == {'city': 'Bonn'}
    assert document['name'] == 'alice'


def test_version_increments_per_successful_update(store):
    assert store.update('order-1', {'name': 'b'}).version == 2
    assert store.update('order-1', {'email': 'b@example.com'}).version == 3
    assert store.get('order-1')[0] == 3


def test_result_truthiness(store):
    assert store.update('order-1', {'name': 'b'})
    assert not store.update('order-1', {'name': 1})
    assert isinstance(store.update('order-1', {'name': 'c'}), UpdateResult)
